import json
import logging
import logging.config
import os
import re
import subprocess
import sys
import uuid
from datetime import timedelta
from django.conf import settings
from django.contrib.auth.models import AnonymousUser, User
from django.contrib.auth.password_validation import password_validators_help_texts
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.core.exceptions import PermissionDenied, SuspiciousOperation, ValidationError
from django.db import connection
from django.template.loader import render_to_string
from django.test import Client, RequestFactory, TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django.utils.module_loading import import_string

from code_snippet_repo import settings as project_settings
from code_snippet_repo import urls as project_urls
from .admin import CodeSnippetAdmin

from .forms import (
    MAX_CODE_LENGTH,
    MAX_DESCRIPTION_LENGTH,
    MAX_TAGS_LENGTH,
    SnippetForm,
    UserRegisterForm,
)
from .models import CodeSnippet


class Phase1SecurityTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='alice',
            email='alice@example.com',
            password=self.password,
        )
        self.xss_payload = '</code></pre><script>alert("xss")</script><img src=x onerror=alert(1)>'
        self.private_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='XSS Payload Private',
            language='markup',
            code=self.xss_payload,
            is_public=False,
        )
        self.public_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='XSS Payload Public',
            language='markup',
            code=self.xss_payload,
            is_public=True,
        )

    def test_view_snippet_escapes_html_and_preserves_prism_class(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse('view_snippet', args=[self.private_snippet.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '<code class="language-markup">', html=False)
        self.assertNotContains(response, '<script>alert("xss")</script>', html=False)
        self.assertNotContains(response, '<img src=x onerror=alert(1)>', html=False)
        self.assertContains(
            response,
            '&lt;/code&gt;&lt;/pre&gt;&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'
            '&lt;img src=x onerror=alert(1)&gt;',
            html=False,
        )

    def test_share_snippet_escapes_html_and_preserves_prism_class(self):
        response = self.client.get(reverse('share_snippet', args=[self.public_snippet.share_token]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '<code class="language-markup">', html=False)
        self.assertNotContains(response, '<script>alert("xss")</script>', html=False)
        self.assertNotContains(response, '<img src=x onerror=alert(1)>', html=False)
        self.assertContains(
            response,
            '&lt;/code&gt;&lt;/pre&gt;&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'
            '&lt;img src=x onerror=alert(1)&gt;',
            html=False,
        )

    def test_login_allows_safe_internal_next_redirect(self):
        next_path = reverse('add_snippet')
        response = self.client.post(
            f"{reverse('login')}?next={next_path}",
            {'username': 'alice', 'password': self.password},
        )
        self.assertRedirects(response, next_path)

    def test_login_allows_safe_internal_next_redirect_via_post(self):
        next_path = reverse('add_snippet')
        response = self.client.post(
            reverse('login'),
            {'username': 'alice', 'password': self.password, 'next': next_path},
        )
        self.assertRedirects(response, next_path)

    def test_login_blocks_unsafe_external_next_redirects(self):
        unsafe_targets = [
            'https://evil.com/phish',
            'http://evil.com',
            '//evil.com/phish',
            '/\\evil.com',
            'javascript:alert(1)',
        ]
        for target in unsafe_targets:
            with self.subTest(target=target):
                self.client.logout()
                response = self.client.post(
                    f"{reverse('login')}?next={target}",
                    {'username': 'alice', 'password': self.password},
                )
                self.assertRedirects(response, reverse('dashboard'))

    def test_login_blocks_unsafe_external_next_redirects_via_post(self):
        unsafe_targets = [
            'https://evil.com/phish',
            'http://evil.com',
            '//evil.com/phish',
            '/\\evil.com',
            'javascript:alert(1)',
        ]
        for target in unsafe_targets:
            with self.subTest(target=target):
                self.client.logout()
                response = self.client.post(
                    reverse('login'),
                    {'username': 'alice', 'password': self.password, 'next': target},
                )
                self.assertRedirects(response, reverse('dashboard'))

    def test_logout_rejects_get_requests(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse('logout'))
        self.assertEqual(response.status_code, 405)
        # Session must remain authenticated
        dashboard_response = self.client.get(reverse('dashboard'))
        self.assertEqual(dashboard_response.status_code, 200)

    def test_logout_requires_csrf_and_logs_out_on_valid_post(self):
        csrf_client = Client(enforce_csrf_checks=True)
        login_page = csrf_client.get(reverse('login'))
        csrf_token = login_page.cookies['csrftoken'].value

        login_resp = csrf_client.post(
            reverse('login'),
            {
                'username': 'alice',
                'password': self.password,
                'csrfmiddlewaretoken': csrf_token,
            },
        )
        self.assertRedirects(login_resp, reverse('dashboard'))

        # Missing CSRF token must be rejected
        missing_csrf_resp = csrf_client.post(reverse('logout'))
        self.assertEqual(missing_csrf_resp.status_code, 403)
        self.assertEqual(csrf_client.get(reverse('dashboard')).status_code, 200)

        # Valid CSRF-protected POST logs out and redirects to home with confirmation
        dashboard_page = csrf_client.get(reverse('dashboard'))
        self.assertContains(dashboard_page, f'action="{reverse("logout")}"', html=False)
        fresh_csrf = dashboard_page.cookies['csrftoken'].value
        logout_resp = csrf_client.post(
            reverse('logout'),
            {'csrfmiddlewaretoken': fresh_csrf},
            follow=True,
        )
        self.assertRedirects(logout_resp, reverse('home'))
        self.assertContains(logout_resp, 'You have been logged out successfully.')
        self.assertRedirects(
            csrf_client.get(reverse('dashboard')),
            f"{reverse('login')}?next={reverse('dashboard')}",
        )

    def test_login_error_uses_bootstrap_danger_alert_class(self):
        response = self.client.post(
            reverse('login'),
            {'username': 'alice', 'password': 'wrong-password'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'alert-danger', html=False)
        self.assertNotContains(response, 'alert-error', html=False)
        self.assertContains(response, 'Invalid username or password.')


class DownloadFilenameSecurityTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='carol',
            email='carol@example.com',
            password='Str0ngTestPass!123',
        )
        self.client.force_login(self.user)

    def test_download_preserves_language_extensions(self):
        py_snippet = CodeSnippet.objects.create(
            user=self.user, title='Hello World', language='python', code='print(1)'
        )
        cpp_snippet = CodeSnippet.objects.create(
            user=self.user, title='Quick Sort', language='cpp', code='int main(){}'
        )
        py_resp = self.client.get(reverse('download_snippet', args=[py_snippet.pk]))
        cpp_resp = self.client.get(reverse('download_snippet', args=[cpp_snippet.pk]))
        self.assertEqual(py_resp['Content-Disposition'], 'attachment; filename="Hello_World.py"')
        self.assertEqual(cpp_resp['Content-Disposition'], 'attachment; filename="Quick_Sort.cpp"')

    def test_download_sanitizes_traversal_separators_quotes_and_control_chars(self):
        cases = [
            ('../../etc/passwd', 'python', 'py'),
            ('dir\\sub/file', 'javascript', 'js'),
            ('bad\r\nX-Injected: 1\x00name', 'python', 'py'),
            ('evil"; filename="payload.exe', 'python', 'py'),
        ]
        for title, lang, ext in cases:
            with self.subTest(title=title):
                snippet = CodeSnippet.objects.create(
                    user=self.user, title=title, language=lang, code='x = 1'
                )
                resp = self.client.get(reverse('download_snippet', args=[snippet.pk]))
                self.assertEqual(resp.status_code, 200)
                disposition = resp['Content-Disposition']
                self.assertTrue(disposition.startswith('attachment; filename="'))
                self.assertTrue(disposition.endswith(f'.{ext}"'))
                self.assertEqual(disposition.count('filename='), 1)
                self.assertEqual(disposition.count(';'), 1)
                self.assertEqual(disposition.count('"'), 2)
                self.assertNotIn('..', disposition)
                self.assertNotIn('/', disposition)
                self.assertNotIn('\\', disposition)
                self.assertNotIn('\r', disposition)
                self.assertNotIn('\n', disposition)
                self.assertNotIn('\x00', disposition)
                self.assertNotIn('X-Injected', resp.headers)

    def test_download_fallback_for_punctuation_or_dot_only_titles(self):
        for title in ('!!!', '...', '///'):
            with self.subTest(title=title):
                snippet = CodeSnippet.objects.create(
                    user=self.user, title=title, language='python', code='pass'
                )
                resp = self.client.get(reverse('download_snippet', args=[snippet.pk]))
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(
                    resp['Content-Disposition'],
                    f'attachment; filename="snippet_{snippet.pk}.py"',
                )

    def test_download_handles_unicode_titles_via_rfc6266(self):
        snippet = CodeSnippet.objects.create(
            user=self.user, title='Café Snippet', language='python', code='pass'
        )
        resp = self.client.get(reverse('download_snippet', args=[snippet.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertIn("filename*=utf-8''Caf%C3%A9_Snippet.py", resp['Content-Disposition'])

    def test_download_neutralizes_windows_reserved_device_names(self):
        reserved_names = {
            'CON', 'PRN', 'AUX', 'NUL',
            *(f'COM{i}' for i in range(1, 10)),
            *(f'LPT{i}' for i in range(1, 10)),
        }
        for title in ('CON', 'con', 'PRN', 'AUX', 'NUL', 'nul.txt', 'COM1', 'LPT1'):
            with self.subTest(title=title):
                snippet = CodeSnippet.objects.create(
                    user=self.user, title=title, language='python', code='pass'
                )
                resp = self.client.get(reverse('download_snippet', args=[snippet.pk]))
                self.assertEqual(resp.status_code, 200)
                disposition = resp['Content-Disposition']
                self.assertTrue(disposition.startswith('attachment; filename="'))
                self.assertTrue(disposition.endswith('.py"'))
                filename = disposition.split('filename="', 1)[1][:-1]
                base_without_ext = filename.rsplit('.', 1)[0]
                self.assertNotIn(base_without_ext.split('.')[0].upper(), reserved_names)

    def test_download_fallback_for_empty_and_whitespace_titles(self):
        for title in ('', '   '):
            with self.subTest(title=title):
                snippet = CodeSnippet.objects.create(
                    user=self.user, title=title, language='python', code='pass'
                )
                resp = self.client.get(reverse('download_snippet', args=[snippet.pk]))
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(
                    resp['Content-Disposition'],
                    f'attachment; filename="snippet_{snippet.pk}.py"',
                )

    def test_download_truncates_long_title_and_preserves_extension(self):
        snippet = CodeSnippet.objects.create(
            user=self.user, title='a' * 200, language='python', code='pass'
        )
        resp = self.client.get(reverse('download_snippet', args=[snippet.pk]))
        self.assertEqual(resp.status_code, 200)
        disposition = resp['Content-Disposition']
        self.assertTrue(disposition.startswith('attachment; filename="'))
        self.assertTrue(disposition.endswith('.py"'))
        filename = disposition.split('filename="', 1)[1][:-1]
        stem = filename.rsplit('.', 1)[0]
        self.assertLessEqual(len(stem), 100)
        self.assertEqual(filename, f"{'a' * 100}.py")


class SnippetAuthorizationTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(
            username='owner',
            email='owner@example.com',
            password='Str0ngTestPass!123',
        )
        self.other_user = User.objects.create_user(
            username='intruder',
            email='intruder@example.com',
            password='Str0ngTestPass!123',
        )
        self.private_snippet = CodeSnippet.objects.create(
            user=self.owner,
            title='Owner Private Secret',
            description='Private description',
            language='python',
            code='SECRET = "private"',
            is_public=False,
        )
        self.public_snippet = CodeSnippet.objects.create(
            user=self.owner,
            title='Owner Public Snippet',
            description='Public description',
            language='python',
            code='print("public")',
            is_public=True,
        )

    def test_other_user_cannot_view_private_snippet(self):
        self.client.force_login(self.other_user)
        resp = self.client.get(reverse('view_snippet', args=[self.private_snippet.pk]))
        self.assertEqual(resp.status_code, 404)

    def test_other_user_cannot_edit_private_snippet(self):
        self.client.force_login(self.other_user)
        get_resp = self.client.get(reverse('edit_snippet', args=[self.private_snippet.pk]))
        post_resp = self.client.post(
            reverse('edit_snippet', args=[self.private_snippet.pk]),
            {
                'title': 'Hacked Title',
                'description': 'Hacked',
                'language': 'python',
                'code': 'HACKED = True',
                'tags': 'hacked',
                'is_public': True,
            },
        )
        self.assertEqual(get_resp.status_code, 404)
        self.assertEqual(post_resp.status_code, 404)
        self.private_snippet.refresh_from_db()
        self.assertEqual(self.private_snippet.title, 'Owner Private Secret')
        self.assertEqual(self.private_snippet.code, 'SECRET = "private"')
        self.assertFalse(self.private_snippet.is_public)

    def test_other_user_cannot_delete_private_snippet(self):
        self.client.force_login(self.other_user)
        get_resp = self.client.get(reverse('delete_snippet', args=[self.private_snippet.pk]))
        post_resp = self.client.post(reverse('delete_snippet', args=[self.private_snippet.pk]))
        self.assertEqual(get_resp.status_code, 404)
        self.assertEqual(post_resp.status_code, 404)
        self.assertTrue(CodeSnippet.objects.filter(pk=self.private_snippet.pk).exists())

    def test_other_user_cannot_download_private_snippet(self):
        self.client.force_login(self.other_user)
        resp = self.client.get(reverse('download_snippet', args=[self.private_snippet.pk]))
        self.assertEqual(resp.status_code, 404)

    def test_private_snippet_cannot_be_accessed_via_share_token(self):
        anon_resp = self.client.get(reverse('share_snippet', args=[self.private_snippet.share_token]))
        self.assertEqual(anon_resp.status_code, 404)

        self.client.force_login(self.other_user)
        other_resp = self.client.get(reverse('share_snippet', args=[self.private_snippet.share_token]))
        self.assertEqual(other_resp.status_code, 404)

    def test_public_snippet_share_accessible_without_authentication(self):
        self.client.logout()
        resp = self.client.get(reverse('share_snippet', args=[self.public_snippet.share_token]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Owner Public Snippet')
        self.assertContains(resp, 'print(&quot;public&quot;)', html=False)

    def test_anonymous_access_to_protected_routes_redirects_to_login(self):
        self.client.logout()
        protected_urls = [
            reverse('dashboard'),
            reverse('add_snippet'),
            reverse('view_snippet', args=[self.private_snippet.pk]),
            reverse('edit_snippet', args=[self.private_snippet.pk]),
            reverse('delete_snippet', args=[self.private_snippet.pk]),
            reverse('download_snippet', args=[self.private_snippet.pk]),
        ]
        for url in protected_urls:
            with self.subTest(url=url):
                resp = self.client.get(url)
                self.assertRedirects(resp, f"{reverse('login')}?next={url}")

    def test_dashboard_displays_only_logged_in_users_snippets(self):
        other_snippet = CodeSnippet.objects.create(
            user=self.other_user,
            title='Intruder Own Snippet',
            language='python',
            code='x = 2',
            is_public=False,
        )
        self.client.force_login(self.other_user)
        resp = self.client.get(reverse('dashboard'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, other_snippet.title)
        self.assertNotContains(resp, self.private_snippet.title)
        self.assertNotContains(resp, self.public_snippet.title)

    def test_other_user_cannot_access_owners_public_snippet_via_private_pk_endpoints(self):
        self.client.force_login(self.other_user)
        pk = self.public_snippet.pk
        self.assertEqual(self.client.get(reverse('view_snippet', args=[pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('edit_snippet', args=[pk])).status_code, 404)
        edit_post = self.client.post(
            reverse('edit_snippet', args=[pk]),
            {
                'title': 'Hijacked Public Snippet',
                'description': 'Hijacked',
                'language': 'python',
                'code': 'HIJACKED = True',
                'tags': 'hijack',
                'is_public': False,
            },
        )
        self.assertEqual(edit_post.status_code, 404)
        self.assertEqual(self.client.get(reverse('delete_snippet', args=[pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse('delete_snippet', args=[pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('download_snippet', args=[pk])).status_code, 404)
        self.public_snippet.refresh_from_db()
        self.assertEqual(self.public_snippet.title, 'Owner Public Snippet')
        self.assertTrue(self.public_snippet.is_public)


class PrismArchitectureAndCdnSriTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='prismuser',
            email='prism@example.com',
            password='Str0ngTestPass!123',
        )
        self.snippet = CodeSnippet.objects.create(
            user=self.user,
            title='PHP Snippet',
            language='php',
            code='<?php echo "hi"; ?>',
            is_public=True,
        )

    def test_ordinary_pages_do_not_load_prism(self):
        for url in (reverse('home'), reverse('login'), reverse('register')):
            with self.subTest(url=url):
                resp = self.client.get(url)
                self.assertEqual(resp.status_code, 200)
                self.assertNotContains(resp, 'prism.min.js')
                self.assertNotContains(resp, 'prism-tomorrow.min.css')
                self.assertNotContains(resp, 'prism-line-numbers')
                self.assertNotContains(resp, 'js/prism.js')
                self.assertNotContains(resp, 'css/prism.css')

        self.client.force_login(self.user)
        for url in (
            reverse('dashboard'),
            reverse('add_snippet'),
            reverse('edit_snippet', args=[self.snippet.pk]),
            reverse('delete_snippet', args=[self.snippet.pk]),
        ):
            with self.subTest(url=url):
                resp = self.client.get(url)
                self.assertEqual(resp.status_code, 200)
                self.assertNotContains(resp, 'prism.min.js')
                self.assertNotContains(resp, 'prism-tomorrow.min.css')
                self.assertNotContains(resp, 'prism-line-numbers')
                self.assertNotContains(resp, 'js/prism.js')
                self.assertNotContains(resp, 'css/prism.css')

    def test_snippet_pages_load_single_official_prism_with_line_numbers_and_all_languages(self):
        self.client.force_login(self.user)
        view_resp = self.client.get(reverse('view_snippet', args=[self.snippet.pk]))
        self.client.logout()
        share_resp = self.client.get(reverse('share_snippet', args=[self.snippet.share_token]))

        core_or_alias = {'markup', 'css', 'javascript', 'shell', 'sh', 'text'}
        expected_components = [
            choice for choice, _ in CodeSnippet.LANGUAGE_CHOICES if choice not in core_or_alias
        ]

        for label, resp in (('view', view_resp), ('share', share_resp)):
            with self.subTest(page=label):
                html = resp.content.decode('utf-8')
                self.assertEqual(resp.status_code, 200)
                self.assertIn('<pre class="line-numbers"><code class="language-php">', html)
                self.assertIn('prism.min.js" data-manual', html)
                self.assertIn('prism-tomorrow.min.css', html)
                self.assertIn('prism-line-numbers.min.css', html)
                self.assertIn('prism-line-numbers.min.js', html)
                self.assertNotIn('static/js/prism.js', html)
                self.assertNotIn('static/css/prism.css', html)
                self.assertNotIn('setTimeout(function()', html)
                self.assertEqual(html.count('Prism.highlightAll()'), 1)

                # Dependency order checks
                self.assertLess(
                    html.index('prism-markup-templating.min.js'),
                    html.index('prism-php.min.js'),
                )
                self.assertLess(html.index('prism-c.min.js'), html.index('prism-cpp.min.js'))
                self.assertLess(html.index('prism-c.min.js'), html.index('prism-objectivec.min.js'))
                self.assertLess(html.index('prism-jsx.min.js'), html.index('prism-tsx.min.js'))
                self.assertLess(html.index('prism-typescript.min.js'), html.index('prism-tsx.min.js'))
                self.assertLess(html.index('prism-java.min.js'), html.index('prism-scala.min.js'))

                for comp in expected_components:
                    self.assertIn(f'prism-{comp}.min.js', html)

    def test_all_external_cdn_assets_have_sri_and_crossorigin(self):
        self.client.force_login(self.user)
        pages = [
            self.client.get(reverse('home')),
            self.client.get(reverse('view_snippet', args=[self.snippet.pk])),
            self.client.get(reverse('share_snippet', args=[self.snippet.share_token])),
        ]
        tag_re = re.compile(r'<(?:link|script)\b[^>]*\b(?:href|src)="https://[^"]+"[^>]*>')
        for resp in pages:
            html = resp.content.decode('utf-8')
            tags = tag_re.findall(html)
            self.assertGreater(len(tags), 0)
            for tag in tags:
                with self.subTest(tag=tag):
                    self.assertRegex(tag, r'\bintegrity="sha384-[A-Za-z0-9+/=]+"')
                    self.assertIn('crossorigin="anonymous"', tag)


class Phase32FormsAndUxTests(TestCase):
    def setUp(self):
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='formuser',
            email='formuser@example.com',
            password=self.password,
        )
        self.snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Python Helper',
            language='python',
            code='print("hi")',
            tags='helper, util',
        )

    def test_dashboard_renders_all_language_options_and_persists_selected_language(self):
        self.client.force_login(self.user)
        resp = self.client.get(reverse('dashboard'), {'language': 'rust', 'search': 'Helper'})
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        for value, label in CodeSnippet.LANGUAGE_CHOICES:
            with self.subTest(language=value):
                self.assertIn(f'value="{value}"', html)
                self.assertIn(label, html)
        self.assertRegex(html, r'<option value="rust"\s+selected')
        self.assertIn('Clear Filters', html)

    def test_add_snippet_validation_failure_preserves_selected_language(self):
        self.client.force_login(self.user)
        resp = self.client.post(
            reverse('add_snippet'),
            {
                'title': '',  # triggers required validation failure
                'language': 'rust',
                'code': 'fn main() {}',
                'tags': 'rust',
            },
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertRegex(html, r'<option value="rust"\s+selected')
        self.assertIn('This field is required.', html)

    def test_edit_snippet_validation_failure_preserves_posted_language(self):
        self.client.force_login(self.user)
        resp = self.client.post(
            reverse('edit_snippet', args=[self.snippet.pk]),
            {
                'title': '',  # triggers required validation failure
                'language': 'go',
                'code': 'package main',
                'tags': 'go',
            },
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertRegex(html, r'<option value="go"\s+selected')
        self.assertNotRegex(html, r'<option value="python"\s+selected')
        self.assertIn('This field is required.', html)

    def test_non_field_errors_render_in_register_add_and_edit_templates(self):
        factory = RequestFactory()
        request = factory.get('/')
        request.user = self.user

        reg_form = UserRegisterForm(data={})
        reg_form.is_valid()
        reg_form.add_error(None, 'Registration form non-field error')
        reg_html = render_to_string('snippets/register.html', {'form': reg_form}, request=request)
        self.assertIn('alert-danger', reg_html)
        self.assertIn('Registration form non-field error', reg_html)

        add_form = SnippetForm(data={})
        add_form.is_valid()
        add_form.add_error(None, 'Add snippet non-field error')
        add_html = render_to_string('snippets/add_snippet.html', {'form': add_form}, request=request)
        self.assertIn('alert-danger', add_html)
        self.assertIn('Add snippet non-field error', add_html)

        edit_form = SnippetForm(data={}, instance=self.snippet)
        edit_form.is_valid()
        edit_form.add_error(None, 'Edit snippet non-field error')
        edit_html = render_to_string(
            'snippets/edit_snippet.html',
            {'form': edit_form, 'snippet': self.snippet},
            request=request,
        )
        self.assertIn('alert-danger', edit_html)
        self.assertIn('Edit snippet non-field error', edit_html)

    def test_register_displays_actual_password_validator_guidance_and_autocomplete(self):
        resp = self.client.get(reverse('register'))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        for text in password_validators_help_texts():
            self.assertIn(text, html)
        self.assertIn('autocomplete="username"', html)
        self.assertIn('autocomplete="email"', html)
        self.assertIn('autocomplete="new-password"', html)

    def test_login_has_autocomplete_attributes_and_preserves_username_on_failure(self):
        get_resp = self.client.get(reverse('login'))
        self.assertEqual(get_resp.status_code, 200)
        self.assertContains(get_resp, 'autocomplete="username"', html=False)
        self.assertContains(get_resp, 'autocomplete="current-password"', html=False)

        post_resp = self.client.post(
            reverse('login'),
            {'username': 'formuser', 'password': 'wrong-password'},
        )
        self.assertEqual(post_resp.status_code, 200)
        self.assertContains(post_resp, 'value="formuser"', html=False)

    def test_homepage_supported_languages_exclude_swift_and_match_model_choices(self):
        resp = self.client.get(reverse('home'))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertNotIn('>Swift<', html)
        for _, label in CodeSnippet.LANGUAGE_CHOICES[:16]:
            self.assertIn(label, html)


class Phase33ClipboardAndAssetsTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='clipuser',
            email='clip@example.com',
            password='Str0ngTestPass!123',
        )
        self.raw_code = 'def greet():\n    print("<hello & \'world\'>")\n'
        self.public_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Public Multiline',
            language='python',
            code=self.raw_code,
            is_public=True,
        )
        self.private_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Private Multiline',
            language='python',
            code=self.raw_code,
            is_public=False,
        )

    def test_view_snippet_has_share_and_code_copy_buttons_without_alert(self):
        self.client.force_login(self.user)
        resp = self.client.get(reverse('view_snippet', args=[self.public_snippet.pk]))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertIn('id="copyShareLinkBtn"', html)
        self.assertIn('id="shareLinkFeedback"', html)
        self.assertIn('id="copyCodeBtn"', html)
        self.assertIn('id="copyCodeFeedback"', html)
        self.assertIn('js/clipboard.js', html)
        self.assertNotIn('onclick="copyShareLink()"', html)
        self.assertNotIn('alert("Share link copied', html)
        match = re.search(
            r'<script id="snippetRawCode" type="application/json">(.*?)</script>',
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        self.assertEqual(json.loads(match.group(1)), self.raw_code)

    def test_share_snippet_has_copy_code_button_and_raw_code(self):
        resp = self.client.get(reverse('share_snippet', args=[self.public_snippet.share_token]))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertIn('id="copyCodeBtn"', html)
        self.assertIn('id="copyCodeFeedback"', html)
        self.assertIn('js/clipboard.js', html)
        match = re.search(
            r'<script id="snippetRawCode" type="application/json">(.*?)</script>',
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        self.assertEqual(json.loads(match.group(1)), self.raw_code)
        # Private snippet share remains inaccessible
        priv_resp = self.client.get(reverse('share_snippet', args=[self.private_snippet.share_token]))
        self.assertEqual(priv_resp.status_code, 404)

    def test_clipboard_js_handles_success_and_failure_feedback(self):
        js_path = settings.BASE_DIR / 'static' / 'js' / 'clipboard.js'
        self.assertTrue(js_path.exists())
        js_text = js_path.read_text(encoding='utf-8')
        self.assertIn('navigator.clipboard.writeText', js_text)
        self.assertIn('fallbackCopyText', js_text)
        self.assertIn('showFeedback', js_text)
        self.assertIn('text-success', js_text)
        self.assertIn('text-danger', js_text)
        self.assertNotIn('alert(', js_text)

    def test_unused_static_assets_removed_and_app_css_loaded(self):
        static_dir = settings.BASE_DIR / 'static'
        for removed in (
            static_dir / 'css' / 'prism.css',
            static_dir / 'js' / 'prism.js',
            static_dir / 'css' / 'theme.css',
            static_dir / 'images' / 'code_snippet_bg.png.png',
        ):
            self.assertFalse(removed.exists(), f'Unexpectedly still exists: {removed}')

        self.assertTrue((static_dir / 'css' / 'app.css').exists())
        for resp in (
            self.client.get(reverse('home')),
            self.client.get(reverse('share_snippet', args=[self.public_snippet.share_token])),
        ):
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, 'css/app.css')


class Phase34AccessibilityAndResponsiveTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='a11yuser',
            email='a11y@example.com',
            password='Str0ngTestPass!123',
        )
        self.snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Accessible Python Example',
            language='python',
            code='print("accessible")',
            tags='a11y',
            is_public=True,
        )

    def test_base_layout_has_skip_link_main_landmark_and_accessible_navbar(self):
        self.client.force_login(self.user)
        resp = self.client.get(reverse('dashboard'))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertIn('href="#main-content"', html)
        self.assertIn('visually-hidden-focusable skip-link', html)
        self.assertIn('<main id="main-content" class="content" tabindex="-1">', html)
        self.assertIn('aria-label="Main navigation"', html)
        self.assertIn('aria-controls="navbarNav"', html)
        self.assertIn('aria-expanded="false"', html)
        self.assertIn('aria-label="Toggle navigation"', html)
        self.assertIn('class="navbar-text px-lg-2 d-block"', html)

    def test_alert_close_button_has_accessible_name(self):
        resp = self.client.post(
            reverse('login'),
            {'username': 'a11yuser', 'password': 'wrong-password'},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'aria-label="Close"', html=False)

    def test_dashboard_filter_labels_icon_buttons_contrast_and_responsive_classes(self):
        self.client.force_login(self.user)
        resp = self.client.get(reverse('dashboard'))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertIn('for="dashboardSearch"', html)
        self.assertIn('id="dashboardSearch"', html)
        self.assertIn('for="dashboardLanguage"', html)
        self.assertIn('id="dashboardLanguage"', html)
        self.assertIn('for="dashboardTag"', html)
        self.assertIn('id="dashboardTag"', html)
        self.assertIn(f'aria-label="Download {self.snippet.title}"', html)
        self.assertIn(f'aria-label="Delete {self.snippet.title}"', html)
        self.assertNotIn('btn-outline-warning', html)
        self.assertNotIn('float-end', html)
        self.assertIn('d-flex flex-wrap justify-content-between align-items-center gap-2', html)
        self.assertIn('col-md-6 col-lg-4', html)

    def test_app_css_has_focus_styles_and_code_scroll_overflow(self):
        css_text = (settings.BASE_DIR / 'static' / 'css' / 'app.css').read_text(encoding='utf-8')
        self.assertIn('.skip-link:focus-visible', css_text)
        self.assertIn(':focus-visible', css_text)
        self.assertIn('overflow: auto;', css_text)
        self.assertIn('overflow-x: auto;', css_text)

    def test_hintrc_reenables_axe_accessibility_rules(self):
        hintrc = json.loads((settings.BASE_DIR / '.hintrc').read_text(encoding='utf-8'))
        hints = hintrc.get('hints', {})
        self.assertEqual(hints.get('axe/name-role-value'), 'default')
        self.assertEqual(hints.get('axe/structure'), 'default')
        self.assertEqual(hints.get('axe/forms'), 'default')


class Phase42BackendCorrectnessTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='backenduser',
            email='backend@example.com',
            password=self.password,
        )
        self.java_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Java Stream Example',
            description='Filters Java collections cleanly',
            language='java',
            code='System.out.println("java");',
            tags='Java , collections , backend',
            is_public=True,
        )
        self.js_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='JS Async Helper',
            description='Frontend fetch wrapper',
            language='javascript',
            code='console.log("js");',
            tags='javascript, async, c++',
            is_public=False,
        )
        self.css_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='CSS Grid Layout',
            description='Responsive layout styles',
            language='css',
            code='.grid { display: grid; }',
            tags='css, c, UI',
            is_public=False,
        )

    def test_dashboard_defers_code_and_avoids_duplicate_snippet_query(self):
        self.client.force_login(self.user)
        with CaptureQueriesContext(connection) as ctx:
            resp = self.client.get(reverse('dashboard'))

        self.assertEqual(resp.status_code, 200)
        snippets = list(resp.context['snippets'])
        self.assertEqual(len(snippets), 3)
        self.assertNotIn('user_tags', resp.context)
        for snippet in snippets:
            self.assertIn('code', snippet.get_deferred_fields())

        snippet_queries = [
            q['sql'] for q in ctx.captured_queries if 'FROM "snippets_codesnippet"' in q['sql']
        ]
        row_queries = [sql for sql in snippet_queries if 'COUNT(*)' not in sql]
        count_queries = [sql for sql in snippet_queries if 'COUNT(*)' in sql]
        self.assertEqual(len(row_queries), 1)
        self.assertLessEqual(len(count_queries), 1)
        self.assertNotIn('"snippets_codesnippet"."code"', row_queries[0])

    def test_dashboard_filters_by_title_description_and_language(self):
        self.client.force_login(self.user)

        title_resp = self.client.get(reverse('dashboard'), {'search': '  Grid  '})
        self.assertEqual(list(title_resp.context['snippets']), [self.css_snippet])
        self.assertEqual(title_resp.context['search_query'], 'Grid')

        desc_resp = self.client.get(reverse('dashboard'), {'search': 'fetch wrapper'})
        self.assertEqual(list(desc_resp.context['snippets']), [self.js_snippet])

        lang_resp = self.client.get(reverse('dashboard'), {'language': ' java '})
        self.assertEqual(list(lang_resp.context['snippets']), [self.java_snippet])
        self.assertEqual(lang_resp.context['language_filter'], 'java')

    def test_dashboard_exact_case_insensitive_tag_filtering_and_whitespace(self):
        self.client.force_login(self.user)

        java_resp = self.client.get(reverse('dashboard'), {'tag': '  java  '})
        self.assertEqual(list(java_resp.context['snippets']), [self.java_snippet])
        self.assertEqual(java_resp.context['tag_filter'], 'java')

        c_resp = self.client.get(reverse('dashboard'), {'tag': 'C'})
        self.assertEqual(list(c_resp.context['snippets']), [self.css_snippet])

        cpp_resp = self.client.get(reverse('dashboard'), {'tag': 'c++'})
        self.assertEqual(list(cpp_resp.context['snippets']), [self.js_snippet])

        blank_resp = self.client.get(reverse('dashboard'), {'tag': '   '})
        self.assertEqual(len(blank_resp.context['snippets']), 3)
        self.assertEqual(blank_resp.context['tag_filter'], '')

    def test_download_snippet_declares_utf8_and_preserves_unicode_content(self):
        unicode_code = '# Comentario en español: café — naïve λ\nprint("こんにちは 🚀")\n'
        unicode_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Unicode Sample',
            language='python',
            code=unicode_code,
        )
        self.client.force_login(self.user)
        resp = self.client.get(reverse('download_snippet', args=[unicode_snippet.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp['Content-Type'], 'text/plain; charset=utf-8')
        self.assertEqual(resp.content.decode('utf-8'), unicode_code)

    def test_views_enforce_allowed_http_methods_and_return_405(self):
        self.client.force_login(self.user)

        get_only_urls = [
            reverse('home'),
            reverse('dashboard'),
            reverse('view_snippet', args=[self.java_snippet.pk]),
            reverse('share_snippet', args=[self.java_snippet.share_token]),
            reverse('download_snippet', args=[self.java_snippet.pk]),
        ]
        for url in get_only_urls:
            self.assertEqual(self.client.get(url).status_code, 200)
            for method in ('post', 'put', 'delete', 'head'):
                with self.subTest(url=url, method=method):
                    resp = getattr(self.client, method)(url)
                    self.assertEqual(resp.status_code, 405)

        get_post_protected_urls = [
            reverse('add_snippet'),
            reverse('edit_snippet', args=[self.java_snippet.pk]),
            reverse('delete_snippet', args=[self.java_snippet.pk]),
        ]
        for url in get_post_protected_urls:
            self.assertEqual(self.client.get(url).status_code, 200)
            for method in ('put', 'delete'):
                with self.subTest(url=url, method=method):
                    self.assertEqual(getattr(self.client, method)(url).status_code, 405)

        self.client.logout()
        for url in (reverse('login'), reverse('register')):
            self.assertEqual(self.client.get(url).status_code, 200)
            for method in ('put', 'delete'):
                with self.subTest(url=url, method=method):
                    self.assertEqual(getattr(self.client, method)(url).status_code, 405)

        # Logout preserves POST-only restriction
        self.assertEqual(self.client.get(reverse('logout')).status_code, 405)
        self.assertEqual(self.client.put(reverse('logout')).status_code, 405)

    def test_authenticated_users_redirected_from_login_and_register_while_anonymous_next_works(self):
        self.client.force_login(self.user)
        for url in (reverse('login'), reverse('register')):
            with self.subTest(url=url):
                self.assertRedirects(self.client.get(url), reverse('dashboard'))
                self.assertRedirects(self.client.post(url, {}), reverse('dashboard'))

        self.client.logout()
        next_target = reverse('add_snippet')
        login_resp = self.client.post(
            f"{reverse('login')}?next={next_target}",
            {'username': 'backenduser', 'password': self.password},
        )
        self.assertRedirects(login_resp, next_target)


class Phase43FormsValidationTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='formvalidator',
            email='Existing.User@Example.COM',
            password=self.password,
        )
        self.snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Original Snippet',
            description='Original description',
            language='python',
            code='print("original")',
            tags='python, original',
        )

    def test_register_normalizes_email_whitespace_and_case(self):
        resp = self.client.post(
            reverse('register'),
            {
                'username': 'newuser1',
                'email': '   New.User@Example.COM   ',
                'password1': 'Str0ngTestPass!999',
                'password2': 'Str0ngTestPass!999',
            },
        )
        self.assertRedirects(resp, reverse('login'))
        created = User.objects.get(username='newuser1')
        self.assertEqual(created.email, 'new.user@example.com')

    def test_register_rejects_duplicate_email_case_insensitively_without_creating_user(self):
        initial_count = User.objects.count()
        for candidate in ('existing.user@example.com', '  EXISTING.USER@EXAMPLE.COM  '):
            with self.subTest(email=candidate):
                resp = self.client.post(
                    reverse('register'),
                    {
                        'username': 'duplicate_email_user',
                        'email': candidate,
                        'password1': 'Str0ngTestPass!999',
                        'password2': 'Str0ngTestPass!999',
                    },
                )
                self.assertEqual(resp.status_code, 200)
                self.assertContains(resp, 'An account with this email address already exists.')
                self.assertEqual(User.objects.count(), initial_count)

    def test_register_preserves_username_and_password_validation(self):
        initial_count = User.objects.count()

        # Duplicate username rejected
        dup_user_resp = self.client.post(
            reverse('register'),
            {
                'username': 'formvalidator',
                'email': 'unique1@example.com',
                'password1': 'Str0ngTestPass!999',
                'password2': 'Str0ngTestPass!999',
            },
        )
        self.assertEqual(dup_user_resp.status_code, 200)
        self.assertIn('username', dup_user_resp.context['form'].errors)

        # Common / weak password rejected
        weak_pw_resp = self.client.post(
            reverse('register'),
            {
                'username': 'validusername2',
                'email': 'unique2@example.com',
                'password1': 'password123',
                'password2': 'password123',
            },
        )
        self.assertEqual(weak_pw_resp.status_code, 200)
        self.assertIn('password2', weak_pw_resp.context['form'].errors)
        self.assertEqual(User.objects.count(), initial_count)

    def test_snippet_form_normalizes_tags_and_preserves_multi_word_tags(self):
        self.client.force_login(self.user)
        resp = self.client.post(
            reverse('add_snippet'),
            {
                'title': 'Tag Normalization Test',
                'language': 'python',
                'code': 'x = 1',
                'tags': ' , Python , ,  machine learning  , PYTHON , web dev , Machine Learning , ',
            },
        )
        self.assertRedirects(resp, reverse('dashboard'))
        created = CodeSnippet.objects.get(title='Tag Normalization Test')
        self.assertEqual(created.tags, 'Python, machine learning, web dev')

        # Empty-only commas normalize to blank string
        empty_form = SnippetForm(
            data={
                'title': 'Empty Tags',
                'language': 'python',
                'code': 'x = 2',
                'tags': ' , ,   , ',
            }
        )
        self.assertTrue(empty_form.is_valid())
        self.assertEqual(empty_form.cleaned_data['tags'], '')

    def test_snippet_tags_length_validation_on_add_and_edit(self):
        self.client.force_login(self.user)
        # Raw input over 200 characters fails
        too_long_raw = ', '.join(f'tag{i}' for i in range(60))
        self.assertGreater(len(too_long_raw), MAX_TAGS_LENGTH)

        # Tightly packed tags <= 200 raw chars that exceed 200 chars once formatted with ', '
        packed_tags = ','.join(f't{i:02d}' for i in range(50))
        self.assertEqual(len(packed_tags), 199)

        initial_count = CodeSnippet.objects.count()
        for bad_tags in (too_long_raw, packed_tags):
            with self.subTest(bad_tags_len=len(bad_tags)):
                add_resp = self.client.post(
                    reverse('add_snippet'),
                    {
                        'title': 'Oversized Tags Add',
                        'language': 'python',
                        'code': 'pass',
                        'tags': bad_tags,
                    },
                )
                self.assertEqual(add_resp.status_code, 200)
                self.assertIn('tags', add_resp.context['form'].errors)
                self.assertEqual(CodeSnippet.objects.count(), initial_count)

                edit_resp = self.client.post(
                    reverse('edit_snippet', args=[self.snippet.pk]),
                    {
                        'title': 'Updated Title Should Not Save',
                        'language': 'python',
                        'code': 'pass',
                        'tags': bad_tags,
                    },
                )
                self.assertEqual(edit_resp.status_code, 200)
                self.assertIn('tags', edit_resp.context['form'].errors)
                self.snippet.refresh_from_db()
                self.assertEqual(self.snippet.tags, 'python, original')

    def test_snippet_code_and_description_size_limits_enforced_on_add_and_edit(self):
        self.client.force_login(self.user)
        oversized_code = 'x' * (MAX_CODE_LENGTH + 1)
        oversized_desc = 'd' * (MAX_DESCRIPTION_LENGTH + 1)
        initial_count = CodeSnippet.objects.count()

        add_resp = self.client.post(
            reverse('add_snippet'),
            {
                'title': 'Too Large Add',
                'description': oversized_desc,
                'language': 'python',
                'code': oversized_code,
            },
        )
        self.assertEqual(add_resp.status_code, 200)
        self.assertIn('code', add_resp.context['form'].errors)
        self.assertIn('description', add_resp.context['form'].errors)
        self.assertEqual(CodeSnippet.objects.count(), initial_count)

        edit_resp = self.client.post(
            reverse('edit_snippet', args=[self.snippet.pk]),
            {
                'title': 'Too Large Edit',
                'description': oversized_desc,
                'language': 'python',
                'code': oversized_code,
            },
        )
        self.assertEqual(edit_resp.status_code, 200)
        self.assertIn('code', edit_resp.context['form'].errors)
        self.assertIn('description', edit_resp.context['form'].errors)
        self.snippet.refresh_from_db()
        self.assertEqual(self.snippet.title, 'Original Snippet')
        self.assertEqual(self.snippet.code, 'print("original")')

    def test_snippet_preserves_unicode_and_multiline_code_on_add_and_edit(self):
        self.client.force_login(self.user)
        multiline_unicode = 'def greet():\n    # Café — naïve 🚀\n    return "こんにちは"'
        add_resp = self.client.post(
            reverse('add_snippet'),
            {
                'title': 'Unicode Multiline',
                'language': 'python',
                'code': multiline_unicode,
            },
        )
        self.assertRedirects(add_resp, reverse('dashboard'))
        created = CodeSnippet.objects.get(title='Unicode Multiline')
        self.assertEqual(created.code, multiline_unicode)

        updated_code = f'{multiline_unicode}\n\n# Added second block\nprint(greet())'
        edit_resp = self.client.post(
            reverse('edit_snippet', args=[created.pk]),
            {
                'title': 'Unicode Multiline',
                'language': 'python',
                'code': updated_code,
            },
        )
        self.assertRedirects(edit_resp, reverse('view_snippet', args=[created.pk]))
        created.refresh_from_db()
        self.assertEqual(created.code, updated_code)


class Phase44SecurityHardeningTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='secuser',
            email='secuser@example.com',
            password=self.password,
        )
        self.other_user = User.objects.create_user(
            username='othersec',
            email='othersec@example.com',
            password=self.password,
        )
        self.public_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Public Token Snippet',
            language='python',
            code='print("token")',
            is_public=True,
        )
        self.other_public_snippet = CodeSnippet.objects.create(
            user=self.other_user,
            title='Other Public Snippet',
            language='python',
            code='print("other")',
            is_public=True,
        )
        self.private_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Private Token Snippet',
            language='python',
            code='print("private")',
            is_public=False,
        )

    def test_login_succeeds_below_limit_and_resets_counter_on_success(self):
        max_attempts = settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS
        login_url = reverse('login')

        for _ in range(max_attempts - 1):
            resp = self.client.post(login_url, {'username': 'secuser', 'password': 'wrong'})
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, 'Invalid username or password.')

        # Valid login below the threshold succeeds and resets counter (case/whitespace variants share bucket)
        ok_resp = self.client.post(login_url, {'username': 'secuser', 'password': self.password})
        self.assertRedirects(ok_resp, reverse('dashboard'))

        self.client.logout()
        # Full allowance is restored after successful login reset (even across casing/whitespace attempts)
        for candidate in ('secuser', '  SECUSER ', 'SecUser', 'secuser'):
            resp = self.client.post(login_url, {'username': candidate, 'password': 'wrong'})
            self.assertEqual(resp.status_code, 200)

        second_ok = self.client.post(login_url, {'username': 'secuser', 'password': self.password})
        self.assertRedirects(second_ok, reverse('dashboard'))

    def test_repeated_failed_logins_trigger_rate_limit_without_enumerating_username(self):
        max_attempts = settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS
        login_url = reverse('login')

        for target_username in ('secuser', 'does_not_exist_999'):
            cache.clear()
            statuses = []
            for _ in range(max_attempts):
                resp = self.client.post(login_url, {'username': target_username, 'password': 'wrong'})
                statuses.append(resp.status_code)
                self.assertContains(resp, 'Invalid username or password.')

            self.assertEqual(statuses, [200] * max_attempts)

            blocked_resp = self.client.post(
                login_url,
                {'username': target_username, 'password': self.password},
            )
            self.assertEqual(blocked_resp.status_code, 429)
            self.assertContains(
                blocked_resp,
                'Too many failed login attempts. Please wait a few minutes and try again.',
                status_code=429,
            )

    def test_registration_rate_limit_blocks_excess_posts_without_storing_secrets(self):
        register_url = reverse('register')
        max_attempts = settings.REGISTER_RATE_LIMIT_MAX_ATTEMPTS

        for i in range(max_attempts):
            resp = self.client.post(
                register_url,
                {
                    'username': 'secuser',  # duplicate username -> form invalid
                    'email': f'probe{i}@example.com',
                    'password1': 'SecretProbePass!123',
                    'password2': 'SecretProbePass!123',
                },
            )
            self.assertEqual(resp.status_code, 200)

        # Ensure cache stores no passwords or emails in LocMemCache
        raw_cache_dump = repr(getattr(cache, '_cache', {}))
        self.assertNotIn('SecretProbePass!123', raw_cache_dump)
        self.assertNotIn('probe0@example.com', raw_cache_dump)

        blocked_resp = self.client.post(
            register_url,
            {
                'username': 'fresh_blocked_user',
                'email': 'fresh_blocked@example.com',
                'password1': 'Str0ngTestPass!999',
                'password2': 'Str0ngTestPass!999',
            },
        )
        self.assertEqual(blocked_resp.status_code, 429)
        self.assertContains(
            blocked_resp,
            'Too many registration attempts. Please wait a few minutes and try again.',
            status_code=429,
        )
        self.assertFalse(User.objects.filter(username='fresh_blocked_user').exists())
        # GET /register/ remains accessible
        self.assertEqual(self.client.get(register_url).status_code, 200)

    def test_disabling_and_reenabling_public_share_rotates_token_and_preserves_unrelated(self):
        old_token = self.public_snippet.share_token
        other_token = self.other_public_snippet.share_token

        # Public URL works initially
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[old_token])).status_code,
            200,
        )

        self.client.force_login(self.user)
        # Unrelated edit keeping is_public=True does NOT rotate token
        unrelated_resp = self.client.post(
            reverse('edit_snippet', args=[self.public_snippet.pk]),
            {
                'title': 'Public Token Snippet Edited',
                'description': 'Still public',
                'language': 'python',
                'code': 'print("token edited")',
                'tags': 'python',
                'is_public': 'on',
            },
        )
        self.assertRedirects(unrelated_resp, reverse('view_snippet', args=[self.public_snippet.pk]))
        self.public_snippet.refresh_from_db()
        self.assertEqual(self.public_snippet.share_token, old_token)

        # Disabling sharing invalidates old URL and rotates token
        disable_resp = self.client.post(
            reverse('edit_snippet', args=[self.public_snippet.pk]),
            {
                'title': 'Public Token Snippet Edited',
                'language': 'python',
                'code': 'print("token edited")',
            },
        )
        self.assertRedirects(disable_resp, reverse('view_snippet', args=[self.public_snippet.pk]))
        self.public_snippet.refresh_from_db()
        self.assertFalse(self.public_snippet.is_public)
        self.assertNotEqual(self.public_snippet.share_token, old_token)
        disabled_token = self.public_snippet.share_token

        self.client.logout()
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[old_token])).status_code,
            404,
        )

        # Re-enabling sharing issues another fresh token; old and disabled tokens stay 404
        self.client.force_login(self.user)
        reenable_resp = self.client.post(
            reverse('edit_snippet', args=[self.public_snippet.pk]),
            {
                'title': 'Public Token Snippet Edited',
                'language': 'python',
                'code': 'print("token edited")',
                'is_public': 'on',
            },
        )
        self.assertRedirects(reenable_resp, reverse('view_snippet', args=[self.public_snippet.pk]))
        self.public_snippet.refresh_from_db()
        new_token = self.public_snippet.share_token
        self.assertTrue(self.public_snippet.is_public)
        self.assertNotEqual(new_token, old_token)
        self.assertNotEqual(new_token, disabled_token)

        self.client.logout()
        self.assertEqual(self.client.get(reverse('share_snippet', args=[old_token])).status_code, 404)
        self.assertEqual(self.client.get(reverse('share_snippet', args=[disabled_token])).status_code, 404)
        self.assertEqual(self.client.get(reverse('share_snippet', args=[new_token])).status_code, 200)

        # Private snippet and other user's public snippet remain unaffected
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[self.private_snippet.share_token])).status_code,
            404,
        )
        self.other_public_snippet.refresh_from_db()
        self.assertEqual(self.other_public_snippet.share_token, other_token)
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[other_token])).status_code,
            200,
        )

    def test_logout_invalidates_session_record_and_preserves_csrf_protection(self):
        csrf_client = Client(enforce_csrf_checks=True)
        login_page = csrf_client.get(reverse('login'))
        csrf_token = login_page.cookies['csrftoken'].value

        login_resp = csrf_client.post(
            reverse('login'),
            {
                'username': 'secuser',
                'password': self.password,
                'csrfmiddlewaretoken': csrf_token,
            },
        )
        self.assertRedirects(login_resp, reverse('dashboard'))
        old_session_key = csrf_client.cookies[settings.SESSION_COOKIE_NAME].value
        self.assertTrue(Session.objects.filter(session_key=old_session_key).exists())

        dashboard_page = csrf_client.get(reverse('dashboard'))
        fresh_csrf = dashboard_page.cookies['csrftoken'].value

        # Missing CSRF rejected on logout
        self.assertEqual(csrf_client.post(reverse('logout')).status_code, 403)
        self.assertTrue(Session.objects.filter(session_key=old_session_key).exists())

        # Valid POST logout flushes old session row
        logout_resp = csrf_client.post(
            reverse('logout'),
            {'csrfmiddlewaretoken': fresh_csrf},
        )
        self.assertRedirects(logout_resp, reverse('home'))
        self.assertFalse(Session.objects.filter(session_key=old_session_key).exists())
        self.assertRedirects(
            csrf_client.get(reverse('dashboard')),
            f"{reverse('login')}?next={reverse('dashboard')}",
        )


class Phase441SecurityFollowupTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.superuser = User.objects.create_superuser(
            username='adminsec',
            email='adminsec@example.com',
            password=self.password,
        )
        self.user = User.objects.create_user(
            username='normaluser',
            email='normaluser@example.com',
            password=self.password,
        )
        self.snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Admin Managed Snippet',
            description='Initial description',
            language='python',
            code='print("admin test")',
            tags='admin, security',
            is_public=True,
        )

    def _admin_change_post(self, snippet, *, is_public, title=None):
        change_url = reverse('admin:snippets_codesnippet_change', args=[snippet.pk])
        return self.client.post(
            change_url,
            {
                'title': title or snippet.title,
                'description': snippet.description or '',
                'language': snippet.language,
                'code': snippet.code,
                'tags': snippet.tags,
                'user': snippet.user_id,
                'is_public': 'on' if is_public else '',
            },
        )

    def test_admin_share_token_rotates_on_visibility_changes_and_stays_on_unrelated_edit(self):
        self.client.force_login(self.superuser)
        original_token = self.snippet.share_token

        # Unrelated admin edit while remaining public preserves active token
        resp_unrelated = self._admin_change_post(
            self.snippet,
            is_public=True,
            title='Admin Managed Snippet Renamed',
        )
        self.assertEqual(resp_unrelated.status_code, 302)
        self.snippet.refresh_from_db()
        self.assertTrue(self.snippet.is_public)
        self.assertEqual(self.snippet.share_token, original_token)

        # Public -> Private via admin rotates share_token and invalidates old URL
        resp_disable = self._admin_change_post(self.snippet, is_public=False)
        self.assertEqual(resp_disable.status_code, 302)
        self.snippet.refresh_from_db()
        self.assertFalse(self.snippet.is_public)
        disabled_token = self.snippet.share_token
        self.assertNotEqual(disabled_token, original_token)

        # Private -> Public via admin issues another fresh token; old URLs stay 404
        resp_reenable = self._admin_change_post(self.snippet, is_public=True)
        self.assertEqual(resp_reenable.status_code, 302)
        self.snippet.refresh_from_db()
        self.assertTrue(self.snippet.is_public)
        new_token = self.snippet.share_token
        self.assertNotEqual(new_token, original_token)
        self.assertNotEqual(new_token, disabled_token)

        self.client.logout()
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[original_token])).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[disabled_token])).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[new_token])).status_code,
            200,
        )

    def test_snippet_form_direct_save_rotates_token_via_model_transition(self):
        original_token = self.snippet.share_token
        form = SnippetForm(
            data={
                'title': self.snippet.title,
                'language': self.snippet.language,
                'code': self.snippet.code,
                'is_public': False,
            },
            instance=self.snippet,
        )
        self.assertTrue(form.is_valid())
        updated = form.save()
        self.assertFalse(updated.is_public)
        self.assertNotEqual(updated.share_token, original_token)

    def test_ip_wide_counter_persists_across_successful_login_and_blocks_password_spraying(self):
        login_url = reverse('login')
        ip_limit = settings.LOGIN_RATE_LIMIT_IP_MAX_ATTEMPTS

        # Spray failed attempts across distinct usernames up to IP limit - 1
        half = ip_limit // 2
        for i in range(half):
            resp = self.client.post(
                login_url,
                {'username': f'victim_a_{i}', 'password': 'wrong-password'},
            )
            self.assertEqual(resp.status_code, 200)

        # Successful login on one account resets that username counter, NOT the IP-wide spray counter
        ok_resp = self.client.post(
            login_url,
            {'username': 'normaluser', 'password': self.password},
        )
        self.assertRedirects(ok_resp, reverse('dashboard'))
        self.client.logout()

        # Remaining failed attempts across other usernames still exhaust the IP-wide limit
        for i in range(ip_limit - half):
            resp = self.client.post(
                login_url,
                {'username': f'victim_b_{i}', 'password': 'wrong-password'},
            )
            self.assertEqual(resp.status_code, 200)

        blocked = self.client.post(
            login_url,
            {'username': 'normaluser', 'password': self.password},
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertContains(
            blocked,
            'Too many failed login attempts. Please wait a few minutes and try again.',
            status_code=429,
        )


class Phase45LoggingAndErrorHandlingTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='loguser',
            email='loguser@example.com',
            password=self.password,
        )
        self.raw_code = 'SECRET_API_SAMPLE = "do-not-log-this-code"'
        self.public_snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Logging Test Snippet',
            language='python',
            code=self.raw_code,
            is_public=True,
        )

    def test_logging_configuration_is_valid_and_uses_console_only(self):
        logging_config = settings.LOGGING
        self.assertIn('console', logging_config['handlers'])
        self.assertEqual(
            logging_config['handlers']['console']['class'],
            'logging.StreamHandler',
        )
        for handler_cfg in logging_config['handlers'].values():
            self.assertNotIn('FileHandler', handler_cfg['class'])
        for logger_name in ('django', 'django.request', 'django.security', 'snippets'):
            self.assertIn(logger_name, logging_config['loggers'])

        logging.config.dictConfig(logging_config)

    @override_settings(DEBUG=False, ALLOWED_HOSTS=['testserver'])
    def test_custom_404_response_under_production_debug_false(self):
        resp = self.client.get('/nonexistent-endpoint-phase45/')
        self.assertEqual(resp.status_code, 404)
        html = resp.content.decode('utf-8')
        self.assertIn('Page Not Found (404)', html)
        self.assertIn('Go to Home', html)
        self.assertNotIn('Traceback', html)
        self.assertNotIn('urlpatterns', html)

    @override_settings(DEBUG=False, ALLOWED_HOSTS=['testserver'])
    def test_custom_error_handlers_render_safely_without_leaking_internals(self):
        factory = RequestFactory()
        request = factory.get('/')
        request.user = self.user

        handler400 = import_string(project_urls.handler400)
        handler403 = import_string(project_urls.handler403)
        handler404 = import_string(project_urls.handler404)
        handler500 = import_string(project_urls.handler500)

        cases = [
            (
                handler400,
                SuspiciousOperation('internal-bad-request-detail'),
                400,
                'Bad Request (400)',
            ),
            (
                handler403,
                PermissionDenied('internal-permission-detail'),
                403,
                'Access Denied (403)',
            ),
            (
                handler404,
                Exception('internal-not-found-detail'),
                404,
                'Page Not Found (404)',
            ),
        ]
        for handler, exc, expected_status, expected_heading in cases:
            with self.subTest(status=expected_status):
                resp = handler(request, exception=exc)
                self.assertEqual(resp.status_code, expected_status)
                html = resp.content.decode('utf-8')
                self.assertIn(expected_heading, html)
                self.assertIn('Go to Home', html)
                self.assertNotIn(str(exc), html)
                self.assertNotIn('Traceback', html)
                self.assertNotIn(settings.SECRET_KEY, html)

        # 500 handler must render cleanly without RequestContext/user/base dependencies
        bare_request = factory.get('/')
        resp_500 = handler500(bare_request)
        self.assertEqual(resp_500.status_code, 500)
        html_500 = resp_500.content.decode('utf-8')
        self.assertIn('Unexpected Server Error (500)', html_500)
        self.assertIn('href="/"', html_500)
        self.assertNotIn('Traceback', html_500)
        self.assertNotIn(settings.SECRET_KEY, html_500)

    def test_security_and_lifecycle_logging_excludes_sensitive_values(self):
        # Single ordinary failed login must not emit warning/error logs
        with self.assertNoLogs('snippets.views', level='WARNING'):
            self.client.post(
                reverse('login'),
                {'username': 'loguser', 'password': 'wrong-password'},
            )

        cache.clear()
        with self.assertLogs('snippets.views', level='INFO') as cm:
            # Trigger login rate-limit warning
            for _ in range(settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS + 1):
                self.client.post(
                    reverse('login'),
                    {'username': 'loguser', 'password': 'wrong-password'},
                )

            # Trigger registration rate-limit warning
            for i in range(settings.REGISTER_RATE_LIMIT_MAX_ATTEMPTS + 1):
                self.client.post(
                    reverse('register'),
                    {
                        'username': 'loguser',
                        'email': f'secretmail{i}@example.com',
                        'password1': 'SecretProbePass!123',
                        'password2': 'SecretProbePass!123',
                    },
                )

            # Snippet CRUD + public share view + download + logout
            self.client.force_login(self.user)
            self.client.post(
                reverse('add_snippet'),
                {
                    'title': 'Logged Add',
                    'language': 'python',
                    'code': self.raw_code,
                    'is_public': 'on',
                },
            )
            created = CodeSnippet.objects.get(title='Logged Add')
            share_token_str = str(created.share_token)
            self.client.get(reverse('download_snippet', args=[created.pk]))
            self.client.logout()
            self.client.get(reverse('share_snippet', args=[created.share_token]))

        combined_logs = '\n'.join(cm.output)
        self.assertIn('Login rate limit triggered', combined_logs)
        self.assertIn('Registration rate limit triggered', combined_logs)
        self.assertIn('Snippet created', combined_logs)
        self.assertIn('Snippet downloaded', combined_logs)
        self.assertIn('Public snippet viewed', combined_logs)

        # Confirm sensitive fields never appear in logs
        for forbidden in (
            self.password,
            'wrong-password',
            'SecretProbePass!123',
            'secretmail0@example.com',
            'loguser@example.com',
            self.raw_code,
            share_token_str,
            settings.SECRET_KEY,
        ):
            self.assertNotIn(forbidden, combined_logs)


class Phase46PaginationAndPerformanceTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='pageruser',
            email='pager@example.com',
            password=self.password,
        )
        self.other_user = User.objects.create_user(
            username='otherpager',
            email='otherpager@example.com',
            password=self.password,
        )
        base_time = timezone.now() - timedelta(days=30)
        # Create 25 user snippets with distinct timestamps (00 oldest .. 24 newest)
        self.user_snippets = []
        for i in range(25):
            lang = 'python' if i < 15 else 'rust'
            tags = 'java, batch' if i < 12 else 'javascript, extra'
            desc = 'alpha description' if i < 14 else 'beta description'
            snippet = CodeSnippet.objects.create(
                user=self.user,
                title=f'Alpha Snippet {i:02d}' if i < 14 else f'Beta Snippet {i:02d}',
                description=desc,
                language=lang,
                code=f'print({i})  # large code body',
                tags=tags,
                created_at=base_time + timedelta(minutes=i),
                is_public=(i % 2 == 0),
            )
            self.user_snippets.append(snippet)

        # Create snippets belonging to another user that must stay isolated
        for j in range(5):
            CodeSnippet.objects.create(
                user=self.other_user,
                title=f'Alpha Intruder {j:02d}',
                language='python',
                code='secret = 1',
                tags='java',
                created_at=base_time + timedelta(hours=j),
                is_public=True,
            )

    def test_pagination_splits_pages_newest_first_with_navigation_and_isolation(self):
        self.client.force_login(self.user)
        dashboard_url = reverse('dashboard')

        p1 = self.client.get(dashboard_url)
        self.assertEqual(p1.status_code, 200)
        p1_titles = [s.title for s in p1.context['snippets']]
        self.assertEqual(len(p1_titles), 10)
        self.assertEqual(p1_titles[0], 'Beta Snippet 24')
        self.assertEqual(p1_titles[-1], 'Beta Snippet 15')
        self.assertContains(p1, 'Page 1 of 3')
        self.assertContains(p1, '?page=2')
        self.assertNotContains(p1, 'Alpha Intruder')

        p2 = self.client.get(dashboard_url, {'page': 2})
        self.assertEqual(p2.status_code, 200)
        p2_titles = [s.title for s in p2.context['snippets']]
        self.assertEqual(len(p2_titles), 10)
        self.assertEqual(p2_titles[0], 'Beta Snippet 14')
        self.assertEqual(p2_titles[-1], 'Alpha Snippet 05')
        self.assertContains(p2, 'Page 2 of 3')
        self.assertContains(p2, '?page=1')
        self.assertContains(p2, '?page=3')

        p3 = self.client.get(dashboard_url, {'page': 3})
        self.assertEqual(p3.status_code, 200)
        p3_titles = [s.title for s in p3.context['snippets']]
        self.assertEqual(len(p3_titles), 5)
        self.assertEqual(p3_titles[0], 'Alpha Snippet 04')
        self.assertEqual(p3_titles[-1], 'Alpha Snippet 00')
        self.assertContains(p3, 'Page 3 of 3')
        self.assertContains(p3, '?page=2')
        self.assertNotContains(p3, 'Alpha Intruder')

    def test_filters_preserved_across_paginated_pages(self):
        self.client.force_login(self.user)
        dashboard_url = reverse('dashboard')

        # Search filter: 14 matching 'Alpha Snippet' -> 10 on page 1, 4 on page 2
        s1 = self.client.get(dashboard_url, {'search': 'Alpha'})
        self.assertEqual(len(s1.context['snippets']), 10)
        self.assertContains(s1, 'Page 1 of 2')
        self.assertContains(s1, 'search=Alpha&amp;page=2')

        s2 = self.client.get(dashboard_url, {'search': 'Alpha', 'page': 2})
        self.assertEqual(len(s2.context['snippets']), 4)
        self.assertContains(s2, 'Page 2 of 2')
        self.assertContains(s2, 'search=Alpha&amp;page=1')

        # Language filter: 15 'python' snippets -> 10 on page 1, 5 on page 2
        l1 = self.client.get(dashboard_url, {'language': 'python'})
        self.assertEqual(len(l1.context['snippets']), 10)
        self.assertContains(l1, 'language=python&amp;page=2')
        l2 = self.client.get(dashboard_url, {'language': 'python', 'page': 2})
        self.assertEqual(len(l2.context['snippets']), 5)
        for snippet in l2.context['snippets']:
            self.assertEqual(snippet.language, 'python')

        # Exact tag filter: 12 'java' snippets (excludes 13 'javascript') -> 10 on page 1, 2 on page 2
        t1 = self.client.get(dashboard_url, {'tag': 'java'})
        self.assertEqual(len(t1.context['snippets']), 10)
        self.assertContains(t1, 'tag=java&amp;page=2')
        t2 = self.client.get(dashboard_url, {'tag': 'java', 'page': 2})
        self.assertEqual(len(t2.context['snippets']), 2)
        for snippet in t2.context['snippets']:
            self.assertIn('java', snippet.get_tags_list())

    def test_invalid_page_parameters_and_empty_search_results(self):
        self.client.force_login(self.user)
        dashboard_url = reverse('dashboard')

        for bad_page in ('abc', '-3', '0'):
            with self.subTest(page=bad_page):
                resp = self.client.get(dashboard_url, {'page': bad_page})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.context['snippets'].number, 1)

        out_of_range = self.client.get(dashboard_url, {'page': 999})
        self.assertEqual(out_of_range.status_code, 200)
        self.assertEqual(out_of_range.context['snippets'].number, 3)
        self.assertEqual(len(out_of_range.context['snippets']), 5)

        empty_resp = self.client.get(dashboard_url, {'search': 'no_such_snippet_xyz'})
        self.assertEqual(empty_resp.status_code, 200)
        self.assertEqual(len(empty_resp.context['snippets']), 0)
        self.assertContains(empty_resp, 'No snippets found')
        self.assertNotContains(empty_resp, 'Snippet pagination')

    def test_paginated_dashboard_defers_code_and_avoids_n_plus_1_queries(self):
        self.client.force_login(self.user)
        dashboard_url = reverse('dashboard')

        # Measure queries when rendering 10 snippets on page 1
        with CaptureQueriesContext(connection) as ctx_ten:
            resp_ten = self.client.get(dashboard_url, {'page': 1})
        self.assertEqual(len(resp_ten.context['snippets']), 10)
        for snippet in resp_ten.context['snippets']:
            self.assertIn('code', snippet.get_deferred_fields())

        # Create a 1-snippet user and compare total query count
        single_user = User.objects.create_user(
            username='singlepager',
            email='single@example.com',
            password=self.password,
        )
        CodeSnippet.objects.create(
            user=single_user,
            title='Only Snippet',
            language='python',
            code='print(1)',
        )
        self.client.force_login(single_user)
        with CaptureQueriesContext(connection) as ctx_one:
            resp_one = self.client.get(dashboard_url)
        self.assertEqual(len(resp_one.context['snippets']), 1)

        # Query count remains constant whether rendering 1 or 10 snippets (no N+1)
        self.assertEqual(len(ctx_ten.captured_queries), len(ctx_one.captured_queries))

        snippet_row_queries = [
            q['sql']
            for q in ctx_ten.captured_queries
            if 'FROM "snippets_codesnippet"' in q['sql'] and 'COUNT(*)' not in q['sql']
        ]
        self.assertEqual(len(snippet_row_queries), 1)
        self.assertNotIn('"snippets_codesnippet"."code"', snippet_row_queries[0])
        self.assertIn('LIMIT 10', snippet_row_queries[0])


class CodeSnippetModelTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='modeluser',
            email='model@example.com',
            password='Str0ngTestPass!123',
        )

    def test_str_representation_and_defaults(self):
        snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Binary Search',
            code='def search(): pass',
        )
        self.assertEqual(str(snippet), 'Binary Search - python')
        self.assertEqual(snippet.language, 'python')
        self.assertFalse(snippet.is_public)
        self.assertIsInstance(snippet.share_token, uuid.UUID)

    def test_get_tags_list_handles_normal_whitespace_and_empty_inputs(self):
        normal = CodeSnippet(user=self.user, title='T1', code='x', tags='python, django, web dev')
        messy = CodeSnippet(user=self.user, title='T2', code='x', tags=' ,  alpha , ,  beta  , ')
        empty = CodeSnippet(user=self.user, title='T3', code='x', tags='')
        blank_commas = CodeSnippet(user=self.user, title='T4', code='x', tags=' , ,   ')

        self.assertEqual(normal.get_tags_list(), ['python', 'django', 'web dev'])
        self.assertEqual(messy.get_tags_list(), ['alpha', 'beta'])
        self.assertEqual(empty.get_tags_list(), [])
        self.assertEqual(blank_commas.get_tags_list(), [])

    def test_get_file_extension_all_supported_languages_and_unknown_fallback(self):
        expected_samples = {
            'markup': 'html',
            'cpp': 'cpp',
            'csharp': 'cs',
            'objectivec': 'm',
            'rust': 'rs',
            'yaml': 'yml',
            'powershell': 'ps1',
            'docker': 'dockerfile',
            'makefile': 'mk',
            'text': 'txt',
        }
        for lang, ext in expected_samples.items():
            with self.subTest(language=lang):
                snippet = CodeSnippet(user=self.user, title='Ext', language=lang, code='x')
                self.assertEqual(snippet.get_file_extension(), ext)

        for lang, _ in CodeSnippet.LANGUAGE_CHOICES:
            with self.subTest(all_choice=lang):
                snippet = CodeSnippet(user=self.user, title='All', language=lang, code='x')
                self.assertTrue(snippet.get_file_extension())

        unknown = CodeSnippet(user=self.user, title='Unknown', language='nonexistent_lang', code='x')
        self.assertEqual(unknown.get_file_extension(), 'txt')

    def test_default_ordering_is_newest_first(self):
        base = timezone.now() - timedelta(days=2)
        older = CodeSnippet.objects.create(
            user=self.user, title='Older', code='1', created_at=base
        )
        newer = CodeSnippet.objects.create(
            user=self.user, title='Newer', code='2', created_at=base + timedelta(hours=3)
        )
        newest = CodeSnippet.objects.create(
            user=self.user, title='Newest', code='3', created_at=base + timedelta(hours=6)
        )
        self.assertEqual(list(CodeSnippet.objects.all()), [newest, newer, older])

    def test_model_save_share_token_transitions_and_update_fields(self):
        snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Token Lifecycle',
            code='print(1)',
            is_public=True,
        )
        t1 = snippet.share_token

        # Unrelated update preserves share_token
        snippet.title = 'Token Lifecycle Renamed'
        snippet.save()
        snippet.refresh_from_db()
        self.assertEqual(snippet.share_token, t1)

        # Toggle public -> private with update_fields rotates token too
        snippet.is_public = False
        snippet.save(update_fields=['is_public'])
        snippet.refresh_from_db()
        t2 = snippet.share_token
        self.assertNotEqual(t2, t1)

        # Toggle private -> public rotates to t3
        snippet.is_public = True
        snippet.save()
        snippet.refresh_from_db()
        t3 = snippet.share_token
        self.assertNotEqual(t3, t2)
        self.assertNotEqual(t3, t1)

    def test_model_full_clean_enforces_required_fields_and_language_choices(self):
        invalid = CodeSnippet(user=self.user, title='', language='invalid_choice', code='')
        with self.assertRaises(ValidationError) as ctx:
            invalid.full_clean()
        self.assertIn('title', ctx.exception.message_dict)
        self.assertIn('language', ctx.exception.message_dict)
        self.assertIn('code', ctx.exception.message_dict)

        valid = CodeSnippet(user=self.user, title='Clean Model', language='python', code='pass')
        valid.full_clean()


class SnippetCrudIntegrationTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.user = User.objects.create_user(
            username='crudowner',
            email='crudowner@example.com',
            password=self.password,
        )
        self.snippet = CodeSnippet.objects.create(
            user=self.user,
            title='Initial CRUD Title',
            description='Initial description',
            language='python',
            code='print("init")',
            tags='python, init',
            is_public=False,
        )

    def test_add_snippet_get_and_valid_post_creates_owned_snippet(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse('add_snippet')).status_code, 200)

        resp = self.client.post(
            reverse('add_snippet'),
            {
                'title': 'Created Via View',
                'description': 'Created description',
                'language': 'rust',
                'code': 'fn main() { println!("ok"); }',
                'tags': 'Rust, Systems',
                'is_public': 'on',
            },
        )
        self.assertRedirects(resp, reverse('dashboard'))
        created = CodeSnippet.objects.get(title='Created Via View')
        self.assertEqual(created.user_id, self.user.pk)
        self.assertEqual(created.language, 'rust')
        self.assertEqual(created.tags, 'Rust, Systems')
        self.assertTrue(created.is_public)

    def test_add_snippet_invalid_post_preserves_db_count(self):
        self.client.force_login(self.user)
        before_count = CodeSnippet.objects.count()
        resp = self.client.post(
            reverse('add_snippet'),
            {
                'title': 'Invalid Language Test',
                'language': 'unknown_lang',
                'code': '',
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn('language', resp.context['form'].errors)
        self.assertIn('code', resp.context['form'].errors)
        self.assertEqual(CodeSnippet.objects.count(), before_count)

    def test_edit_snippet_valid_and_invalid_post_updates_or_preserves_db(self):
        self.client.force_login(self.user)
        edit_url = reverse('edit_snippet', args=[self.snippet.pk])
        self.assertEqual(self.client.get(edit_url).status_code, 200)

        # Invalid POST leaves DB state unchanged
        invalid_resp = self.client.post(
            edit_url,
            {'title': '', 'language': 'not_a_language', 'code': ''},
        )
        self.assertEqual(invalid_resp.status_code, 200)
        self.snippet.refresh_from_db()
        self.assertEqual(self.snippet.title, 'Initial CRUD Title')
        self.assertEqual(self.snippet.code, 'print("init")')

        # Valid POST persists edits and redirects to detail view
        old_updated_at = self.snippet.updated_at
        valid_resp = self.client.post(
            edit_url,
            {
                'title': 'Edited CRUD Title',
                'description': 'Edited description',
                'language': 'go',
                'code': 'package main\nfunc main() {}',
                'tags': 'go, cli',
                'is_public': 'on',
            },
        )
        self.assertRedirects(valid_resp, reverse('view_snippet', args=[self.snippet.pk]))
        self.snippet.refresh_from_db()
        self.assertEqual(self.snippet.title, 'Edited CRUD Title')
        self.assertEqual(self.snippet.language, 'go')
        self.assertEqual(self.snippet.tags, 'go, cli')
        self.assertTrue(self.snippet.is_public)
        self.assertGreaterEqual(self.snippet.updated_at, old_updated_at)

    def test_delete_snippet_get_confirmation_and_post_removes_row(self):
        self.client.force_login(self.user)
        delete_url = reverse('delete_snippet', args=[self.snippet.pk])

        confirm_resp = self.client.get(delete_url)
        self.assertEqual(confirm_resp.status_code, 200)
        self.assertContains(confirm_resp, self.snippet.title)
        self.assertTrue(CodeSnippet.objects.filter(pk=self.snippet.pk).exists())

        post_resp = self.client.post(delete_url)
        self.assertRedirects(post_resp, reverse('dashboard'))
        self.assertFalse(CodeSnippet.objects.filter(pk=self.snippet.pk).exists())

    def test_nonexistent_snippet_id_returns_404_across_crud_and_download(self):
        self.client.force_login(self.user)
        missing_pk = 999999
        self.assertEqual(self.client.get(reverse('view_snippet', args=[missing_pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('edit_snippet', args=[missing_pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse('edit_snippet', args=[missing_pk]), {}).status_code, 404)
        self.assertEqual(self.client.get(reverse('delete_snippet', args=[missing_pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse('delete_snippet', args=[missing_pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('download_snippet', args=[missing_pk])).status_code, 404)


class AuthenticationAndAdminAuthorizationTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.active_user = User.objects.create_user(
            username='activeauth',
            email='activeauth@example.com',
            password=self.password,
        )
        self.inactive_user = User.objects.create_user(
            username='inactiveauth',
            email='inactiveauth@example.com',
            password=self.password,
            is_active=False,
        )
        self.staff_user = User.objects.create_user(
            username='staffauth',
            email='staffauth@example.com',
            password=self.password,
            is_staff=True,
        )

    def test_inactive_user_cannot_log_in(self):
        resp = self.client.post(
            reverse('login'),
            {'username': 'inactiveauth', 'password': self.password},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Invalid username or password.')
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_non_staff_redirected_from_admin_while_staff_can_access_admin_index(self):
        admin_index = reverse('admin:index')

        self.client.force_login(self.active_user)
        non_staff_resp = self.client.get(admin_index)
        self.assertRedirects(
            non_staff_resp,
            f"{reverse('admin:login')}?next={admin_index}",
        )

        self.client.force_login(self.staff_user)
        staff_resp = self.client.get(admin_index)
        self.assertEqual(staff_resp.status_code, 200)

        # Admin model fieldsets expose timestamps only on existing snippet edits
        model_admin = CodeSnippetAdmin(CodeSnippet, None)
        rf = RequestFactory()
        req = rf.get('/')
        self.assertEqual(len(model_admin.get_fieldsets(req, obj=None)), 2)
        snippet = CodeSnippet.objects.create(user=self.active_user, title='Admin FS', code='pass')
        self.assertEqual(len(model_admin.get_fieldsets(req, obj=snippet)), 3)

    def test_login_and_register_exact_rate_limit_boundaries(self):
        login_url = reverse('login')
        login_max = settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS
        for attempt in range(1, login_max + 1):
            resp = self.client.post(login_url, {'username': 'activeauth', 'password': 'bad'})
            self.assertEqual(resp.status_code, 200, msg=f'Attempt {attempt} should not be limited yet')

        blocked_login = self.client.post(
            login_url,
            {'username': 'activeauth', 'password': self.password},
        )
        self.assertEqual(blocked_login.status_code, 429)

        cache.clear()
        register_url = reverse('register')
        reg_max = settings.REGISTER_RATE_LIMIT_MAX_ATTEMPTS
        for attempt in range(1, reg_max + 1):
            resp = self.client.post(
                register_url,
                {
                    'username': 'activeauth',  # duplicate username keeps DB clean
                    'email': f'regbound{attempt}@example.com',
                    'password1': 'Str0ngTestPass!123',
                    'password2': 'Str0ngTestPass!123',
                },
            )
            self.assertEqual(resp.status_code, 200, msg=f'Attempt {attempt} should not be limited yet')

        blocked_register = self.client.post(
            register_url,
            {
                'username': 'fresh_after_limit',
                'email': 'fresh_after_limit@example.com',
                'password1': 'Str0ngTestPass!123',
                'password2': 'Str0ngTestPass!123',
            },
        )
        self.assertEqual(blocked_register.status_code, 429)

    def test_safe_next_with_querystring_and_additional_unsafe_next_schemes(self):
        safe_next = f"{reverse('dashboard')}?language=python"
        ok_resp = self.client.post(
            f"{reverse('login')}?next={safe_next}",
            {'username': 'activeauth', 'password': self.password},
        )
        self.assertRedirects(ok_resp, safe_next)

        for unsafe in ('ftp://evil.example/file', '///evil.example/phish'):
            with self.subTest(next_url=unsafe):
                self.client.logout()
                resp = self.client.post(
                    f"{reverse('login')}?next={unsafe}",
                    {'username': 'activeauth', 'password': self.password},
                )
                self.assertRedirects(resp, reverse('dashboard'))


class SharingAndDownloadEdgeTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.password = 'Str0ngTestPass!123'
        self.owner = User.objects.create_user(
            username='shareowner',
            email='shareowner@example.com',
            password=self.password,
        )
        self.multiline_unicode = (
            'def demo():\n'
            '\tvalue = "αβγ & <tag> — 🚀"\n'
            '\treturn value\n'
        )
        self.snippet = CodeSnippet.objects.create(
            user=self.owner,
            title='Download Edge Sample',
            language='python',
            code=self.multiline_unicode,
            is_public=True,
        )

    def test_malformed_and_nonexistent_share_tokens_return_404(self):
        self.assertEqual(self.client.get('/share/not-a-valid-uuid/').status_code, 404)
        self.assertEqual(
            self.client.get(reverse('share_snippet', args=[uuid.uuid4()])).status_code,
            404,
        )

    def test_download_headers_and_exact_multiline_tabbed_unicode_payload(self):
        self.client.force_login(self.owner)
        resp = self.client.get(reverse('download_snippet', args=[self.snippet.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp['Content-Type'], 'text/plain; charset=utf-8')
        self.assertEqual(
            resp['Content-Disposition'],
            'attachment; filename="Download_Edge_Sample.py"',
        )
        self.assertEqual(resp.content.decode('utf-8'), self.multiline_unicode)


class ConfigurationAndErrorSecurityTests(TestCase):
    def test_settings_values_and_log_level_env_fallback(self):
        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY)
        self.assertEqual(settings.SESSION_COOKIE_SAMESITE, 'Lax')
        self.assertEqual(settings.SESSION_COOKIE_AGE, 86400)
        self.assertEqual(
            settings.CACHES['default']['BACKEND'],
            'django.core.cache.backends.locmem.LocMemCache',
        )
        self.assertEqual(settings.DATABASES['default']['OPTIONS'].get('timeout'), 20)

        with os_environ_patch('DJANGO_TEST_LOG_LEVEL', 'debug'):
            self.assertEqual(project_settings._get_log_level('DJANGO_TEST_LOG_LEVEL', 'INFO'), 'DEBUG')
        with os_environ_patch('DJANGO_TEST_LOG_LEVEL', 'NOT_A_LEVEL'):
            self.assertEqual(project_settings._get_log_level('DJANGO_TEST_LOG_LEVEL', 'INFO'), 'INFO')

    def test_production_settings_fail_closed_without_secret_key_or_allowed_hosts(self):
        base_env = os.environ.copy()
        base_env['DJANGO_DEBUG'] = 'False'
        base_env.pop('DJANGO_SECRET_KEY', None)
        base_env.pop('DJANGO_ALLOWED_HOSTS', None)

        no_secret = subprocess.run(
            [sys.executable, '-c', 'import code_snippet_repo.settings'],
            env=base_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(no_secret.returncode, 0)
        self.assertIn('DJANGO_SECRET_KEY', no_secret.stderr)

        with_secret = base_env.copy()
        with_secret['DJANGO_SECRET_KEY'] = 'test-only-subprocess-key-with-sufficient-length-0123456789'
        no_hosts = subprocess.run(
            [sys.executable, '-c', 'import code_snippet_repo.settings'],
            env=with_secret,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(no_hosts.returncode, 0)
        self.assertIn('DJANGO_ALLOWED_HOSTS', no_hosts.stderr)

    def test_csrf_failures_reject_mutations_without_modifying_db_or_leaking_secrets(self):
        user = User.objects.create_user(
            username='csrfuser',
            email='csrfuser@example.com',
            password='Str0ngTestPass!123',
        )
        snippet = CodeSnippet.objects.create(
            user=user, title='CSRF Protected', language='python', code='pass'
        )
        csrf_client = Client(enforce_csrf_checks=True)
        # Obtain valid session + csrftoken via real login first
        login_get = csrf_client.get(reverse('login'))
        token = login_get.cookies['csrftoken'].value
        csrf_client.post(
            reverse('login'),
            {'username': 'csrfuser', 'password': 'Str0ngTestPass!123', 'csrfmiddlewaretoken': token},
        )

        # POST mutations missing csrfmiddlewaretoken must return 403 and keep DB unchanged
        before_count = CodeSnippet.objects.count()
        add_403 = csrf_client.post(
            reverse('add_snippet'),
            {'title': 'Should Fail CSRF', 'language': 'python', 'code': 'x = 1'},
        )
        edit_403 = csrf_client.post(
            reverse('edit_snippet', args=[snippet.pk]),
            {'title': 'Hijacked', 'language': 'python', 'code': 'x = 2'},
        )
        del_403 = csrf_client.post(reverse('delete_snippet', args=[snippet.pk]))

        for resp in (add_403, edit_403, del_403):
            self.assertEqual(resp.status_code, 403)
            body = resp.content.decode('utf-8')
            self.assertNotIn(settings.SECRET_KEY, body)
            self.assertNotIn('Traceback', body)

        self.assertEqual(CodeSnippet.objects.count(), before_count)
        snippet.refresh_from_db()
        self.assertEqual(snippet.title, 'CSRF Protected')

    @override_settings(DEBUG=False, ALLOWED_HOSTS=['testserver'])
    def test_anonymous_error_pages_render_safe_navigation_without_leakage(self):
        rf = RequestFactory()
        request = rf.get('/')
        request.user = AnonymousUser()

        handler403 = import_string(project_urls.handler403)
        resp_403 = handler403(request, exception=PermissionDenied('hidden-internal-reason'))
        self.assertEqual(resp_403.status_code, 403)
        html_403 = resp_403.content.decode('utf-8')
        self.assertIn('Access Denied (403)', html_403)
        self.assertIn('Login', html_403)
        self.assertIn('Go to Home', html_403)
        self.assertNotIn('hidden-internal-reason', html_403)


class os_environ_patch:
    """Small context manager to temporarily override a single os.environ key in tests."""

    def __init__(self, key, value):
        self.key = key
        self.value = value
        self.previous = None

    def __enter__(self):
        self.previous = os.environ.get(self.key)
        os.environ[self.key] = self.value

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.previous is None:
            os.environ.pop(self.key, None)
        else:
            os.environ[self.key] = self.previous
