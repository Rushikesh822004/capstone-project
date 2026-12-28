import hashlib
import json
import logging
import re
from urllib.parse import urlencode
from django.conf import settings
from django.core.cache import cache
from django.core.paginator import Paginator
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, authenticate, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.exceptions import SuspiciousFileOperation
from django.db import transaction
from django.http import Http404, HttpResponse, JsonResponse
from django.db.models import Count, Exists, OuterRef, Q
from django.urls import reverse
from django.utils import timezone
from django.utils.http import content_disposition_header, url_has_allowed_host_and_scheme
from django.utils.text import get_valid_filename
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from .models import BugRecallNotification, CodeSnippet, SavedSnippet, SnippetTestCase, SnippetVersion
from .forms import SavedSnippetEditForm, SearchByExampleForm, SnippetForm, SnippetTestCaseForm, UserRegisterForm
from .services.bug_recall import (
    accept_bug_fix_update,
    build_structured_diff,
    dispatch_bug_fix_notifications,
    ensure_initial_version,
    record_snippet_version,
    recover_previous_saved_version,
    save_public_snippet_to_library,
)
from .services.example_search import (
    attach_matching_examples,
    search_public_snippets_by_example,
)
from .services.secret_scanner import compute_scan_digest, scan_code_for_secrets
from .services.verification import (
    EXECUTION_TIMEOUT_MS,
    MAX_TEST_OUTPUT_CHARS,
    build_verification_challenge,
    evaluate_and_record_verification,
    get_verification_summary,
)


PRISM_LANGUAGES = CodeSnippet.LANGUAGE_CHOICES
logger = logging.getLogger(__name__)


def _get_client_ip(request):
    # Use REMOTE_ADDR rather than user-controlled forwarding headers.
    return request.META.get('REMOTE_ADDR') or 'unknown'


def _build_rate_limit_key(prefix, *parts):
    raw_key = '|'.join(parts)
    digest = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    return f'{prefix}:{digest}'


def _is_rate_limited(key, max_attempts):
    return (cache.get(key) or 0) >= max_attempts


def _record_rate_limit_attempt(key, window_seconds):
    if cache.add(key, 1, timeout=window_seconds):
        return 1
    try:
        return cache.incr(key)
    except ValueError:
        cache.set(key, 1, timeout=window_seconds)
        return 1


@require_GET
def home(request):
    return render(request, 'snippets/home.html', {'supported_languages': CodeSnippet.LANGUAGE_CHOICES})


@require_http_methods(['GET', 'POST'])
def register(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if request.method == 'POST':
        client_ip = _get_client_ip(request)
        reg_key = _build_rate_limit_key('register_ip', client_ip)
        max_attempts = getattr(settings, 'REGISTER_RATE_LIMIT_MAX_ATTEMPTS', 10)
        window_seconds = getattr(settings, 'REGISTER_RATE_LIMIT_WINDOW_SECONDS', 600)
        if _is_rate_limited(reg_key, max_attempts):
            logger.warning('Registration rate limit triggered (ip=%s)', client_ip)
            messages.error(request, 'Too many registration attempts. Please wait a few minutes and try again.')
            return render(request, 'snippets/register.html', {'form': UserRegisterForm()}, status=429)

        _record_rate_limit_attempt(reg_key, window_seconds)
        form = UserRegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            username = form.cleaned_data.get('username')
            logger.info('User account registered (user_id=%s)', user.pk)
            messages.success(request, f'Account created for {username}! You can now log in.')
            return redirect('login')
    else:
        form = UserRegisterForm()
    return render(request, 'snippets/register.html', {'form': form})


@require_http_methods(['GET', 'POST'])
def user_login(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if request.method == 'POST':
        username = request.POST.get('username', '')
        password = request.POST.get('password')
        normalized_username = username.strip().lower()
        client_ip = _get_client_ip(request)
        user_ip_key = _build_rate_limit_key('login_fail_user', client_ip, normalized_username)
        ip_key = _build_rate_limit_key('login_fail_ip', client_ip)

        max_user_attempts = getattr(settings, 'LOGIN_RATE_LIMIT_MAX_ATTEMPTS', 5)
        max_ip_attempts = getattr(settings, 'LOGIN_RATE_LIMIT_IP_MAX_ATTEMPTS', 20)
        window_seconds = getattr(settings, 'LOGIN_RATE_LIMIT_WINDOW_SECONDS', 300)

        user_limited = _is_rate_limited(user_ip_key, max_user_attempts)
        ip_limited = _is_rate_limited(ip_key, max_ip_attempts)
        if user_limited or ip_limited:
            scope = 'user_ip' if user_limited else 'ip'
            logger.warning('Login rate limit triggered (ip=%s, scope=%s)', client_ip, scope)
            messages.error(request, 'Too many failed login attempts. Please wait a few minutes and try again.')
            return render(request, 'snippets/login.html', status=429)

        user = authenticate(request, username=username, password=password)
        if user is not None:
            # Clear only the (IP, normalized_username) counter; keep ip_key as an
            # aggregate anti-password-spraying counter across accounts for this IP.
            cache.delete(user_ip_key)
            login(request, user)
            logger.info('User login succeeded (user_id=%s)', user.pk)
            next_url = request.POST.get('next') or request.GET.get('next')
            if next_url and url_has_allowed_host_and_scheme(
                url=next_url,
                allowed_hosts={request.get_host()},
                require_https=request.is_secure(),
            ):
                return redirect(next_url)
            return redirect('dashboard')
        else:
            _record_rate_limit_attempt(user_ip_key, window_seconds)
            _record_rate_limit_attempt(ip_key, window_seconds)
            messages.error(request, 'Invalid username or password.')
    return render(request, 'snippets/login.html')


@require_POST
def user_logout(request):
    user_id = request.user.pk if request.user.is_authenticated else None
    logout(request)
    if user_id is not None:
        logger.info('User logged out (user_id=%s)', user_id)
    messages.success(request, 'You have been logged out successfully.')
    return redirect('home')


@require_GET
@login_required
def dashboard(request):
    search_query = request.GET.get('search', '').strip()
    language_filter = request.GET.get('language', '').strip()
    tag_filter = request.GET.get('tag', '').strip()

    # Filter only user's snippets and defer full code payloads not shown on dashboard cards
    snippets = (
        CodeSnippet.objects.filter(user=request.user)
        .defer('code')
        .annotate(
            has_required_tests=Exists(
                SnippetTestCase.objects.filter(snippet=OuterRef('pk'), is_required=True)
            ),
            has_unpassed_required_tests=Exists(
                SnippetTestCase.objects.filter(
                    snippet=OuterRef('pk'),
                    is_required=True,
                ).exclude(last_status=SnippetTestCase.STATUS_PASSED)
            ),
        )
    )

    # Search filter
    if search_query:
        snippets = snippets.filter(
            Q(title__icontains=search_query) |
            Q(description__icontains=search_query) |
            Q(tags__icontains=search_query)
        )

    # Language filter
    if language_filter:
        snippets = snippets.filter(language=language_filter)

    # Exact comma-delimited tag filter (case-insensitive)
    if tag_filter:
        exact_tag_pattern = rf'(^|,)\s*{re.escape(tag_filter)}\s*(,|$)'
        snippets = snippets.filter(tags__iregex=exact_tag_pattern)

    per_page = max(1, getattr(settings, 'DASHBOARD_SNIPPETS_PER_PAGE', 10))
    paginator = Paginator(snippets, per_page)
    try:
        page_number = int(request.GET.get('page', 1))
    except (TypeError, ValueError):
        page_number = 1
    if page_number < 1:
        page_number = 1
    page_obj = paginator.get_page(page_number)

    filter_params = {}
    if search_query:
        filter_params['search'] = search_query
    if language_filter:
        filter_params['language'] = language_filter
    if tag_filter:
        filter_params['tag'] = tag_filter

    displayed = list(page_obj.object_list)
    page_public = sum(1 for item in displayed if item.is_public)
    page_tested = sum(1 for item in displayed if item.is_verified_display)
    summary_counts = {
        'matching_total': page_obj.paginator.count,
        'page_count': len(displayed),
        'page_public': page_public,
        'page_private': len(displayed) - page_public,
        'page_tested': page_tested,
    }

    context = {
        'snippets': page_obj,
        'page_obj': page_obj,
        'all_languages': PRISM_LANGUAGES,
        'search_query': search_query,
        'language_filter': language_filter,
        'tag_filter': tag_filter,
        'filter_querystring': urlencode(filter_params),
        'dashboard_stats': summary_counts,
    }
    return render(request, 'snippets/dashboard.html', context)


@require_GET
@login_required
def user_profile(request):
    """Read-only user profile with snippet, library, and recent activity summaries."""
    user = request.user
    snippet_stats = CodeSnippet.objects.filter(user=user).aggregate(
        total_snippets=Count('id'),
        public_snippets=Count('id', filter=Q(is_public=True)),
        private_snippets=Count('id', filter=Q(is_public=False)),
        browser_tested_snippets=Count(
            'id',
            filter=Q(language='javascript', verified_at__isnull=False) & ~Q(verification_code_hash=''),
        ),
    )
    saved_count = SavedSnippet.objects.filter(user=user).count()
    recall_stats = BugRecallNotification.objects.filter(user=user).aggregate(
        total_alerts=Count('id'),
        unread_alerts=Count('id', filter=Q(is_read=False)),
    )
    top_languages = list(
        CodeSnippet.objects.filter(user=user)
        .values('language')
        .annotate(total=Count('id'))
        .order_by('-total', 'language')[:6]
    )
    lang_labels = dict(CodeSnippet.LANGUAGE_CHOICES)
    for row in top_languages:
        row['label'] = lang_labels.get(row['language'], row['language'])

    recent_snippets = list(
        CodeSnippet.objects.filter(user=user)
        .only('id', 'title', 'language', 'is_public', 'updated_at', 'created_at')
        .order_by('-updated_at')[:5]
    )
    recent_saved = list(
        SavedSnippet.objects.filter(user=user)
        .only('id', 'title', 'language', 'source_author_name', 'updated_at', 'created_at')
        .order_by('-updated_at')[:5]
    )

    return render(
        request,
        'snippets/profile.html',
        {
            'profile_user': user,
            'snippet_stats': snippet_stats,
            'saved_count': saved_count,
            'recall_stats': recall_stats,
            'top_languages': top_languages,
            'recent_snippets': recent_snippets,
            'recent_saved': recent_saved,
        },
    )


def _handle_safe_share_submission(request, form):
    """
    Validate public sharing against the Safe Share Check secret scanner.

    Returns ``(should_save, force_private, warning_context)``.
    """
    if request.POST.get('save_private') == '1':
        return True, True, {}

    if not form.cleaned_data.get('is_public'):
        return True, False, {}

    code = form.cleaned_data.get('code', '')
    description = form.cleaned_data.get('description') or ''
    findings = scan_code_for_secrets(code, description)
    if not findings:
        return True, False, {}

    current_digest = compute_scan_digest(code, description)
    submitted_digest = request.POST.get('safe_share_scan_digest', '')
    confirmed = request.POST.get('confirm_public_share') in {'1', 'on', 'true'}

    if confirmed and submitted_digest == current_digest:
        logger.info(
            'Safe Share Check confirmed public sharing (user_id=%s, findings=%s)',
            request.user.pk,
            len(findings),
        )
        return True, False, {}

    logger.warning(
        'Safe Share Check paused public sharing (user_id=%s, findings=%s)',
        request.user.pk,
        len(findings),
    )

    safe_share_error = None
    if confirmed and submitted_digest != current_digest:
        safe_share_error = (
            'The snippet changed after the previous scan, so it was re-scanned. '
            'Please review the updated findings and confirm again.'
        )
    elif request.POST.get('confirm_public_submit') == '1' and not confirmed:
        safe_share_error = (
            'Please check the confirmation box above before sharing publicly, '
            'or save the snippet as private instead.'
        )

    return False, False, {
        'safe_share_findings': findings,
        'safe_share_scan_digest': current_digest,
        'safe_share_error': safe_share_error,
    }


@require_http_methods(['GET', 'POST'])
@login_required
def add_snippet(request):
    extra_context = {}
    if request.method == 'POST':
        form = SnippetForm(request.POST)
        if form.is_valid():
            should_save, force_private, warning_context = _handle_safe_share_submission(request, form)
            if should_save:
                with transaction.atomic():
                    snippet = form.save(commit=False)
                    snippet.user = request.user
                    if force_private:
                        snippet.is_public = False
                    snippet.save()
                    ensure_initial_version(snippet)
                logger.info(
                    'Snippet created (snippet_pk=%s, user_id=%s, is_public=%s)',
                    snippet.pk,
                    request.user.pk,
                    snippet.is_public,
                )
                if force_private:
                    messages.success(request, '🔒 Code snippet saved privately.')
                else:
                    messages.success(request, '✅ Code snippet added successfully!')
                return redirect('dashboard')
            extra_context.update(warning_context)
    else:
        form = SnippetForm()

    return render(request, 'snippets/add_snippet.html', {'form': form, **extra_context})


@require_http_methods(['GET', 'POST'])
@login_required
def edit_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    ensure_initial_version(snippet)
    extra_context = {}

    if request.method == 'POST':
        form = SnippetForm(request.POST, instance=snippet)
        if form.is_valid():
            should_save, force_private, warning_context = _handle_safe_share_submission(request, form)
            if should_save:
                is_bug_fix = bool(form.cleaned_data.get('is_bug_fix')) and not force_private
                fix_notes = form.cleaned_data.get('fix_notes') or ''
                with transaction.atomic():
                    updated = form.save(commit=False)
                    if force_private:
                        updated.is_public = False
                    updated.save()
                    version, version_created = record_snippet_version(
                        updated,
                        author=request.user,
                        is_bug_fix=is_bug_fix,
                        fix_notes=fix_notes,
                    )
                    notified_count = 0
                    if version_created and is_bug_fix and updated.is_public:
                        notified_count = dispatch_bug_fix_notifications(updated, version)

                logger.info(
                    'Snippet updated (snippet_pk=%s, user_id=%s, is_public=%s, version=%s, is_bug_fix=%s, notified=%s)',
                    updated.pk,
                    request.user.pk,
                    updated.is_public,
                    version.version_number if version else 0,
                    is_bug_fix,
                    notified_count,
                )
                if force_private:
                    messages.success(request, '🔒 Code snippet saved privately.')
                elif version_created and is_bug_fix and updated.is_public:
                    messages.success(
                        request,
                        f'🛠️ Bug-fix version v{version.version_number} published ({notified_count} library saver{"" if notified_count == 1 else "s"} notified).',
                    )
                else:
                    messages.success(request, '✏️ Code snippet updated successfully!')
                return redirect('view_snippet', pk=snippet.pk)
            extra_context.update(warning_context)
    else:
        form = SnippetForm(instance=snippet)

    return render(
        request,
        'snippets/edit_snippet.html',
        {'form': form, 'snippet': snippet, **extra_context},
    )


def _build_snippet_detail_verification_context(snippet, user_id=None, *, include_runner=False):
    test_cases = list(snippet.test_cases.all())
    verification_summary = get_verification_summary(snippet)
    context = {
        'test_cases': test_cases,
        'verification_summary': verification_summary,
        'test_case_form': SnippetTestCaseForm() if include_runner else None,
        'runner_config': None,
    }
    if include_runner and verification_summary['supported'] and test_cases and user_id is not None:
        context['runner_config'] = {
            'snippetId': snippet.pk,
            'language': snippet.language,
            'code': snippet.code,
            'verifyUrl': reverse('verify_snippet', args=[snippet.pk]),
            'challenge': build_verification_challenge(snippet, user_id),
            'timeoutMs': EXECUTION_TIMEOUT_MS,
            'maxOutputChars': MAX_TEST_OUTPUT_CHARS,
            'testCases': [
                {
                    'id': tc.pk,
                    'inputData': tc.input_data,
                    'isRequired': tc.is_required,
                }
                for tc in test_cases
            ],
        }
    return context


@require_GET
@login_required
def view_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    ensure_initial_version(snippet)
    verification_context = _build_snippet_detail_verification_context(
        snippet,
        user_id=request.user.pk,
        include_runner=True,
    )
    versions = list(snippet.versions.select_related('author'))
    return render(
        request,
        'snippets/view_snippet.html',
        {'snippet': snippet, 'versions': versions, **verification_context},
    )


@require_POST
@login_required
def add_test_case(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    form = SnippetTestCaseForm(request.POST)
    if form.is_valid():
        test_case = form.save(commit=False)
        test_case.snippet = snippet
        test_case.save()
        logger.info(
            'Test case added (snippet_pk=%s, test_case_pk=%s, user_id=%s, is_required=%s)',
            snippet.pk,
            test_case.pk,
            request.user.pk,
            test_case.is_required,
        )
        messages.success(request, '✅ Test case added.')
        return redirect(f"{reverse('view_snippet', args=[snippet.pk])}#test-cases")

    verification_context = _build_snippet_detail_verification_context(
        snippet,
        user_id=request.user.pk,
        include_runner=True,
    )
    verification_context['test_case_form'] = form
    verification_context['expand_add_test_form'] = True
    return render(
        request,
        'snippets/view_snippet.html',
        {'snippet': snippet, **verification_context},
        status=400,
    )


@require_http_methods(['GET', 'POST'])
@login_required
def edit_test_case(request, pk, test_pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    test_case = get_object_or_404(SnippetTestCase, pk=test_pk, snippet=snippet)
    if request.method == 'POST':
        form = SnippetTestCaseForm(request.POST, instance=test_case)
        if form.is_valid():
            form.save()
            logger.info(
                'Test case updated (snippet_pk=%s, test_case_pk=%s, user_id=%s)',
                snippet.pk,
                test_case.pk,
                request.user.pk,
            )
            messages.success(request, '✏️ Test case updated.')
            return redirect(f"{reverse('view_snippet', args=[snippet.pk])}#test-cases")
    else:
        form = SnippetTestCaseForm(instance=test_case)

    return render(
        request,
        'snippets/edit_test_case.html',
        {'snippet': snippet, 'test_case': test_case, 'form': form},
    )


@require_POST
@login_required
def delete_test_case(request, pk, test_pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    test_case = get_object_or_404(SnippetTestCase, pk=test_pk, snippet=snippet)
    deleted_pk = test_case.pk
    test_case.delete()
    logger.info(
        'Test case deleted (snippet_pk=%s, test_case_pk=%s, user_id=%s)',
        snippet.pk,
        deleted_pk,
        request.user.pk,
    )
    messages.success(request, '🗑️ Test case deleted.')
    return redirect(f"{reverse('view_snippet', args=[snippet.pk])}#test-cases")


@require_POST
@login_required
def verify_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    try:
        payload = json.loads(request.body.decode('utf-8')) if request.body else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JsonResponse({'error': 'Invalid JSON verification payload.'}, status=400)

    if not isinstance(payload, dict):
        return JsonResponse({'error': 'Verification payload must be a JSON object.'}, status=400)

    try:
        result = evaluate_and_record_verification(
            snippet,
            user_id=request.user.pk,
            challenge_token=payload.get('challenge'),
            submitted_results=payload.get('results'),
        )
    except ValueError as exc:
        logger.warning(
            'Snippet verification rejected (snippet_pk=%s, user_id=%s)',
            snippet.pk,
            request.user.pk,
        )
        return JsonResponse({'error': str(exc)}, status=400)

    logger.info(
        'Snippet verification recorded (snippet_pk=%s, user_id=%s, verified=%s)',
        snippet.pk,
        request.user.pk,
        result['verified'],
    )
    return JsonResponse(result, status=200)


@require_http_methods(['GET', 'POST'])
@login_required
def delete_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    if request.method == 'POST':
        snippet_pk = snippet.pk
        snippet.delete()
        logger.info('Snippet deleted (snippet_pk=%s, user_id=%s)', snippet_pk, request.user.pk)
        messages.success(request, '🗑️ Code snippet deleted successfully!')
        return redirect('dashboard')
    return render(request, 'snippets/delete_snippet.html', {'snippet': snippet})


WINDOWS_RESERVED_FILENAMES = frozenset({
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
})
MAX_DOWNLOAD_STEM_LENGTH = 100


def _build_safe_download_filename(snippet):
    raw_title = re.sub(r'[\x00-\x1f\x7f/\\]+', '_', snippet.title or '')
    try:
        stem = get_valid_filename(raw_title)
    except SuspiciousFileOperation:
        logger.warning('Sanitized suspicious download filename (snippet_pk=%s)', snippet.pk)
        stem = ''
    stem = re.sub(r'\.{2,}', '_', stem)
    is_reserved_prefix = bool(stem) and stem.split('.')[0].strip('._-').upper() in WINDOWS_RESERVED_FILENAMES
    stem = stem.replace('.', '_').strip('._-')
    if is_reserved_prefix or stem.upper() in WINDOWS_RESERVED_FILENAMES:
        stem = f'snippet_{stem}' if stem else f'snippet_{snippet.pk}'
    stem = stem[:MAX_DOWNLOAD_STEM_LENGTH].rstrip('._-')
    if not stem:
        stem = f'snippet_{snippet.pk}'
    return f'{stem}.{snippet.get_file_extension()}'


@require_GET
@login_required
def download_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    response = HttpResponse(snippet.code, content_type='text/plain; charset=utf-8')
    filename = _build_safe_download_filename(snippet)
    response['Content-Disposition'] = content_disposition_header(True, filename)
    logger.info('Snippet downloaded (snippet_pk=%s, user_id=%s)', snippet.pk, request.user.pk)
    return response


@require_GET
def share_snippet(request, token):
    snippet = get_object_or_404(CodeSnippet, share_token=token, is_public=True)
    logger.info('Public snippet viewed (snippet_pk=%s)', snippet.pk)
    ensure_initial_version(snippet)
    verification_context = _build_snippet_detail_verification_context(
        snippet,
        include_runner=False,
    )
    public_versions = list(snippet.versions.filter(was_public=True).select_related('author'))
    is_saved_in_library = False
    saved_entry = None
    if request.user.is_authenticated:
        saved_entry = SavedSnippet.objects.filter(
            user=request.user,
            source_snippet=snippet,
        ).first()
        is_saved_in_library = saved_entry is not None
    return render(
        request,
        'snippets/share_snippet.html',
        {
            'snippet': snippet,
            'public_versions': public_versions,
            'is_saved_in_library': is_saved_in_library,
            'saved_entry': saved_entry,
            **verification_context,
        },
    )


def _select_compare_versions(versions, from_raw, to_raw):
    """Safely select two versions for diff comparison from an already authorized version list."""
    if len(versions) < 2:
        return None, None, None
    by_number = {v.version_number: v for v in versions}
    sorted_desc = sorted(versions, key=lambda v: v.version_number, reverse=True)
    to_ver = sorted_desc[0]
    from_ver = sorted_desc[1]

    try:
        if from_raw:
            parsed_from = int(from_raw)
            if parsed_from in by_number:
                from_ver = by_number[parsed_from]
        if to_raw:
            parsed_to = int(to_raw)
            if parsed_to in by_number:
                to_ver = by_number[parsed_to]
    except (TypeError, ValueError):
        pass

    diff_data = build_structured_diff(
        from_ver.code,
        to_ver.code,
        from_label=f'v{from_ver.version_number}',
        to_label=f'v{to_ver.version_number}',
    )
    return from_ver, to_ver, diff_data


@require_GET
@login_required
def snippet_versions(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    ensure_initial_version(snippet)
    versions = list(snippet.versions.select_related('author'))
    from_ver, to_ver, diff_data = _select_compare_versions(
        versions,
        request.GET.get('from_v'),
        request.GET.get('to_v'),
    )
    return render(
        request,
        'snippets/snippet_versions.html',
        {
            'snippet': snippet,
            'versions': versions,
            'from_version': from_ver,
            'to_version': to_ver,
            'diff_data': diff_data,
            'is_public_view': False,
        },
    )


@require_GET
@login_required
def snippet_version_detail(request, pk, version_number):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    version = get_object_or_404(SnippetVersion, snippet=snippet, version_number=version_number)
    return render(
        request,
        'snippets/snippet_version_detail.html',
        {'snippet': snippet, 'version': version},
    )


@require_GET
def public_snippet_versions(request, token):
    snippet = get_object_or_404(CodeSnippet, share_token=token, is_public=True)
    versions = list(snippet.versions.filter(was_public=True).select_related('author'))
    from_ver, to_ver, diff_data = _select_compare_versions(
        versions,
        request.GET.get('from_v'),
        request.GET.get('to_v'),
    )
    return render(
        request,
        'snippets/snippet_versions.html',
        {
            'snippet': snippet,
            'versions': versions,
            'from_version': from_ver,
            'to_version': to_ver,
            'diff_data': diff_data,
            'is_public_view': True,
        },
    )


@require_GET
def explore_snippets(request):
    search_query = request.GET.get('search', '').strip()
    language_filter = request.GET.get('language', '').strip()
    is_example_mode = (
        request.GET.get('mode') == 'example'
        or 'example_output' in request.GET
        or 'example_input' in request.GET
    )

    snippets_qs = (
        CodeSnippet.objects.filter(is_public=True)
        .select_related('user')
        .defer('code')
        .annotate(
            has_required_tests=Exists(
                SnippetTestCase.objects.filter(snippet=OuterRef('pk'), is_required=True)
            ),
            has_unpassed_required_tests=Exists(
                SnippetTestCase.objects.filter(
                    snippet=OuterRef('pk'),
                    is_required=True,
                ).exclude(last_status=SnippetTestCase.STATUS_PASSED)
            ),
        )
    )

    per_page = max(1, getattr(settings, 'DASHBOARD_SNIPPETS_PER_PAGE', 10))
    try:
        page_number = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_number = 1

    filter_params = {}
    if is_example_mode:
        example_form = SearchByExampleForm(request.GET)
        if example_form.is_valid():
            ex_input = example_form.cleaned_data.get('example_input') or ''
            ex_output = example_form.cleaned_data.get('example_output') or ''
            ex_lang = example_form.cleaned_data.get('example_language') or ''
            snippets_qs = search_public_snippets_by_example(
                snippets_qs,
                ex_input,
                ex_output,
                language=ex_lang,
            )
            page_obj = Paginator(snippets_qs, per_page).get_page(page_number)
            attach_matching_examples(page_obj, ex_input, ex_output)
            filter_params = {
                'mode': 'example',
                'example_input': ex_input,
                'example_output': ex_output,
            }
            if ex_lang:
                filter_params['example_language'] = ex_lang
        else:
            page_obj = Paginator(CodeSnippet.objects.none(), per_page).get_page(1)
            filter_params = {'mode': 'example'}
    else:
        example_form = SearchByExampleForm()
        if search_query:
            snippets_qs = snippets_qs.filter(
                Q(title__icontains=search_query)
                | Q(description__icontains=search_query)
                | Q(tags__icontains=search_query)
            )
            filter_params['search'] = search_query
        if language_filter:
            snippets_qs = snippets_qs.filter(language=language_filter)
            filter_params['language'] = language_filter
        page_obj = Paginator(snippets_qs.order_by('-updated_at', '-id'), per_page).get_page(page_number)

    saved_source_ids = set()
    if request.user.is_authenticated:
        page_ids = [item.pk for item in page_obj]
        if page_ids:
            saved_source_ids = set(
                SavedSnippet.objects.filter(
                    user=request.user,
                    source_snippet_id__in=page_ids,
                ).values_list('source_snippet_id', flat=True)
            )

    return render(
        request,
        'snippets/explore.html',
        {
            'snippets': page_obj,
            'page_obj': page_obj,
            'all_languages': PRISM_LANGUAGES,
            'search_query': search_query,
            'language_filter': language_filter,
            'search_mode': 'example' if is_example_mode else 'browse',
            'example_form': example_form,
            'filter_querystring': urlencode(filter_params),
            'saved_source_ids': saved_source_ids,
        },
    )


@require_POST
@login_required
def save_to_library(request, token):
    source = get_object_or_404(CodeSnippet, share_token=token, is_public=True)
    saved, created = save_public_snippet_to_library(request.user, source)
    if created:
        logger.info(
            'Snippet saved to library (saved_pk=%s, source_pk=%s, user_id=%s)',
            saved.pk,
            source.pk,
            request.user.pk,
        )
        messages.success(request, '📚 Saved to My Library.')
    else:
        messages.info(request, '📚 This snippet is already in your library.')

    next_url = request.POST.get('next', '')
    if next_url and url_has_allowed_host_and_scheme(
        url=next_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return redirect(next_url)
    return redirect('my_library')


@require_GET
@login_required
def my_library(request):
    search_query = request.GET.get('search', '').strip()
    language_filter = request.GET.get('language', '').strip()

    saved_qs = (
        SavedSnippet.objects.filter(user=request.user)
        .select_related('source_snippet', 'source_snippet__user', 'saved_version', 'previous_saved_version')
        .prefetch_related('recall_notifications__target_version', 'recall_notifications__source_snippet')
    )
    if search_query:
        saved_qs = saved_qs.filter(
            Q(title__icontains=search_query)
            | Q(description__icontains=search_query)
            | Q(tags__icontains=search_query)
        )
    if language_filter:
        saved_qs = saved_qs.filter(language=language_filter)

    per_page = max(1, getattr(settings, 'DASHBOARD_SNIPPETS_PER_PAGE', 10))
    paginator = Paginator(saved_qs, per_page)
    try:
        page_number = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_number = 1
    page_obj = paginator.get_page(page_number)

    for saved in page_obj:
        pending_notif = None
        if saved.is_source_available:
            for notif in saved.recall_notifications.all():
                if (
                    notif.accepted_at is None
                    and notif.target_version_id != saved.saved_version_id
                    and notif.is_accessible
                ):
                    pending_notif = notif
                    break
        saved.active_recall_notification = pending_notif

    filter_params = {}
    if search_query:
        filter_params['search'] = search_query
    if language_filter:
        filter_params['language'] = language_filter

    return render(
        request,
        'snippets/my_library.html',
        {
            'saved_snippets': page_obj,
            'page_obj': page_obj,
            'all_languages': PRISM_LANGUAGES,
            'search_query': search_query,
            'language_filter': language_filter,
            'filter_querystring': urlencode(filter_params),
        },
    )


@require_GET
@login_required
def view_saved_snippet(request, saved_pk):
    saved = get_object_or_404(
        SavedSnippet.objects.select_related('source_snippet', 'source_snippet__user', 'saved_version', 'previous_saved_version'),
        pk=saved_pk,
        user=request.user,
    )
    active_notif = None
    if saved.is_source_available:
        candidate = (
            BugRecallNotification.objects.filter(
                user=request.user,
                saved_snippet=saved,
                accepted_at__isnull=True,
            )
            .select_related('source_snippet', 'target_version')
            .first()
        )
        if candidate and candidate.is_accessible and candidate.target_version_id != saved.saved_version_id:
            active_notif = candidate

    return render(
        request,
        'snippets/view_saved_snippet.html',
        {'saved': saved, 'active_recall_notification': active_notif},
    )


@require_http_methods(['GET', 'POST'])
@login_required
def edit_saved_snippet(request, saved_pk):
    saved = get_object_or_404(SavedSnippet, pk=saved_pk, user=request.user)
    if request.method == 'POST':
        form = SavedSnippetEditForm(request.POST, instance=saved)
        if form.is_valid():
            form.save()
            logger.info('Saved library snippet updated (saved_pk=%s, user_id=%s)', saved.pk, request.user.pk)
            messages.success(request, '✏️ Your saved library copy has been updated.')
            return redirect('view_saved_snippet', saved_pk=saved.pk)
    else:
        form = SavedSnippetEditForm(instance=saved)

    return render(request, 'snippets/edit_saved_snippet.html', {'saved': saved, 'form': form})


@require_POST
@login_required
def recover_saved_snippet(request, saved_pk):
    saved = get_object_or_404(SavedSnippet, pk=saved_pk, user=request.user)
    try:
        recover_previous_saved_version(saved)
    except ValueError as exc:
        messages.warning(request, str(exc))
    else:
        logger.info('Saved library copy recovered (saved_pk=%s, user_id=%s)', saved.pk, request.user.pk)
        messages.success(request, '↩️ Restored your previous saved version.')
    return redirect('view_saved_snippet', saved_pk=saved.pk)


@require_POST
@login_required
def remove_from_library(request, saved_pk):
    saved = get_object_or_404(SavedSnippet, pk=saved_pk, user=request.user)
    deleted_pk = saved.pk
    saved.delete()
    logger.info('Saved snippet removed from library (saved_pk=%s, user_id=%s)', deleted_pk, request.user.pk)
    messages.success(request, '🗑️ Removed snippet from My Library.')
    return redirect('my_library')


@require_GET
@login_required
def notifications_list(request):
    notifications_qs = BugRecallNotification.objects.filter(user=request.user).select_related(
        'source_snippet',
        'saved_snippet',
        'saved_snippet__saved_version',
        'previous_version',
        'target_version',
    )
    per_page = max(1, getattr(settings, 'NOTIFICATIONS_PER_PAGE', getattr(settings, 'DASHBOARD_SNIPPETS_PER_PAGE', 10)))
    paginator = Paginator(notifications_qs, per_page)
    try:
        page_number = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_number = 1
    page_obj = paginator.get_page(page_number)

    return render(
        request,
        'snippets/notifications.html',
        {'notifications': page_obj, 'page_obj': page_obj},
    )


@require_POST
@login_required
def mark_notification_read(request, notif_pk):
    notif = get_object_or_404(BugRecallNotification, pk=notif_pk, user=request.user)
    if not notif.is_read:
        notif.is_read = True
        notif.read_at = timezone.now()
        notif.save(update_fields=['is_read', 'read_at'])
    return redirect('notifications')


@require_POST
@login_required
def mark_all_notifications_read(request):
    now = timezone.now()
    BugRecallNotification.objects.filter(user=request.user, is_read=False).update(
        is_read=True,
        read_at=now,
    )
    messages.success(request, 'All notifications marked as read.')
    return redirect('notifications')


@require_GET
@login_required
def review_bug_fix_update(request, notif_pk):
    notif = get_object_or_404(
        BugRecallNotification.objects.select_related(
            'source_snippet',
            'source_snippet__user',
            'saved_snippet',
            'previous_version',
            'target_version',
        ),
        pk=notif_pk,
        user=request.user,
    )
    if not notif.is_accessible:
        raise Http404('Bug-fix update is no longer publicly accessible.')

    saved = notif.saved_snippet
    target_version = notif.target_version
    code_diff = build_structured_diff(
        saved.code,
        target_version.code,
        from_label='Your Saved Copy',
        to_label=f'Bug Fix v{target_version.version_number}',
    )
    author_diff = None
    if notif.previous_version is not None and saved.has_local_edits:
        author_diff = build_structured_diff(
            notif.previous_version.code,
            target_version.code,
            from_label=f'Original v{notif.previous_version.version_number}',
            to_label=f'Bug Fix v{target_version.version_number}',
        )

    return render(
        request,
        'snippets/review_bug_fix.html',
        {
            'notification': notif,
            'saved': saved,
            'target_version': target_version,
            'code_diff': code_diff,
            'author_diff': author_diff,
        },
    )


@require_POST
@login_required
def accept_bug_fix_update_view(request, notif_pk):
    notif = get_object_or_404(
        BugRecallNotification.objects.select_related(
            'source_snippet',
            'saved_snippet',
            'target_version',
        ),
        pk=notif_pk,
        user=request.user,
    )
    if not notif.is_accessible:
        raise Http404('Bug-fix update is no longer publicly accessible.')

    if request.POST.get('confirm_update') not in {'1', 'on', 'true'}:
        messages.error(
            request,
            'Please confirm that you reviewed the diff before applying the bug-fix update.',
        )
        return redirect('review_bug_fix_update', notif_pk=notif.pk)

    saved = accept_bug_fix_update(notif)
    logger.info(
        'Bug-fix update accepted (notif_pk=%s, saved_pk=%s, target_version_pk=%s, user_id=%s)',
        notif.pk,
        saved.pk,
        notif.target_version_id,
        request.user.pk,
    )
    messages.success(
        request,
        f'✅ Updated your saved copy to v{notif.target_version.version_number}. Your previous copy was preserved for recovery.',
    )
    return redirect('view_saved_snippet', saved_pk=saved.pk)
