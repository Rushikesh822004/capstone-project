import hashlib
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
from django.http import HttpResponse
from django.db.models import Q
from django.utils.http import content_disposition_header, url_has_allowed_host_and_scheme
from django.utils.text import get_valid_filename
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from .models import CodeSnippet
from .forms import UserRegisterForm, SnippetForm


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
    snippets = CodeSnippet.objects.filter(user=request.user).defer('code')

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

    context = {
        'snippets': page_obj,
        'page_obj': page_obj,
        'all_languages': PRISM_LANGUAGES,
        'search_query': search_query,
        'language_filter': language_filter,
        'tag_filter': tag_filter,
        'filter_querystring': urlencode(filter_params),
    }
    return render(request, 'snippets/dashboard.html', context)


@require_http_methods(['GET', 'POST'])
@login_required
def add_snippet(request):
    if request.method == 'POST':
        form = SnippetForm(request.POST)
        if form.is_valid():
            snippet = form.save(commit=False)
            snippet.user = request.user
            snippet.save()
            logger.info('Snippet created (snippet_pk=%s, user_id=%s, is_public=%s)', snippet.pk, request.user.pk, snippet.is_public)
            messages.success(request, '✅ Code snippet added successfully!')
            return redirect('dashboard')
    else:
        form = SnippetForm()

    return render(request, 'snippets/add_snippet.html', {'form': form})


@require_http_methods(['GET', 'POST'])
@login_required
def edit_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)

    if request.method == 'POST':
        form = SnippetForm(request.POST, instance=snippet)
        if form.is_valid():
            updated = form.save()
            logger.info('Snippet updated (snippet_pk=%s, user_id=%s, is_public=%s)', updated.pk, request.user.pk, updated.is_public)
            messages.success(request, '✏️ Code snippet updated successfully!')
            return redirect('view_snippet', pk=snippet.pk)
    else:
        form = SnippetForm(instance=snippet)

    return render(request, 'snippets/edit_snippet.html', {'form': form, 'snippet': snippet})


@require_GET
@login_required
def view_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    return render(request, 'snippets/view_snippet.html', {'snippet': snippet})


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
    return render(request, 'snippets/share_snippet.html', {'snippet': snippet})
