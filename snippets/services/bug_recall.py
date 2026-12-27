import difflib
from django.db import IntegrityError, transaction
from django.utils import timezone

from snippets.models import BugRecallNotification, SavedSnippet, SnippetVersion


def ensure_initial_version(snippet):
    """Return the latest SnippetVersion for a snippet, creating v1 if none exist yet."""
    if not snippet or not snippet.pk:
        return None
    latest = snippet.versions.order_by('-version_number').first()
    if latest is not None:
        return latest

    with transaction.atomic():
        latest = snippet.versions.select_for_update().order_by('-version_number').first()
        if latest is not None:
            return latest
        return SnippetVersion.objects.create(
            snippet=snippet,
            version_number=1,
            author=snippet.user,
            title=snippet.title,
            description=snippet.description or '',
            language=snippet.language,
            code=snippet.code,
            tags=snippet.tags or '',
            is_bug_fix=False,
            fix_notes='',
            was_public=bool(snippet.is_public),
            created_at=snippet.created_at,
        )


def has_meaningful_snippet_changes(snippet, latest_version):
    """Return True when title, description, language, code, or tags differ from latest_version."""
    if latest_version is None:
        return True
    return (
        snippet.code != latest_version.code
        or snippet.title != latest_version.title
        or (snippet.description or '') != (latest_version.description or '')
        or snippet.language != latest_version.language
        or (snippet.tags or '') != (latest_version.tags or '')
    )


def record_snippet_version(snippet, *, author, is_bug_fix=False, fix_notes=''):
    """
    Create an immutable SnippetVersion when meaningful snippet fields changed.

    Returns ``(version, created)``.
    """
    latest = ensure_initial_version(snippet)
    if not has_meaningful_snippet_changes(snippet, latest):
        return latest, False

    clean_notes = (fix_notes or '').strip()[:500]
    with transaction.atomic():
        locked_latest = snippet.versions.order_by('-version_number').first()
        next_number = (locked_latest.version_number + 1) if locked_latest else 1
        version = SnippetVersion.objects.create(
            snippet=snippet,
            version_number=next_number,
            author=author,
            title=snippet.title,
            description=snippet.description or '',
            language=snippet.language,
            code=snippet.code,
            tags=snippet.tags or '',
            is_bug_fix=bool(is_bug_fix),
            fix_notes=clean_notes if is_bug_fix else '',
            was_public=bool(snippet.is_public),
        )
    return version, True


def dispatch_bug_fix_notifications(snippet, target_version):
    """
    Notify users who saved a previous version when a public bug-fix version is published.

    Returns count of notifications created.
    """
    if (
        not snippet
        or not snippet.is_public
        or not target_version
        or not target_version.is_bug_fix
        or not target_version.was_public
    ):
        return 0

    already_notified_user_ids = set(
        BugRecallNotification.objects.filter(target_version=target_version)
        .values_list('user_id', flat=True)
    )
    saved_qs = (
        SavedSnippet.objects.filter(source_snippet=snippet)
        .exclude(user_id=snippet.user_id)
        .exclude(saved_version=target_version)
        .exclude(user_id__in=already_notified_user_ids)
        .select_related('saved_version')
    )

    notifications = [
        BugRecallNotification(
            user_id=saved.user_id,
            source_snippet=snippet,
            saved_snippet=saved,
            previous_version=saved.saved_version,
            target_version=target_version,
            snippet_title_snapshot=snippet.title,
        )
        for saved in saved_qs
    ]
    if not notifications:
        return 0

    before_count = BugRecallNotification.objects.filter(target_version=target_version).count()
    BugRecallNotification.objects.bulk_create(
        notifications,
        ignore_conflicts=True,
    )
    after_count = BugRecallNotification.objects.filter(target_version=target_version).count()
    return max(0, after_count - before_count)


def save_public_snippet_to_library(user, source_snippet):
    """
    Save a copy of a public snippet into ``user``'s library without duplicates.

    Returns ``(saved_snippet, created)``.
    """
    if not source_snippet or not source_snippet.is_public:
        raise ValueError('Only public snippets can be saved to your library.')

    existing = SavedSnippet.objects.filter(
        user=user,
        source_snippet=source_snippet,
    ).first()
    if existing is not None:
        return existing, False

    ensure_initial_version(source_snippet)
    version_snapshot = (
        source_snippet.versions.filter(was_public=True)
        .order_by('-version_number')
        .first()
    )
    if version_snapshot is None:
        version_snapshot = ensure_initial_version(source_snippet)

    try:
        with transaction.atomic():
            saved = SavedSnippet.objects.create(
                user=user,
                source_snippet=source_snippet,
                source_author_name=source_snippet.user.username if source_snippet.user else '',
                saved_version=version_snapshot,
                title=version_snapshot.title,
                description=version_snapshot.description or '',
                language=version_snapshot.language,
                code=version_snapshot.code,
                tags=version_snapshot.tags or '',
            )
            return saved, True
    except IntegrityError:
        existing = SavedSnippet.objects.filter(
            user=user,
            source_snippet=source_snippet,
        ).first()
        if existing is not None:
            return existing, False
        raise


def build_structured_diff(old_text, new_text, *, from_label='Saved Copy', to_label='New Version'):
    """Build autoescape-safe line diff rows using Python's difflib."""
    old_lines = (old_text or '').splitlines()
    new_lines = (new_text or '').splitlines()
    diff_iter = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=from_label,
        tofile=to_label,
        n=3,
        lineterm='',
    )
    rows = []
    added_count = 0
    removed_count = 0
    for line in diff_iter:
        if line.startswith('--- ') or line.startswith('+++ '):
            rows.append({'kind': 'header', 'text': line})
        elif line.startswith('@@ '):
            rows.append({'kind': 'hunk', 'text': line})
        elif line.startswith('+'):
            added_count += 1
            rows.append({'kind': 'add', 'text': line})
        elif line.startswith('-'):
            removed_count += 1
            rows.append({'kind': 'remove', 'text': line})
        else:
            rows.append({'kind': 'context', 'text': line})
    return {
        'rows': rows,
        'added_count': added_count,
        'removed_count': removed_count,
        'has_changes': bool(rows),
    }


def accept_bug_fix_update(notification):
    """
    Explicitly apply a bug-fix update to the user's SavedSnippet while backing up the prior copy.
    """
    if not notification or not notification.is_accessible:
        raise ValueError('This bug-fix update is no longer publicly available.')

    target_version = notification.target_version
    now = timezone.now()
    with transaction.atomic():
        saved = SavedSnippet.objects.select_for_update().get(pk=notification.saved_snippet_id)
        saved.previous_saved_version = saved.saved_version
        saved.previous_title = saved.title
        saved.previous_description = saved.description
        saved.previous_language = saved.language
        saved.previous_code = saved.code
        saved.previous_tags = saved.tags
        saved.has_backup = True

        saved.saved_version = target_version
        saved.title = target_version.title
        saved.description = target_version.description or ''
        saved.language = target_version.language
        saved.code = target_version.code
        saved.tags = target_version.tags or ''
        saved.save()

        notification.is_read = True
        notification.read_at = notification.read_at or now
        notification.accepted_at = now
        notification.save(update_fields=['is_read', 'read_at', 'accepted_at'])
    return saved


def recover_previous_saved_version(saved_snippet):
    """Restore the preserved previous saved version (including prior local customizations)."""
    if not saved_snippet or not saved_snippet.has_backup:
        raise ValueError('No previous saved copy is available to recover.')

    with transaction.atomic():
        locked = SavedSnippet.objects.select_for_update().get(pk=saved_snippet.pk)
        if not locked.has_backup:
            raise ValueError('No previous saved copy is available to recover.')

        prev_ver = locked.saved_version
        prev_title = locked.title
        prev_desc = locked.description
        prev_lang = locked.language
        prev_code = locked.code
        prev_tags = locked.tags

        locked.saved_version = locked.previous_saved_version
        locked.title = locked.previous_title or locked.title
        locked.description = locked.previous_description
        locked.language = locked.previous_language or locked.language
        locked.code = locked.previous_code
        locked.tags = locked.previous_tags

        locked.previous_saved_version = prev_ver
        locked.previous_title = prev_title
        locked.previous_description = prev_desc
        locked.previous_language = prev_lang
        locked.previous_code = prev_code
        locked.previous_tags = prev_tags
        locked.has_backup = True
        locked.save()
    return locked
