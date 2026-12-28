from django.contrib.auth.models import User
from django.db.models import Count, Q
from .models import (
    BugRecallNotification,
    CodeSnippet,
    SavedSnippet,
    SnippetTestCase,
    SnippetVersion,
)


def unread_recall_badge(request):
    """Return unread Bug Recall alert count badge for Unfold sidebar."""
    count = BugRecallNotification.objects.filter(is_read=False).count()
    return str(count) if count > 0 else None


def dashboard_callback(request, context):
    """Populate SaaS KPI cards and operational tables for the Unfold admin dashboard."""
    snippet_counts = CodeSnippet.objects.aggregate(
        total=Count('id'),
        public=Count('id', filter=Q(is_public=True)),
        private=Count('id', filter=Q(is_public=False)),
        browser_tested=Count(
            'id',
            filter=Q(language='javascript', verified_at__isnull=False) & ~Q(verification_code_hash=''),
        ),
    )
    user_count = User.objects.count()
    staff_count = User.objects.filter(is_staff=True).count()
    saved_count = SavedSnippet.objects.count()
    version_count = SnippetVersion.objects.count()
    testcase_count = SnippetTestCase.objects.count()
    unread_recalls = BugRecallNotification.objects.filter(is_read=False).count()
    total_recalls = BugRecallNotification.objects.count()

    kpis = [
        {
            'title': 'Total Code Snippets',
            'metric': snippet_counts['total'],
            'subtitle': f"{snippet_counts['public']} public · {snippet_counts['private']} private",
            'icon': 'code',
        },
        {
            'title': 'Registered Users',
            'metric': user_count,
            'subtitle': f'{staff_count} staff member{"" if staff_count == 1 else "s"}',
            'icon': 'group',
        },
        {
            'title': 'Library Saves & Versions',
            'metric': saved_count,
            'subtitle': f'{version_count} immutable snapshot{"" if version_count == 1 else "s"}',
            'icon': 'bookmarks',
        },
        {
            'title': 'Bug Recall & Tests',
            'metric': unread_recalls,
            'subtitle': f'{total_recalls} total alerts · {testcase_count} test cases ({snippet_counts["browser_tested"]} tested)',
            'icon': 'notifications_active',
        },
    ]

    lang_labels = dict(CodeSnippet.LANGUAGE_CHOICES)
    language_rows = [
        [
            lang_labels.get(row['language'], row['language']),
            row['total'],
            row['public_total'],
        ]
        for row in (
            CodeSnippet.objects.values('language')
            .annotate(total=Count('id'), public_total=Count('id', filter=Q(is_public=True)))
            .order_by('-total', 'language')[:6]
        )
    ]

    recent_snippet_rows = [
        [
            s.title,
            s.get_language_display(),
            s.user.username,
            'Public' if s.is_public else 'Private',
            s.updated_at.strftime('%Y-%m-%d %H:%M'),
        ]
        for s in CodeSnippet.objects.select_related('user').defer('code').order_by('-updated_at')[:6]
    ]

    context.update({
        'admin_kpis': kpis,
        'admin_language_table': {
            'headers': ['Language', 'Total Snippets', 'Public'],
            'rows': language_rows,
        },
        'admin_recent_table': {
            'headers': ['Title', 'Language', 'Owner', 'Visibility', 'Updated'],
            'rows': recent_snippet_rows,
        },
    })
    return context
