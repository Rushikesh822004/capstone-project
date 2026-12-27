from .models import BugRecallNotification


def unread_notifications(request):
    """Provide the authenticated user's unread Bug Recall notification count to templates."""
    user = getattr(request, 'user', None)
    if user is not None and user.is_authenticated:
        count = BugRecallNotification.objects.filter(user=user, is_read=False).count()
    else:
        count = 0
    return {'unread_bug_recall_count': count}
