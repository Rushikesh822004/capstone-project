from django.contrib import admin
from .models import BugRecallNotification, CodeSnippet, SavedSnippet, SnippetTestCase, SnippetVersion

@admin.register(CodeSnippet)
class CodeSnippetAdmin(admin.ModelAdmin):
    list_display = ('title', 'language', 'user', 'is_public', 'created_at', 'updated_at')
    list_filter = ('language', 'is_public', 'created_at')
    search_fields = ('title', 'description', 'language', 'tags', 'user__username')
    ordering = ('-created_at',)
    list_per_page = 20
    date_hierarchy = 'created_at'
    readonly_fields = (
        'share_token',
        'verification_code_hash',
        'verification_suite_hash',
        'verified_at',
        'created_at',
        'updated_at',
    )

    fieldsets = (
        ('Snippet Info', {
            'fields': ('title', 'description', 'language', 'code', 'tags')
        }),
        ('Ownership & Visibility', {
            'fields': ('user', 'is_public', 'share_token')
        }),
    )

    def get_fieldsets(self, request, obj=None):
        """
        Add verification status & timestamps section ONLY when editing existing object.
        """
        if obj:
            return self.fieldsets + (
                ('Timestamps & Verification', {
                    'fields': (
                        'verification_code_hash',
                        'verification_suite_hash',
                        'verified_at',
                        'created_at',
                        'updated_at',
                    ),
                }),
            )
        return self.fieldsets


@admin.register(SnippetTestCase)
class SnippetTestCaseAdmin(admin.ModelAdmin):
    list_display = ('id', 'snippet', 'is_required', 'last_status', 'created_at', 'last_run_at')
    list_filter = ('is_required', 'last_status', 'created_at')
    search_fields = ('snippet__title', 'snippet__user__username')
    ordering = ('-created_at',)
    readonly_fields = ('last_status', 'last_actual_output', 'last_error_message', 'last_run_at', 'created_at', 'updated_at')


@admin.register(SnippetVersion)
class SnippetVersionAdmin(admin.ModelAdmin):
    list_display = ('id', 'snippet', 'version_number', 'author', 'is_bug_fix', 'was_public', 'created_at')
    list_filter = ('is_bug_fix', 'was_public', 'language', 'created_at')
    search_fields = ('title', 'fix_notes', 'snippet__title', 'author__username')
    ordering = ('-created_at', '-version_number')
    readonly_fields = (
        'snippet',
        'version_number',
        'author',
        'title',
        'description',
        'language',
        'code',
        'tags',
        'is_bug_fix',
        'fix_notes',
        'was_public',
        'created_at',
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(SavedSnippet)
class SavedSnippetAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'title', 'source_snippet', 'saved_version', 'has_backup', 'updated_at')
    list_filter = ('language', 'has_backup', 'created_at')
    search_fields = ('title', 'user__username', 'source_author_name')
    ordering = ('-updated_at',)


@admin.register(BugRecallNotification)
class BugRecallNotificationAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'snippet_title_snapshot', 'target_version', 'is_read', 'accepted_at', 'created_at')
    list_filter = ('is_read', 'created_at')
    search_fields = ('snippet_title_snapshot', 'user__username')
    ordering = ('-created_at',)
