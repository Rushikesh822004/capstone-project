from django.contrib import admin
from django.contrib.auth.admin import GroupAdmin as BaseGroupAdmin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.models import Group, User
from unfold.admin import ModelAdmin
from unfold.decorators import display
from unfold.forms import AdminPasswordChangeForm, UserChangeForm, UserCreationForm
from .models import BugRecallNotification, CodeSnippet, SavedSnippet, SnippetTestCase, SnippetVersion


admin.site.unregister(User)
admin.site.unregister(Group)


@admin.register(User)
class UserAdmin(BaseUserAdmin, ModelAdmin):
    form = UserChangeForm
    add_form = UserCreationForm
    change_password_form = AdminPasswordChangeForm
    list_display = ('username', 'email', 'show_role_badge', 'is_active', 'date_joined', 'last_login')
    list_filter = ('is_staff', 'is_superuser', 'is_active', 'date_joined')
    search_fields = ('username', 'email', 'first_name', 'last_name')
    ordering = ('-date_joined',)

    @display(
        description='Role',
        label={
            'Superuser': 'danger',
            'Staff': 'info',
            'Member': 'success',
        },
    )
    def show_role_badge(self, obj):
        if obj.is_superuser:
            return 'Superuser'
        if obj.is_staff:
            return 'Staff'
        return 'Member'


@admin.register(Group)
class GroupAdmin(BaseGroupAdmin, ModelAdmin):
    search_fields = ('name',)


@admin.register(CodeSnippet)
class CodeSnippetAdmin(ModelAdmin):
    list_display = ('title', 'language', 'user', 'show_visibility', 'show_browser_tested', 'created_at', 'updated_at')
    list_filter = ('language', 'is_public', 'created_at')
    list_select_related = ('user',)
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

    @display(
        description='Visibility',
        label={
            'Public': 'success',
            'Private': 'warning',
        },
    )
    def show_visibility(self, obj):
        return 'Public' if obj.is_public else 'Private'

    @display(
        description='Browser Status',
        label={
            'Browser-tested': 'info',
            'Not tested': 'secondary',
        },
    )
    def show_browser_tested(self, obj):
        return 'Browser-tested' if obj.verified_at and obj.verification_code_hash else 'Not tested'


@admin.register(SnippetTestCase)
class SnippetTestCaseAdmin(ModelAdmin):
    list_display = ('id', 'snippet', 'is_required', 'show_status', 'created_at', 'last_run_at')
    list_filter = ('is_required', 'last_status', 'created_at')
    list_select_related = ('snippet', 'snippet__user')
    search_fields = ('snippet__title', 'snippet__user__username')
    ordering = ('-created_at',)
    readonly_fields = (
        'normalized_input_hash',
        'normalized_expected_hash',
        'last_status',
        'last_actual_output',
        'last_error_message',
        'last_run_at',
        'created_at',
        'updated_at',
    )

    @display(
        description='Last Status',
        label={
            'Passed': 'success',
            'Failed': 'danger',
            'Error': 'warning',
            'Not Run': 'secondary',
        },
    )
    def show_status(self, obj):
        return obj.get_last_status_display()


@admin.register(SnippetVersion)
class SnippetVersionAdmin(ModelAdmin):
    list_display = ('id', 'snippet', 'version_number', 'author', 'show_fix_flag', 'was_public', 'created_at')
    list_filter = ('is_bug_fix', 'was_public', 'language', 'created_at')
    list_select_related = ('snippet', 'author')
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

    @display(
        description='Type',
        label={
            'Bug Fix': 'warning',
            'Snapshot': 'info',
        },
    )
    def show_fix_flag(self, obj):
        return 'Bug Fix' if obj.is_bug_fix else 'Snapshot'

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(SavedSnippet)
class SavedSnippetAdmin(ModelAdmin):
    list_display = ('id', 'user', 'title', 'language', 'source_snippet', 'saved_version', 'has_backup', 'updated_at')
    list_filter = ('language', 'has_backup', 'created_at')
    list_select_related = ('user', 'source_snippet', 'saved_version')
    search_fields = ('title', 'user__username', 'source_author_name')
    ordering = ('-updated_at',)


@admin.register(BugRecallNotification)
class BugRecallNotificationAdmin(ModelAdmin):
    list_display = ('id', 'user', 'snippet_title_snapshot', 'target_version', 'show_read_state', 'accepted_at', 'created_at')
    list_filter = ('is_read', 'created_at')
    list_select_related = ('user', 'source_snippet', 'target_version')
    search_fields = ('snippet_title_snapshot', 'user__username')
    ordering = ('-created_at',)

    @display(
        description='State',
        label={
            'Unread': 'danger',
            'Read': 'success',
        },
    )
    def show_read_state(self, obj):
        return 'Read' if obj.is_read else 'Unread'
