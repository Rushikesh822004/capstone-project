from django.contrib import admin
from .models import CodeSnippet

@admin.register(CodeSnippet)
class CodeSnippetAdmin(admin.ModelAdmin):
    list_display = ('title', 'language', 'user', 'is_public', 'created_at', 'updated_at')
    list_filter = ('language', 'is_public', 'created_at')
    search_fields = ('title', 'description', 'language', 'tags', 'user__username')
    ordering = ('-created_at',)
    list_per_page = 20
    date_hierarchy = 'created_at'
    readonly_fields = ('share_token', 'created_at', 'updated_at')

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
        Add timestamps section ONLY when editing existing object
        """
        if obj:
            return self.fieldsets + (
                ('Timestamps', {
                    'fields': ('created_at', 'updated_at'),
                }),
            )
        return self.fieldsets
