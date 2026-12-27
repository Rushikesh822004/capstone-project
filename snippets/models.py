from django.core.exceptions import ValidationError
from .services.example_search import compute_example_hash
from django.db import models
from django.db.models import Q
from django.contrib.auth.models import User
from django.utils import timezone
import uuid


class CodeSnippet(models.Model):
    LANGUAGE_CHOICES = [
        ("markup", "HTML / XML"),
        ("css", "CSS"),
        ("javascript", "JavaScript"),
        ("typescript", "TypeScript"),
        ("jsx", "JSX"),
        ("tsx", "TSX"),
        ("python", "Python"),
        ("java", "Java"),
        ("c", "C"),
        ("cpp", "C++"),
        ("csharp", "C#"),
        ("objectivec", "Objective-C"),
        ("go", "Go"),
        ("rust", "Rust"),
        ("sql", "SQL"),
        ("json", "JSON"),
        ("bash", "Bash"),
        ("shell", "Shell"),
        ("sh", "sh"),
        ("markdown", "Markdown"),
        ("ruby", "Ruby"),
        ("php", "PHP"),
        ("kotlin", "Kotlin"),
        ("scala", "Scala"),
        ("yaml", "YAML"),
        ("ini", "INI"),
        ("docker", "Dockerfile"),
        ("r", "R"),
        ("matlab", "MATLAB"),
        ("julia", "Julia"),
        ("perl", "Perl"),
        ("lua", "Lua"),
        ("powershell", "PowerShell"),
        ("graphql", "GraphQL"),
        ("makefile", "Makefile"),
        ("text", "Plain Text"),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='snippets')
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, null=True)
    language = models.CharField(max_length=50, choices=LANGUAGE_CHOICES, default='python')
    code = models.TextField()
    tags = models.CharField(max_length=200, blank=True, help_text="Comma-separated tags")
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)
    is_public = models.BooleanField(default=False)
    share_token = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    verification_code_hash = models.CharField(max_length=64, blank=True, default='')
    verification_suite_hash = models.CharField(max_length=64, blank=True, default='')
    verified_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at'], name='snippet_user_created_idx'),
            models.Index(fields=['user', 'language', '-created_at'], name='snippet_user_lang_created_idx'),
        ]

    def save(self, *args, **kwargs):
        """Rotate share_token on visibility changes and invalidate verification when code or language changes."""
        should_reset_test_runs = False
        if not self._state.adding and self.pk is not None:
            previous = (
                CodeSnippet.objects.filter(pk=self.pk)
                .values('is_public', 'code', 'language')
                .first()
            )
            if previous is not None:
                update_fields = kwargs.get('update_fields')
                extra_fields = set()

                if previous['is_public'] != self.is_public:
                    self.share_token = uuid.uuid4()
                    extra_fields.add('share_token')

                if previous['code'] != self.code or previous['language'] != self.language:
                    self.verification_code_hash = ''
                    self.verification_suite_hash = ''
                    self.verified_at = None
                    extra_fields.update({
                        'verification_code_hash',
                        'verification_suite_hash',
                        'verified_at',
                    })
                    should_reset_test_runs = True

                if update_fields is not None and extra_fields:
                    kwargs['update_fields'] = set(update_fields) | extra_fields

        super().save(*args, **kwargs)
        if should_reset_test_runs:
            self.test_cases.update(
                last_status=SnippetTestCase.STATUS_NOT_RUN,
                last_actual_output='',
                last_error_message='',
                last_run_at=None,
            )

    @property
    def is_verified(self):
        from .services.verification import is_snippet_verified

        return is_snippet_verified(self)

    @property
    def is_verified_display(self):
        """Fast verified-badge check using dashboard query annotations when available."""
        if hasattr(self, 'has_required_tests') and hasattr(self, 'has_unpassed_required_tests'):
            return bool(
                self.language == 'javascript'
                and self.verification_code_hash
                and self.verification_suite_hash
                and self.verified_at is not None
                and self.has_required_tests
                and not self.has_unpassed_required_tests
            )
        return self.is_verified

    def __str__(self):
        return f"{self.title} - {self.language}"

    def get_tags_list(self):
        if self.tags:
            return [tag.strip() for tag in self.tags.split(',') if tag.strip()]
        return []

    def get_file_extension(self):
        """Return file extension for downloads based on language."""
        extension_map = {
            "markup": "html",
            "css": "css",
            "javascript": "js",
            "typescript": "ts",
            "jsx": "jsx",
            "tsx": "tsx",
            "python": "py",
            "java": "java",
            "c": "c",
            "cpp": "cpp",
            "csharp": "cs",
            "objectivec": "m",
            "go": "go",
            "rust": "rs",
            "sql": "sql",
            "json": "json",
            "bash": "sh",
            "shell": "sh",
            "sh": "sh",
            "markdown": "md",
            "ruby": "rb",
            "php": "php",
            "kotlin": "kt",
            "scala": "scala",
            "yaml": "yml",
            "ini": "ini",
            "docker": "dockerfile",
            "r": "r",
            "matlab": "m",
            "julia": "jl",
            "perl": "pl",
            "lua": "lua",
            "powershell": "ps1",
            "graphql": "graphql",
            "makefile": "mk",
            "text": "txt",
        }
        return extension_map.get(self.language, "txt")


class SnippetTestCase(models.Model):
    STATUS_NOT_RUN = 'not_run'
    STATUS_PASSED = 'passed'
    STATUS_FAILED = 'failed'
    STATUS_ERROR = 'error'

    STATUS_CHOICES = [
        (STATUS_NOT_RUN, 'Not Run'),
        (STATUS_PASSED, 'Passed'),
        (STATUS_FAILED, 'Failed'),
        (STATUS_ERROR, 'Error'),
    ]

    snippet = models.ForeignKey(
        CodeSnippet,
        on_delete=models.CASCADE,
        related_name='test_cases',
    )
    input_data = models.TextField(
        blank=True,
        default='',
        help_text='Optional input passed to the test runner.',
    )
    expected_output = models.TextField(
        help_text='Expected output compared after whitespace/newline normalization.',
    )
    is_required = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    last_status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default=STATUS_NOT_RUN,
    )
    last_actual_output = models.TextField(blank=True, default='')
    last_error_message = models.CharField(max_length=300, blank=True, default='')
    last_run_at = models.DateTimeField(null=True, blank=True)
    normalized_input_hash = models.CharField(max_length=64, blank=True, default='')
    normalized_expected_hash = models.CharField(max_length=64, blank=True, default='')

    class Meta:
        ordering = ['created_at', 'id']
        indexes = [
            models.Index(fields=['snippet', 'created_at'], name='testcase_snippet_created_idx'),
            models.Index(
                fields=['normalized_input_hash', 'normalized_expected_hash', 'snippet'],
                name='tc_norm_in_exp_snip_idx',
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(last_status__in=['not_run', 'passed', 'failed', 'error']),
                name='testcase_valid_last_status',
            ),
        ]

    def save(self, *args, **kwargs):
        """Reset stale test status on definition edits and invalidate parent verification for required changes."""
        self.normalized_input_hash = compute_example_hash(self.input_data)
        self.normalized_expected_hash = compute_example_hash(self.expected_output)
        update_fields = kwargs.get('update_fields')
        if update_fields is not None:
            kwargs['update_fields'] = set(update_fields) | {
                'normalized_input_hash',
                'normalized_expected_hash',
            }

        is_new = self._state.adding or self.pk is None
        previous = None
        if not is_new:
            previous = (
                SnippetTestCase.objects.filter(pk=self.pk)
                .values('input_data', 'expected_output', 'is_required')
                .first()
            )

        definition_changed = is_new or (
            previous is not None
            and (
                previous['input_data'] != self.input_data
                or previous['expected_output'] != self.expected_output
            )
        )
        required_impacted = (is_new and self.is_required) or (
            previous is not None
            and (
                previous['is_required'] != self.is_required
                or (self.is_required and definition_changed)
            )
        )

        if not is_new and definition_changed:
            self.last_status = self.STATUS_NOT_RUN
            self.last_actual_output = ''
            self.last_error_message = ''
            self.last_run_at = None
            update_fields = kwargs.get('update_fields')
            if update_fields is not None:
                kwargs['update_fields'] = set(update_fields) | {
                    'last_status',
                    'last_actual_output',
                    'last_error_message',
                    'last_run_at',
                }

        super().save(*args, **kwargs)
        if required_impacted and self.snippet_id:
            CodeSnippet.objects.filter(pk=self.snippet_id).update(
                verification_code_hash='',
                verification_suite_hash='',
                verified_at=None,
            )

    def delete(self, *args, **kwargs):
        """Invalidate parent snippet verification when a required test case is removed."""
        was_required = self.is_required
        snippet_id = self.snippet_id
        result = super().delete(*args, **kwargs)
        if was_required and snippet_id:
            CodeSnippet.objects.filter(pk=snippet_id).update(
                verification_code_hash='',
                verification_suite_hash='',
                verified_at=None,
            )
        return result

    def __str__(self):
        kind = 'Required' if self.is_required else 'Optional'
        return f'{kind} test #{self.pk} for {self.snippet_id}'


class SnippetVersion(models.Model):
    """Immutable historical snapshot of a CodeSnippet."""

    snippet = models.ForeignKey(
        CodeSnippet,
        on_delete=models.CASCADE,
        related_name='versions',
    )
    version_number = models.PositiveIntegerField()
    author = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        related_name='snippet_versions',
    )
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, default='')
    language = models.CharField(
        max_length=50,
        choices=CodeSnippet.LANGUAGE_CHOICES,
        default='python',
    )
    code = models.TextField()
    tags = models.CharField(max_length=200, blank=True, default='')
    is_bug_fix = models.BooleanField(default=False)
    fix_notes = models.CharField(max_length=500, blank=True, default='')
    was_public = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-version_number', '-created_at']
        indexes = [
            models.Index(fields=['snippet', '-version_number'], name='ver_snippet_num_desc_idx'),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=['snippet', 'version_number'],
                name='unique_snippet_version_number',
            ),
            models.CheckConstraint(
                condition=Q(version_number__gte=1),
                name='snippet_version_number_gte_1',
            ),
        ]

    def save(self, *args, **kwargs):
        if not self._state.adding and self.pk is not None:
            raise ValidationError('SnippetVersion snapshots are immutable and cannot be modified.')
        super().save(*args, **kwargs)

    def get_tags_list(self):
        if self.tags:
            return [tag.strip() for tag in self.tags.split(',') if tag.strip()]
        return []

    def __str__(self):
        return f'{self.title} (v{self.version_number})'


class SavedSnippet(models.Model):
    """User's personal library copy of a public snippet with safe update recovery."""

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='saved_snippets',
    )
    source_snippet = models.ForeignKey(
        CodeSnippet,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='library_saves',
    )
    source_author_name = models.CharField(max_length=150, blank=True, default='')
    saved_version = models.ForeignKey(
        SnippetVersion,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='saved_copies',
    )

    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, default='')
    language = models.CharField(
        max_length=50,
        choices=CodeSnippet.LANGUAGE_CHOICES,
        default='python',
    )
    code = models.TextField()
    tags = models.CharField(max_length=200, blank=True, default='')

    previous_saved_version = models.ForeignKey(
        SnippetVersion,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='previously_saved_copies',
    )
    previous_title = models.CharField(max_length=200, blank=True, default='')
    previous_description = models.TextField(blank=True, default='')
    previous_language = models.CharField(
        max_length=50,
        choices=CodeSnippet.LANGUAGE_CHOICES,
        blank=True,
        default='',
    )
    previous_code = models.TextField(blank=True, default='')
    previous_tags = models.CharField(max_length=200, blank=True, default='')
    has_backup = models.BooleanField(default=False)

    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-updated_at', '-created_at']
        indexes = [
            models.Index(fields=['user', '-updated_at'], name='saved_user_updated_idx'),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'source_snippet'],
                condition=Q(source_snippet__isnull=False),
                name='unique_user_saved_source_snippet',
            ),
        ]

    @property
    def has_local_edits(self):
        if self.saved_version is None:
            return False
        return (
            self.code != self.saved_version.code
            or self.title != self.saved_version.title
            or self.description != (self.saved_version.description or '')
            or self.language != self.saved_version.language
            or self.tags != (self.saved_version.tags or '')
        )

    @property
    def is_source_available(self):
        return bool(self.source_snippet_id and self.source_snippet and self.source_snippet.is_public)

    def get_tags_list(self):
        if self.tags:
            return [tag.strip() for tag in self.tags.split(',') if tag.strip()]
        return []

    def __str__(self):
        return f'{self.user.username}: {self.title}'


class BugRecallNotification(models.Model):
    """In-app notification alerting a library saver when a public snippet receives a bug-fix version."""

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='bug_recall_notifications',
    )
    source_snippet = models.ForeignKey(
        CodeSnippet,
        on_delete=models.CASCADE,
        related_name='recall_notifications',
    )
    saved_snippet = models.ForeignKey(
        SavedSnippet,
        on_delete=models.CASCADE,
        related_name='recall_notifications',
    )
    previous_version = models.ForeignKey(
        SnippetVersion,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='superseded_notifications',
    )
    target_version = models.ForeignKey(
        SnippetVersion,
        on_delete=models.CASCADE,
        related_name='recall_notifications',
    )
    snippet_title_snapshot = models.CharField(max_length=200)
    is_read = models.BooleanField(default=False)
    read_at = models.DateTimeField(null=True, blank=True)
    accepted_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-created_at', '-id']
        indexes = [
            models.Index(fields=['user', 'is_read', '-created_at'], name='notif_user_read_created_idx'),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'target_version'],
                name='unique_user_bug_recall_version',
            ),
        ]

    @property
    def is_accessible(self):
        return bool(
            self.source_snippet_id
            and self.source_snippet.is_public
            and self.target_version_id
            and self.target_version.was_public
        )

    def __str__(self):
        return f'Recall #{self.pk} -> {self.user.username} ({self.snippet_title_snapshot})'
