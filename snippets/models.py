from django.db import models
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

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at'], name='snippet_user_created_idx'),
            models.Index(fields=['user', 'language', '-created_at'], name='snippet_user_lang_created_idx'),
        ]

    def save(self, *args, **kwargs):
        """Rotate share_token whenever an existing snippet's public visibility changes."""
        if not self._state.adding and self.pk is not None:
            previous_is_public = (
                CodeSnippet.objects.filter(pk=self.pk)
                .values_list('is_public', flat=True)
                .first()
            )
            if previous_is_public is not None and previous_is_public != self.is_public:
                self.share_token = uuid.uuid4()
                update_fields = kwargs.get('update_fields')
                if update_fields is not None:
                    kwargs['update_fields'] = set(update_fields) | {'share_token'}
        super().save(*args, **kwargs)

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
