from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User
from .models import CodeSnippet

MAX_CODE_LENGTH = 100_000
MAX_DESCRIPTION_LENGTH = 5_000
MAX_TAGS_LENGTH = CodeSnippet._meta.get_field('tags').max_length


class UserRegisterForm(UserCreationForm):
    email = forms.EmailField(required=True, max_length=254)

    class Meta:
        model = User
        fields = ['username', 'email', 'password1', 'password2']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field_name in self.fields:
            self.fields[field_name].widget.attrs['class'] = 'form-control'
            if field_name != 'password1':
                self.fields[field_name].help_text = ''
        self.fields['username'].widget.attrs['autocomplete'] = 'username'
        self.fields['email'].widget.attrs['autocomplete'] = 'email'

    def clean_email(self):
        email = self.cleaned_data.get('email', '').strip().lower()
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError('An account with this email address already exists.')
        return email


class SnippetForm(forms.ModelForm):
    class Meta:
        model = CodeSnippet
        fields = ['title', 'description', 'language', 'code', 'tags', 'is_public']
        widgets = {
            'title': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Enter snippet title'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3, 'placeholder': 'Optional description'}),
            'language': forms.Select(attrs={'class': 'form-select'}),
            'code': forms.Textarea(attrs={'class': 'form-control', 'rows': 15, 'placeholder': 'Paste your code here...'}),
            'tags': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., algorithm, sorting, utility (comma-separated)'}),
            'is_public': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }
        labels = {
            'is_public': 'Make this snippet publicly shareable',
        }

    def clean_description(self):
        description = self.cleaned_data.get('description') or ''
        if len(description) > MAX_DESCRIPTION_LENGTH:
            raise forms.ValidationError(
                f'Description cannot exceed {MAX_DESCRIPTION_LENGTH:,} characters (submitted {len(description):,}).'
            )
        return description

    def clean_code(self):
        code = self.cleaned_data.get('code') or ''
        if len(code) > MAX_CODE_LENGTH:
            raise forms.ValidationError(
                f'Code snippet cannot exceed {MAX_CODE_LENGTH:,} characters (submitted {len(code):,}).'
            )
        return code

    def clean_tags(self):
        raw_tags = self.cleaned_data.get('tags') or ''
        seen = set()
        unique_tags = []
        for part in raw_tags.split(','):
            tag = part.strip()
            if not tag:
                continue
            key = tag.lower()
            if key not in seen:
                seen.add(key)
                unique_tags.append(tag)

        normalized = ', '.join(unique_tags)
        if len(normalized) > MAX_TAGS_LENGTH:
            raise forms.ValidationError(
                f'Tags cannot exceed {MAX_TAGS_LENGTH} characters after normalization.'
            )
        return normalized
