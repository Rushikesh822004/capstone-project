from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User
from .models import CodeSnippet, SavedSnippet, SnippetTestCase
from .services.example_search import normalize_example_text
from .services.verification import MAX_TEST_EXPECTED_CHARS, MAX_TEST_INPUT_CHARS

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
    is_bug_fix = forms.BooleanField(
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        label='Mark this edit as a bug fix',
    )
    fix_notes = forms.CharField(
        required=False,
        max_length=500,
        widget=forms.TextInput(
            attrs={
                'class': 'form-control',
                'placeholder': 'Optional brief note describing the bug fix (shown to savers)',
            }
        ),
        label='Bug-fix summary',
    )

    class Meta:
        model = CodeSnippet
        fields = ['title', 'description', 'language', 'code', 'tags', 'is_public']
        widgets = {
            'title': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Enter snippet title'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3, 'placeholder': 'Optional description'}),
            'language': forms.Select(attrs={'class': 'form-select'}),
            'code': forms.Textarea(attrs={'class': 'form-control csr-fallback-textarea', 'rows': 15, 'placeholder': 'Paste your code here...'}),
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


class SearchByExampleForm(forms.Form):
    example_input = forms.CharField(
        required=False,
        max_length=MAX_TEST_INPUT_CHARS,
        strip=False,
        error_messages={
            'max_length': f'Example input cannot exceed {MAX_TEST_INPUT_CHARS:,} characters.',
        },
        widget=forms.Textarea(
            attrs={
                'class': 'form-control font-monospace',
                'rows': 2,
                'placeholder': 'Example input (leave blank if the snippet takes no input)',
            }
        ),
        label='Example Input (Optional)',
    )
    example_output = forms.CharField(
        required=True,
        max_length=MAX_TEST_EXPECTED_CHARS,
        strip=False,
        error_messages={
            'required': 'Please enter an expected output to search by example.',
            'max_length': f'Expected output cannot exceed {MAX_TEST_EXPECTED_CHARS:,} characters.',
        },
        widget=forms.Textarea(
            attrs={
                'class': 'form-control font-monospace',
                'rows': 2,
                'placeholder': 'Expected output (e.g. 42 or hello world)',
            }
        ),
        label='Expected Output *',
    )
    example_language = forms.ChoiceField(
        required=False,
        choices=[('', 'All Languages'), *CodeSnippet.LANGUAGE_CHOICES],
        widget=forms.Select(attrs={'class': 'form-select'}),
        label='Programming Language (Optional)',
    )

    def clean_example_input(self):
        value = self.cleaned_data.get('example_input') or ''
        if len(value) > MAX_TEST_INPUT_CHARS:
            raise forms.ValidationError(
                f'Example input cannot exceed {MAX_TEST_INPUT_CHARS:,} characters.'
            )
        return value

    def clean_example_output(self):
        value = self.cleaned_data.get('example_output') or ''
        if len(value) > MAX_TEST_EXPECTED_CHARS:
            raise forms.ValidationError(
                f'Expected output cannot exceed {MAX_TEST_EXPECTED_CHARS:,} characters.'
            )
        if not normalize_example_text(value):
            raise forms.ValidationError(
                'Please enter a non-empty expected output to search by example.'
            )
        return value


class SnippetTestCaseForm(forms.ModelForm):
    class Meta:
        model = SnippetTestCase
        fields = ['input_data', 'expected_output', 'is_required']
        widgets = {
            'input_data': forms.Textarea(
                attrs={
                    'class': 'form-control font-monospace',
                    'rows': 3,
                    'placeholder': 'Optional input passed to stdin / readline() / solve(input)',
                }
            ),
            'expected_output': forms.Textarea(
                attrs={
                    'class': 'form-control font-monospace',
                    'rows': 3,
                    'placeholder': 'Expected stdout or return output',
                }
            ),
            'is_required': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }
        labels = {
            'input_data': 'Input Data (Optional)',
            'expected_output': 'Expected Output *',
            'is_required': 'Required for Browser-tested status',
        }

    def clean_input_data(self):
        value = self.cleaned_data.get('input_data') or ''
        if len(value) > MAX_TEST_INPUT_CHARS:
            raise forms.ValidationError(
                f'Input data cannot exceed {MAX_TEST_INPUT_CHARS:,} characters (submitted {len(value):,}).'
            )
        return value

    def clean_expected_output(self):
        value = self.cleaned_data.get('expected_output') or ''
        if len(value) > MAX_TEST_EXPECTED_CHARS:
            raise forms.ValidationError(
                f'Expected output cannot exceed {MAX_TEST_EXPECTED_CHARS:,} characters (submitted {len(value):,}).'
            )
        return value


class SavedSnippetEditForm(forms.ModelForm):
    class Meta:
        model = SavedSnippet
        fields = ['title', 'description', 'language', 'code', 'tags']
        widgets = {
            'title': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Enter snippet title'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3, 'placeholder': 'Optional description'}),
            'language': forms.Select(attrs={'class': 'form-select'}),
            'code': forms.Textarea(attrs={'class': 'form-control csr-fallback-textarea', 'rows': 15, 'placeholder': 'Customize your saved copy...'}),
            'tags': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., algorithm, utility (comma-separated)'}),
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


class SearchByExampleForm(forms.Form):
    example_input = forms.CharField(
        required=False,
        max_length=MAX_TEST_INPUT_CHARS,
        strip=False,
        error_messages={
            'max_length': f'Example input cannot exceed {MAX_TEST_INPUT_CHARS:,} characters.',
        },
        widget=forms.Textarea(
            attrs={
                'class': 'form-control font-monospace',
                'rows': 2,
                'placeholder': 'Example input (leave blank if the snippet takes no input)',
            }
        ),
        label='Example Input (Optional)',
    )
    example_output = forms.CharField(
        required=True,
        max_length=MAX_TEST_EXPECTED_CHARS,
        strip=False,
        error_messages={
            'required': 'Please enter an expected output to search by example.',
            'max_length': f'Expected output cannot exceed {MAX_TEST_EXPECTED_CHARS:,} characters.',
        },
        widget=forms.Textarea(
            attrs={
                'class': 'form-control font-monospace',
                'rows': 2,
                'placeholder': 'Expected output (e.g. 42 or hello world)',
            }
        ),
        label='Expected Output *',
    )
    example_language = forms.ChoiceField(
        required=False,
        choices=[('', 'All Languages'), *CodeSnippet.LANGUAGE_CHOICES],
        widget=forms.Select(attrs={'class': 'form-select'}),
        label='Programming Language (Optional)',
    )

    def clean_example_input(self):
        value = self.cleaned_data.get('example_input') or ''
        if len(value) > MAX_TEST_INPUT_CHARS:
            raise forms.ValidationError(
                f'Example input cannot exceed {MAX_TEST_INPUT_CHARS:,} characters.'
            )
        return value

    def clean_example_output(self):
        value = self.cleaned_data.get('example_output') or ''
        if len(value) > MAX_TEST_EXPECTED_CHARS:
            raise forms.ValidationError(
                f'Expected output cannot exceed {MAX_TEST_EXPECTED_CHARS:,} characters.'
            )
        if not normalize_example_text(value):
            raise forms.ValidationError(
                'Please enter a non-empty expected output to search by example.'
            )
        return value
