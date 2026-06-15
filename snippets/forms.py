from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User
from .models import CodeSnippet


class UserRegisterForm(UserCreationForm):
    email = forms.EmailField(required=True)
    
    class Meta:
        model = User
        fields = ['username', 'email', 'password1', 'password2']
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field_name in self.fields:
            self.fields[field_name].widget.attrs['class'] = 'form-control'
            self.fields[field_name].help_text = ''


class SnippetForm(forms.ModelForm):
    # 🔹 Full Prism-supported language list (same as in dashboard)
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

    # 🔸 Override model field with a custom language dropdown
    language = forms.ChoiceField(choices=LANGUAGE_CHOICES, widget=forms.Select(attrs={'class': 'form-select'}))

    class Meta:
        model = CodeSnippet
        fields = ['title', 'description', 'language', 'code', 'tags', 'is_public']
        widgets = {
            'title': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Enter snippet title'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3, 'placeholder': 'Optional description'}),
            'code': forms.Textarea(attrs={'class': 'form-control', 'rows': 15, 'placeholder': 'Paste your code here...'}),
            'tags': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., algorithm, sorting, utility (comma-separated)'}),
            'is_public': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }
        labels = {
            'is_public': 'Make this snippet publicly shareable',
        }
