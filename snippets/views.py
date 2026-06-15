from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, authenticate, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import HttpResponse
from django.db.models import Q
from django.utils.safestring import mark_safe
from .models import CodeSnippet
from .forms import UserRegisterForm, SnippetForm


PRISM_LANGUAGES = [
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


def home(request):
    return render(request, 'snippets/home.html')


def register(request):
    if request.method == 'POST':
        form = UserRegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            username = form.cleaned_data.get('username')
            messages.success(request, f'Account created for {username}! You can now log in.')
            return redirect('login')
    else:
        form = UserRegisterForm()
    return render(request, 'snippets/register.html', {'form': form})


def user_login(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        user = authenticate(request, username=username, password=password)
        if user is not None:
            login(request, user)
            next_url = request.GET.get('next', 'dashboard')
            return redirect(next_url)
        else:
            messages.error(request, 'Invalid username or password.')
    return render(request, 'snippets/login.html')


def user_logout(request):
    logout(request)
    messages.success(request, 'You have been logged out successfully.')
    return redirect('home')


@login_required
def dashboard(request):
    search_query = request.GET.get('search', '')
    language_filter = request.GET.get('language', '')
    tag_filter = request.GET.get('tag', '')

    # Filter only user's snippets
    snippets = CodeSnippet.objects.filter(user=request.user)

    # Search filter
    if search_query:
        snippets = snippets.filter(
            Q(title__icontains=search_query) |
            Q(description__icontains=search_query) |
            Q(tags__icontains=search_query)
        )

    # Language filter
    if language_filter:
        snippets = snippets.filter(language=language_filter)

    # Tag filter
    if tag_filter:
        snippets = snippets.filter(tags__icontains=tag_filter)

    # Collect user’s custom tags
    user_tags = set()
    for snippet in CodeSnippet.objects.filter(user=request.user):
        user_tags.update(snippet.get_tags_list())

    context = {
        'snippets': snippets,
        'all_languages': PRISM_LANGUAGES,
        'user_tags': sorted(user_tags),
        'search_query': search_query,
        'language_filter': language_filter,
        'tag_filter': tag_filter,
    }
    return render(request, 'snippets/dashboard.html', context)


@login_required
def add_snippet(request):
    if request.method == 'POST':
        form = SnippetForm(request.POST)
        if form.is_valid():
            snippet = form.save(commit=False)
            snippet.user = request.user
            snippet.save()
            messages.success(request, '✅ Code snippet added successfully!')
            return redirect('dashboard')
    else:
        form = SnippetForm()

    context = {
        'form': form,
        'all_languages': PRISM_LANGUAGES,  # pass for dropdown rendering
    }
    return render(request, 'snippets/add_snippet.html', context)


@login_required
def edit_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)

    if request.method == 'POST':
        form = SnippetForm(request.POST, instance=snippet)
        if form.is_valid():
            form.save()
            messages.success(request, '✏️ Code snippet updated successfully!')
            return redirect('view_snippet', pk=snippet.pk)
    else:
        form = SnippetForm(instance=snippet)

    context = {
        'form': form,
        'snippet': snippet,
        'all_languages': PRISM_LANGUAGES,  # pass for dropdown rendering
    }
    return render(request, 'snippets/edit_snippet.html', context)


@login_required
def view_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    snippet.code = mark_safe(snippet.code)  # Prism needs raw < and >
    return render(request, 'snippets/view_snippet.html', {'snippet': snippet})


@login_required
def delete_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    if request.method == 'POST':
        snippet.delete()
        messages.success(request, '🗑️ Code snippet deleted successfully!')
        return redirect('dashboard')
    return render(request, 'snippets/delete_snippet.html', {'snippet': snippet})


@login_required
def download_snippet(request, pk):
    snippet = get_object_or_404(CodeSnippet, pk=pk, user=request.user)
    response = HttpResponse(snippet.code, content_type='text/plain')
    filename = f"{snippet.title.replace(' ', '_')}.{snippet.get_file_extension()}"
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response


def share_snippet(request, token):
    snippet = get_object_or_404(CodeSnippet, share_token=token, is_public=True)
    return render(request, 'snippets/share_snippet.html', {'snippet': snippet})
