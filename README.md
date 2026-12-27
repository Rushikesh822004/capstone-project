# Code Snippet Repository

A Django web application for storing, organizing, safely sharing, browser-testing, versioning, and discovering reusable code snippets.

## Key Features

- **Snippet Management & Syntax Highlighting**: Create, view, edit, filter, search, paginate, copy, and download code snippets across 36 supported programming languages (`CodeSnippet.LANGUAGE_CHOICES`) with UTF-8 downloads and sanitized filenames.
- **Professional UI & Themes**: Server-rendered Bootstrap 5.3 interface with CSS custom properties (`static/css/app.css`), Light/Dark theme switcher with `localStorage` persistence, CodeMirror editor (`6.65.7` CDN assets using CodeMirror 5 API) on snippet forms, and Prism.js `1.29.0` (with line numbers) on detail and share views.
- **Safe Share Check**: Local Python pattern and contextual Shannon entropy scanner (`snippets/services/secret_scanner.py`) that pauses public sharing when potential secrets (API keys, tokens, passwords, database URIs, private keys, cloud credentials) are detected, displays masked previews only, and re-scans via SHA-256 digest if the snippet is edited before confirmation. Private snippet creation is never blocked.
- **Browser-Tested Snippets**: Authors can attach required and optional `SnippetTestCase` cases (`input_data`, `expected_output`). JavaScript snippets run client-side inside a short-lived browser Web Worker (`static/js/workers/js_runner_worker.js`, 2,000 ms timeout, 10,000-char I/O limit, unconditional worker termination). Django independently validates submitted output against normalized expected output using server-signed HMAC challenges and SHA-256 hashes of `(code, language)` and required test cases, automatically invalidating status when code, language, or required tests change.
  - *Execution transparency*: Because JavaScript runs in the author's browser Web Worker rather than a server sandbox, passing snippets receive a **Browser-tested** status rather than claiming independent server verification. Python and other languages display an unsupported-language notice instead of executing untrusted code on the server.
- **Bug Recall, Version History & My Library**:
  - Immutable `SnippetVersion` history snapshots created on meaningful edits with version inspection and unified line diff comparison (public viewers only see `was_public=True` snapshots).
  - `/explore/` public snippet discovery and personal **My Library** (`SavedSnippet`) copies that users can customize locally without being overwritten automatically.
  - Explicit **Mark this edit as a bug fix** alerts (`BugRecallNotification`) with unread counts, privacy protection if a source snippet becomes private, diff review before applying updates, and one-click recovery of the previous saved copy.
- **Search by Example**: Search `/explore/` by example input, expected output, and optional language against indexed normalized SHA-256 hashes on public `SnippetTestCase` records (`normalized_input_hash`, `normalized_expected_hash`) without executing any snippet code.
- **Security Controls**: Django session authentication, CSRF protection across forms and JSON endpoints, strict ownership checks, login and registration rate limiting (`LocMemCache`), safe internal redirect validation, fail-closed production settings, and custom `400`/`403`/`404`/`500` templates.

## Technology Stack

- **Backend**: Python 3.11 (`>=3.11`), Django (`>=5.2.7,<6.0`, tested on Django `5.2.9`)
- **Database**: SQLite (`db.sqlite3`)
- **Frontend**: Django Templates, Bootstrap `5.3.0`, Font Awesome `6.4.0`, Vanilla JavaScript, Web Workers, CodeMirror `6.65.7` (CDN), Prism.js `1.29.0` (CDN, SRI-pinned)
- **Tooling & CI**: `uv` (`pyproject.toml`, `uv.lock`), GitHub Actions (`.github/workflows/ci.yml`)

## Architecture Overview

```text
code_snippet_repo/
  settings.py               # Environment-driven security, logging, pagination & cache config
  urls.py                   # Root routing + Django admin
snippets/
  models.py                 # CodeSnippet, SnippetTestCase, SnippetVersion, SavedSnippet, BugRecallNotification
  forms.py                  # UserRegisterForm, SnippetForm, SnippetTestCaseForm, SavedSnippetEditForm, SearchByExampleForm
  views.py                  # Auth, CRUD, Safe Share integration, Verify endpoint, Explore, Library, Bug Recall
  urls.py                   # App URL routes
  admin.py                  # ModelAdmin configs (SnippetVersionAdmin is strictly read-only)
  context_processors.py     # Authenticated unread Bug Recall notification count
  migrations/               # Reversible schema migrations (0001–0006)
  services/
    secret_scanner.py       # Local secret detection + masking + confirmation digest
    verification.py         # Output normalization, signed challenge, hash invalidation
    bug_recall.py           # Immutable snapshots, notifications, difflib diffs, safe apply/recover
    example_search.py       # Example normalization + indexed DB search by example
  templates/                # Base layout, error pages (400/403/404/500), and feature templates/partials
  tests.py                  # 140 automated Django unit and integration tests
static/
  css/app.css               # Design tokens, Light/Dark theme rules, diff viewer & layout styles
  js/app.js                 # Theme switcher, loading button preservation, Safe Share focus helpers
  js/editor.js              # CodeMirror initialization & language mode mapping
  js/clipboard.js           # Safe copy-to-clipboard for share URLs and raw code
  js/test_runner.js         # Client Web Worker test runner controller
  js/workers/
    js_runner_worker.js     # Short-lived strict-mode JS Web Worker with I/O limits
```

## Local Setup & Running

### 1. Create / Activate Environment & Install Dependencies

Using `uv` (recommended with the committed lockfile):

```bash
uv sync --locked
```

Or using an existing Python 3.11 virtual environment:

```powershell
.\venv\Scripts\python.exe -m pip install "django>=5.2.7,<6.0"
```

### 2. Environment Configuration

Local development runs with `DJANGO_DEBUG=True` by default and generates an ephemeral development `SECRET_KEY` automatically when `DJANGO_SECRET_KEY` is unset.

Supported environment variables (`code_snippet_repo/settings.py`):

- `DJANGO_DEBUG`: `True` (default) for local HTTP development; set `False` in production.
- `DJANGO_SECRET_KEY`: Required when `DJANGO_DEBUG=False`.
- `DJANGO_ALLOWED_HOSTS`: Comma-separated hostnames; defaults to `localhost,127.0.0.1,[::1]` in debug mode and is required when `DJANGO_DEBUG=False`.
- `DJANGO_CSRF_TRUSTED_ORIGINS`: Optional comma-separated trusted origins.
- `DJANGO_DASHBOARD_PAGE_SIZE`: Items per page for dashboard/explore/library/notifications (default `10`).
- `DJANGO_LOG_LEVEL` / `DJANGO_FRAMEWORK_LOG_LEVEL`: Console log levels (default `INFO`).
- `DJANGO_SECURE_SSL_REDIRECT` (`True` in prod), `DJANGO_SECURE_HSTS_SECONDS` (`31536000` in prod), `DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS` (`False`), `DJANGO_SECURE_HSTS_PRELOAD` (`False`), `DJANGO_USE_X_FORWARDED_PROTO` (`False`).

### 3. Apply Migrations & Start the Server

```powershell
.\venv\Scripts\python.exe manage.py migrate
.\venv\Scripts\python.exe manage.py createsuperuser  # Optional, for /admin/
.\venv\Scripts\python.exe manage.py runserver
```

Open `http://127.0.0.1:8000/` in your browser.

## Verification & Test Commands

Run Django system checks, migration drift checks, and all 140 automated tests:

```powershell
.\venv\Scripts\python.exe manage.py check
.\venv\Scripts\python.exe manage.py makemigrations --check --dry-run
.\venv\Scripts\python.exe manage.py test --verbosity=2
```

GitHub Actions CI (`.github/workflows/ci.yml`) runs these checks on pushes and pull requests to `main` using `uv sync --locked` on Python 3.11.

## Known Limitations

- **Browser-Executed JS Tests**: Client-side Web Worker execution prevents server-side `eval`/`subprocess` risks, but does not provide an isolated server sandbox or verify client honesty. Only JavaScript is supported for automated browser test execution.
- **Deployment Scope**: The default configuration targets local/single-instance operation (`SQLite` + `LocMemCache` + Django static dev serving). Production multi-worker deployment requires serving `STATIC_ROOT` via WhiteNoise or a reverse proxy, configuring a shared cache (e.g. Redis) for cross-worker rate limiting, and moving to PostgreSQL if concurrency grows.
