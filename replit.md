# Web-Based Code Snippet Repository

## Project Overview
A Django-based web application for storing, managing, and sharing code snippets with syntax highlighting and user authentication. Built as a personal code notebook accessible from anywhere.

## Purpose and Goals
- Provide secure storage and management of reusable code snippets
- Enable categorization by programming language and tags
- Offer syntax highlighting for better code readability
- Allow easy sharing and downloading of snippets
- Serve developers, students, and educators

## Current State
- ✅ Django project setup complete
- ✅ User authentication system (registration, login, logout)
- ✅ Code snippet CRUD operations (Create, Read, Update, Delete)
- ✅ Search and filter functionality
- ✅ Syntax highlighting with Prism.js
- ✅ Download snippets as files
- ✅ Share snippets via public links
- ✅ Responsive UI with Bootstrap
- ✅ Database migrations applied
- ✅ Development server running on port 5000

## Technology Stack

### Frontend
- HTML5, CSS3, JavaScript
- Bootstrap 5.3 (responsive design)
- Prism.js 1.29.0 (syntax highlighting)
- Font Awesome 6.4 (icons)

### Backend
- Python 3.11
- Django 5.2.7
- Django's built-in authentication

### Database
- SQLite3 (db.sqlite3)

### Development Tools
- Django's built-in development server
- Git version control

## Project Architecture

### Apps
- `code_snippet_repo/` - Main Django project settings
- `snippets/` - Core app containing all snippet functionality

### Key Files
- `snippets/models.py` - CodeSnippet model with language choices, tags, sharing features
- `snippets/views.py` - Authentication and CRUD views
- `snippets/forms.py` - UserRegisterForm and SnippetForm
- `snippets/urls.py` - URL routing for all views
- `snippets/templates/` - HTML templates with Bootstrap and Prism.js

### Database Models
**CodeSnippet**
- user (ForeignKey to User)
- title, description, language, code, tags
- created_at, updated_at
- is_public, share_token (UUID for public sharing)
- Supports 20+ programming languages

## Features Implemented

### User Authentication
- Registration with email validation
- Login/logout functionality
- Password security with Django's built-in validators

### Snippet Management
- Add new snippets with title, language, code, tags
- View snippets with syntax highlighting
- Edit existing snippets
- Delete snippets with confirmation
- Dashboard showing all user snippets

### Search and Filter
- Search by title, description, or tags
- Filter by programming language
- Filter by specific tag
- Combined search and filter capabilities

### Sharing and Download
- Download snippets as proper file types (.py, .js, .html, etc.)
- Public sharing via unique UUID links
- Share links are read-only for non-owners

### UI/UX
- Responsive design works on mobile and desktop
- Card-based snippet display with hover effects
- Color-coded language badges
- Tag badges for easy categorization
- Clean, educational-friendly interface

## Recent Changes (October 23, 2025)
- Created complete Django project structure
- Implemented all core features per project synopsis
- Added comprehensive templates with Bootstrap and Prism.js
- Configured workflow for Django development server
- Applied database migrations
- Added .gitignore for Python/Django

## How to Use

### Running the Application
The Django development server is configured to run automatically on port 5000.

### Creating an Account
1. Navigate to the registration page
2. Enter username, email, and password
3. Login with credentials

### Adding a Snippet
1. Click "Add Snippet" from dashboard
2. Enter title, select language, paste code
3. Optionally add description and tags
4. Check "Make public" to enable sharing
5. Save snippet

### Searching Snippets
- Use search bar in dashboard
- Filter by language dropdown
- Filter by tag
- Combine filters for precise results

### Sharing a Snippet
1. View a snippet
2. If public, copy the share link
3. Share link with anyone
4. They can view but not edit

## Supported Languages
Python, JavaScript, Java, C++, C, C#, PHP, Ruby, Go, Swift, Kotlin, Rust, SQL, HTML, CSS, TypeScript, Bash/Shell, R, MATLAB, and more.

## User Preferences
None specified yet.

## Future Enhancements
- Admin dashboard for managing users
- Snippet versioning and history
- Bulk export functionality
- AI-powered auto-tagging and code explanation
- Code snippet collections/folders
- Syntax validation
- Code execution (for safe languages)
