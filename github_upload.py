import os
import json
import requests
from github import Github
import subprocess

def get_github_token():
    """Get GitHub access token from Replit connection"""
    hostname = os.environ.get('REPLIT_CONNECTORS_HOSTNAME')
    x_replit_token = None
    
    if os.environ.get('REPL_IDENTITY'):
        x_replit_token = 'repl ' + os.environ.get('REPL_IDENTITY')
    elif os.environ.get('WEB_REPL_RENEWAL'):
        x_replit_token = 'depl ' + os.environ.get('WEB_REPL_RENEWAL')
    
    if not x_replit_token or not hostname:
        raise Exception("Could not get Replit authentication")
    
    url = f'https://{hostname}/api/v2/connection?include_secrets=true&connector_names=github'
    headers = {
        'Accept': 'application/json',
        'X_REPLIT_TOKEN': x_replit_token
    }
    
    response = requests.get(url, headers=headers)
    data = response.json()
    
    if not data.get('items'):
        raise Exception("GitHub not connected")
    
    connection_data = data['items'][0]
    access_token = connection_data.get('settings', {}).get('access_token')
    
    if not access_token:
        oauth_data = connection_data.get('settings', {}).get('oauth', {}).get('credentials', {})
        access_token = oauth_data.get('access_token')
    
    if not access_token:
        raise Exception("Could not get GitHub access token")
    
    return access_token

def create_and_push_repo(repo_name, description):
    """Create GitHub repository and push code"""
    try:
        # Get access token
        print("🔐 Getting GitHub access token...")
        token = get_github_token()
        
        # Create GitHub client
        print("🔗 Connecting to GitHub...")
        g = Github(token)
        user = g.get_user()
        print(f"✅ Connected as: {user.login}")
        
        # Create repository
        print(f"📦 Creating repository '{repo_name}'...")
        try:
            repo = user.create_repo(
                name=repo_name,
                description=description,
                private=False,
                auto_init=False
            )
            print(f"✅ Repository created: {repo.html_url}")
        except Exception as e:
            if "already exists" in str(e).lower():
                print(f"⚠️  Repository '{repo_name}' already exists")
                repo = user.get_repo(repo_name)
                print(f"✅ Using existing repository: {repo.html_url}")
            else:
                raise e
        
        # Configure git
        print("\n🔧 Configuring Git...")
        subprocess.run(['git', 'config', '--global', 'user.email', f'{user.login}@users.noreply.github.com'], check=True)
        subprocess.run(['git', 'config', '--global', 'user.name', user.login], check=True)
        
        # Initialize git if not already done
        if not os.path.exists('.git'):
            print("📁 Initializing Git repository...")
            subprocess.run(['git', 'init'], check=True)
        
        # Add all files
        print("📝 Adding files...")
        subprocess.run(['git', 'add', '.'], check=True)
        
        # Create commit
        print("💾 Creating commit...")
        try:
            subprocess.run(['git', 'commit', '-m', 'Initial commit: Web-Based Code Snippet Repository'], check=True)
        except subprocess.CalledProcessError:
            print("ℹ️  No changes to commit or already committed")
        
        # Add remote
        print("🔗 Adding remote repository...")
        remote_url = f'https://{token}@github.com/{user.login}/{repo_name}.git'
        
        try:
            subprocess.run(['git', 'remote', 'add', 'origin', remote_url], check=True)
        except subprocess.CalledProcessError:
            print("ℹ️  Remote 'origin' already exists, updating...")
            subprocess.run(['git', 'remote', 'set-url', 'origin', remote_url], check=True)
        
        # Push to GitHub
        print("🚀 Pushing code to GitHub...")
        result = subprocess.run(['git', 'push', '-u', 'origin', 'main'], capture_output=True, text=True)
        
        if result.returncode != 0:
            # Try master branch if main fails
            print("ℹ️  Trying 'master' branch...")
            subprocess.run(['git', 'branch', '-M', 'main'], check=True)
            subprocess.run(['git', 'push', '-u', 'origin', 'main', '--force'], check=True)
        
        print("\n" + "="*60)
        print("✅ SUCCESS! Your code has been uploaded to GitHub!")
        print("="*60)
        print(f"🌐 Repository URL: {repo.html_url}")
        print(f"👤 Owner: {user.login}")
        print(f"📦 Repository: {repo_name}")
        print("="*60)
        
        return repo.html_url
        
    except Exception as e:
        print(f"\n❌ Error: {str(e)}")
        import traceback
        traceback.print_exc()
        return None

if __name__ == "__main__":
    repo_url = create_and_push_repo(
        repo_name="code-snippet-repository",
        description="Web-Based Code Snippet Repository - A Django application for storing, managing, and sharing code snippets with syntax highlighting"
    )
    
    if repo_url:
        print(f"\n🎉 You can now view your repository at: {repo_url}")
