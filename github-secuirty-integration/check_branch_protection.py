import os
import requests
from dotenv import load_dotenv

# 1. Load environment variables from .env
load_dotenv()

# 2. Read GitHub token from environment
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
if GITHUB_TOKEN is None:
    raise ValueError("Missing GITHUB_TOKEN in .env")

# 3. Common headers for all GitHub API requests
headers = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}

# 4. URL to list repositories for the authenticated user
repos_url = "https://api.github.com/user/repos"

# 5. Call GitHub to get repositories
repos_response = requests.get(repos_url, headers=headers)
print("Repos status code:", repos_response.status_code)

if repos_response.status_code != 200:
    print("Error fetching repos:")
    print(repos_response.text)
    exit()

# 6. Parse the JSON response into a Python list
repos = repos_response.json()

# 7. Loop through each repository
for repo in repos:
    name = repo["name"]
    private = repo["private"]
    default_branch = repo["default_branch"]
    owner_login = repo["owner"]["login"]

    print("\n=== Repository ===")
    print("Name:", name)
    print("Private:", private)
    print("Default branch:", default_branch)

    # 8. Build URL to get info about the default branch
    branch_url = f"https://api.github.com/repos/{owner_login}/{name}/branches/{default_branch}"

    # 9. Call GitHub for branch details
    branch_response = requests.get(branch_url, headers=headers)
    print(" Branch status code:", branch_response.status_code)

    if branch_response.status_code != 200:
        print(" Could not fetch branch info.")
        print(" Response:", branch_response.text)
        continue

    # 10. Parse branch JSON
    branch_data = branch_response.json()

    # 11. The 'protected' field tells us if branch protection is enabled
    is_protected = branch_data.get("protected", False)

    print(" Branch protected:", is_protected)
