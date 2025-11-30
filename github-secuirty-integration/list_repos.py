import os
import requests
from dotenv import load_dotenv

# 1. Load .env
load_dotenv()

# 2. Read token
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
if GITHUB_TOKEN is None:
    raise ValueError("Missing GITHUB_TOKEN in .env")

# 3. Headers for GitHub API
headers = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}

# 4. GitHub endpoint to list repos for the authenticated user
url = "https://api.github.com/user/repos"

# 5. Send request
response = requests.get(url, headers=headers)

# 6. Check response status
print("Status:", response.status_code)

if response.status_code != 200:
    print("Error:", response.text)
    exit()

# 7. Convert JSON → Python list of repos
repos = response.json()

# 8. Loop through repos and print key security-relevant fields
for repo in repos:
    print("\n--- Repository ---")
    print("Name:", repo["name"])
    print("Private:", repo["private"])
    print("Default branch:", repo["default_branch"])
    print("URL:", repo["html_url"])
