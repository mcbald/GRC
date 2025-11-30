import os
import requests
import json
from dotenv import load_dotenv

# 1. Load .env
load_dotenv()

# 2. Load token
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
if GITHUB_TOKEN is None:
    raise ValueError("Missing GITHUB_TOKEN in .env")

# 3. Headers for GitHub API
headers = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}

# 4. Get repos
repos_url = "https://api.github.com/user/repos"
repos_response = requests.get(repos_url, headers=headers)

if repos_response.status_code != 200:
    print("Error fetching repos:", repos_response.text)
    exit()

repos = repos_response.json()

# 5. Empty list to store findings
findings = []

# 6. Loop through repos
for repo in repos:
    name = repo["name"]
    owner = repo["owner"]["login"]
    default_branch = repo["default_branch"]

    # --- Get basic branch info ---
    branch_url = f"https://api.github.com/repos/{owner}/{name}/branches/{default_branch}"
    branch_response = requests.get(branch_url, headers=headers)

    if branch_response.status_code != 200:
        print(f"Could not get branch info for {name}")
        continue

    branch_data = branch_response.json()
    is_protected = branch_data.get("protected", False)

    # --- Check 1: default branch is protected ---
    if not is_protected:
        finding = {
            "check_type": "GITHUB_DEFAULT_BRANCH_PROTECTED",
            "source": "github",
            "repo_name": name,
            "owner": owner,
            "default_branch": default_branch,
            "branch_protected": False,
            "remediation": "Enable branch protection for the default branch.",
        }
        findings.append(finding)
        # No point checking deeper controls if branch isn't protected at all
        continue

    # --- Check 2: pull request reviews are required on the protected branch ---
    protection_url = f"https://api.github.com/repos/{owner}/{name}/branches/{default_branch}/protection"
    protection_response = requests.get(protection_url, headers=headers)

    if protection_response.status_code != 200:
        print(f"Could not get protection details for {name}")
        continue

    protection_data = protection_response.json()

    # If 'required_pull_request_reviews' is None, then PR reviews are NOT required
    pr_reviews_required = protection_data.get("required_pull_request_reviews") is not None

    if not pr_reviews_required:
        finding = {
            "check_type": "GITHUB_PR_REVIEWS_REQUIRED",
            "source": "github",
            "repo_name": name,
            "owner": owner,
            "default_branch": default_branch,
            "branch_protected": True,  # it is protected, but not strict enough
            "remediation": "Enable 'Require pull request reviews' on the default branch protection rule.",
        }
        findings.append(finding)

# 7. Print findings
print("\n=== Security Findings (GitHub) ===")
for f in findings:
    print(f)

# 8. Save findings to a JSON file
output_filename = "findings.json"
with open(output_filename, "w", encoding="utf-8") as f:
    json.dump(findings, f, indent=2)
print(f"\nWrote {len(findings)} findings to {output_filename}")

# 9. Send findings to the FastAPI GRC API
grc_api_url = "http://127.0.0.1:8000/findings"

if findings:
    try:
        response = requests.post(grc_api_url, json=findings)
        print("\nSent findings to GRC API.")
        print("GRC API status code:", response.status_code)

        try:
            print("GRC API response JSON:", response.json())
        except json.JSONDecodeError:
            print("GRC API response was not JSON:", response.text)

    except requests.exceptions.RequestException as e:
        print("\nError sending findings to GRC API:", e)
else:
    print("\nNo findings to send to GRC API.")
