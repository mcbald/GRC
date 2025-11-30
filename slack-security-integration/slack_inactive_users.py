import os
import requests
import json
from datetime import datetime, timedelta
from dotenv import load_dotenv

# 1. Load environment variables
load_dotenv()

SLACK_TOKEN = os.getenv("SLACK_TOKEN")
if SLACK_TOKEN is None:
    raise ValueError("Missing SLACK_TOKEN in .env")

# 2. Slack API endpoint to list users
url = "https://slack.com/api/users.list"

headers = {
    "Authorization": f"Bearer {SLACK_TOKEN}",
    "Content-Type": "application/json",
}

# 3. Make the request
response = requests.get(url, headers=headers)
data = response.json()

if not data.get("ok"):
    print("Slack API error:", data)
    exit()

members = data["members"]

# 4. Inactive threshold (30 days)
inactive_threshold = 30
cutoff_date = datetime.now() - timedelta(days=inactive_threshold)

findings = []

# 5. Loop through Slack users
for member in members:
    # Skip bots
    if member.get("is_bot"):
        continue

    # Skip deleted/deactivated users
    if member.get("deleted"):
        continue

    profile = member.get("profile", {})
    email = profile.get("email", "no-email")

    # Slack returns "updated" timestamp in seconds
    last_update_ts = member.get("updated")

    if last_update_ts is None:
        continue

    last_update_date = datetime.fromtimestamp(last_update_ts)

    days_inactive = (datetime.now() - last_update_date).days

    # Check if user inactive
    if days_inactive >= inactive_threshold:
        finding = {
            "check_type": "SLACK_INACTIVE_USERS",
            "source": "slack",
            "user_id": member.get("id"),
            "email": email,
            "days_inactive": days_inactive,
            "remediation": "Disable or remove inactive Slack user."
        }
        findings.append(finding)

# 6. Print findings
print("\n=== Slack Inactive User Findings ===")
for f in findings:
    print(f)

# 7. Save to JSON
with open("slack_findings.json", "w", encoding="utf-8") as f:
    json.dump(findings, f, indent=2)

print(f"\nWrote {len(findings)} findings to slack_findings.json")

# 8. Send to GRC API
grc_api_url = "http://127.0.0.1:8000/findings"

if findings:
    response = requests.post(grc_api_url, json=findings)
    print("Status code:", response.status_code)
    print("API response:", response.json())
else:
    print("No inactive users found.")
