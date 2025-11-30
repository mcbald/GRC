import os
import json
from datetime import datetime
import requests
from dotenv import load_dotenv

# 1. Load environment variables
load_dotenv()
SLACK_TOKEN = os.getenv("SLACK_TOKEN")
if SLACK_TOKEN is None:
    raise ValueError("Missing SLACK_TOKEN in .env")

# 2. Common headers for Slack API
headers = {
    "Authorization": f"Bearer {SLACK_TOKEN}",
    "Content-Type": "application/json",
}

# 3. Helper: get all Slack users and build a map by user ID
def get_users_by_id():
    url = "https://slack.com/api/users.list"
    users_by_id = {}

    response = requests.get(url, headers=headers)
    data = response.json()

    if not data.get("ok"):
        print("Error fetching Slack users:", data)
        return users_by_id

    for member in data.get("members", []):
        user_id = member.get("id")

        # store only what we care about
        users_by_id[user_id] = {
            "is_bot": member.get("is_bot", False),
            "deleted": member.get("deleted", False),
            "is_restricted": member.get("is_restricted", False),        # single-channel guest
            "is_ultra_restricted": member.get("is_ultra_restricted", False),  # guest
            "profile": member.get("profile", {}),
        }

    return users_by_id

# 4. Helper: get list of channels (public + private, not archived)
def get_channels():
    url = "https://slack.com/api/conversations.list"
    params = {
        "types": "public_channel,private_channel",
        "exclude_archived": True,
        "limit": 1000,
    }

    response = requests.get(url, headers=headers, params=params)
    data = response.json()

    if not data.get("ok"):
        print("Error fetching Slack channels:", data)
        return []

    return data.get("channels", [])


# 5. Helper: get members of a given channel
def get_channel_members(channel_id: str):
    url = "https://slack.com/api/conversations.members"
    params = {"channel": channel_id}

    response = requests.get(url, headers=headers, params=params)
    data = response.json()

    if not data.get("ok"):
        print(f"Error fetching members for channel {channel_id}:", data)
        return []

    return data.get("members", [])


# 6. Main logic: find channels with external (guest) users
def find_channels_with_external_users():
    users_by_id = get_users_by_id()
    channels = get_channels()

    findings = []

    for channel in channels:
        channel_id = channel.get("id")
        channel_name = channel.get("name")

        member_ids = get_channel_members(channel_id)

        external_emails = []

        for uid in member_ids:
            user = users_by_id.get(uid)
            if user is None:
                continue

            # skip bots and deleted users
            if user["is_bot"] or user["deleted"]:
                continue

            # Treat Slack "guests" as external:
            # - is_restricted: single-channel guest
            # - is_ultra_restricted: multi-channel guest
            is_guest = user["is_restricted"] or user["is_ultra_restricted"]

            if is_guest:
                email = user["profile"].get("email", "no-email")
                external_emails.append(email)

        if external_emails:
            finding = {
                "check_type": "SLACK_EXTERNAL_USERS_IN_CHANNEL",
                "source": "slack",
                "channel_id": channel_id,
                "channel_name": channel_name,
                "external_users": external_emails,
                "remediation": "Review external (guest) access to this channel and remove any unnecessary external users.",
            }
            findings.append(finding)

    return findings


if __name__ == "__main__":
    findings = find_channels_with_external_users()

    print("\n=== Slack External Users in Channels Findings ===")
    for f in findings:
        print(f)

    # Save to JSON
    output_filename = "slack_external_users_findings.json"
    with open(output_filename, "w", encoding="utf-8") as f_out:
        json.dump(findings, f_out, indent=2)

    print(f"\nWrote {len(findings)} findings to {output_filename}")

    # Send to GRC API
    grc_api_url = "http://127.0.0.1:8000/findings"

    if findings:
        response = requests.post(grc_api_url, json=findings)
        print("Status code:", response.status_code)
        try:
            print("API response:", response.json())
        except json.JSONDecodeError:
            print("API response (non-JSON):", response.text)
    else:
        print("No channels with external users found.")
