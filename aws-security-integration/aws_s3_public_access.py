import json
import boto3
from botocore.exceptions import ClientError, NoCredentialsError
import requests
from dotenv import load_dotenv
from datetime import datetime

# 1. Load environment variables if needed (not strictly required for AWS, but keeps pattern)
load_dotenv()

# 2. Create S3 client
s3 = boto3.client("s3")

def is_bucket_public(bucket_name: str) -> bool:
    """
    Very simple heuristic:
    - If PublicAccessBlock exists and blocks all public access → consider NOT public
    - Else, if bucket policy contains 'Principal': '*' with 'Effect': 'Allow' → consider public
    - Else, treat as NOT public for now.
    """
    # Check public access block
    try:
        pab = s3.get_public_access_block(Bucket=bucket_name)
        config = pab["PublicAccessBlockConfiguration"]
        blocks_all = (
            config.get("BlockPublicAcls", False)
            and config.get("IgnorePublicAcls", False)
            and config.get("BlockPublicPolicy", False)
            and config.get("RestrictPublicBuckets", False)
        )
        if blocks_all:
            return False  # explicitly blocking all public access
    except ClientError as e:
        # No PublicAccessBlock set or access denied: we'll fall through and check policy
        pass

    # Check bucket policy for public access
    try:
        policy_resp = s3.get_bucket_policy(Bucket=bucket_name)
        policy_str = policy_resp["Policy"]
        policy = json.loads(policy_str)

        statements = policy.get("Statement", [])
        if not isinstance(statements, list):
            statements = [statements]

        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue

            principal = stmt.get("Principal")
            if principal == "*" or principal == {"AWS": "*"}:
                # This is a very simple check – in a real system you'd inspect Conditions too.
                return True

    except ClientError as e:
        # No policy is fine; it usually means no explicit public policy
        pass

    # If we didn't detect explicit public access, treat as not public
    return False


def get_bucket_region(bucket_name: str) -> str:
    try:
        resp = s3.get_bucket_location(Bucket=bucket_name)
        loc = resp.get("LocationConstraint")
        # None means us-east-1 for historical reasons
        return loc or "us-east-1"
    except ClientError:
        return "unknown"


def collect_s3_public_access_findings():
    findings = []

    try:
        buckets_resp = s3.list_buckets()
    except NoCredentialsError:
        print("ERROR: No AWS credentials found. Configure AWS access and try again.")
        return findings

    buckets = buckets_resp.get("Buckets", [])

    for bucket in buckets:
        name = bucket["Name"]
        region = get_bucket_region(name)

        if is_bucket_public(name):
            finding = {
                "check_type": "AWS_S3_PUBLIC_ACCESS",
                "source": "aws",
                "cloud_service": "s3",
                "resource_id": name,
                "region": region,
                "remediation": "Remove public access from this S3 bucket (update bucket policy and PublicAccessBlock configuration).",
            }
            findings.append(finding)

    return findings


if __name__ == "__main__":
    # 3. Run the control
    findings = collect_s3_public_access_findings()

    print("\n=== AWS S3 Public Access Findings ===")
    for f in findings:
        print(f)

    # 4. Save to JSON file
    timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    filename = f"s3_public_access_findings_{timestamp}.json"

    with open(filename, "w", encoding="utf-8") as f_out:
        json.dump(findings, f_out, indent=2)

    print(f"\nWrote {len(findings)} findings to {filename}")

    # 5. Send findings to GRC API
    grc_api_url = "http://127.0.0.1:8000/findings"

    if findings:
        try:
            resp = requests.post(grc_api_url, json=findings)
            print("Sent findings to GRC API.")
            print("Status code:", resp.status_code)
            try:
                print("API response:", resp.json())
            except json.JSONDecodeError:
                print("API response (non-JSON):", resp.text)
        except requests.exceptions.RequestException as e:
            print("Error sending findings to GRC API:", e)
    else:
        print("No publicly accessible S3 buckets detected (based on this heuristic).")
