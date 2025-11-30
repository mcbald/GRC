# grc_api.py

from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Optional

app = FastAPI()

class Finding(BaseModel):
    # applies to all findings
    check_type: str
    source: str                 # "github" or "slack" etc.
    remediation: str

    # GitHub-specific fields (optional)
    repo_name: Optional[str] = None
    owner: Optional[str] = None
    default_branch: Optional[str] = None
    branch_protected: Optional[bool] = None

    # Slack-specific fields (optional)
    user_id: Optional[str] = None
    email: Optional[str] = None
    days_inactive: Optional[int] = None
    channel_id: Optional[str] = None
    channel_name: Optional[str] = None
    external_users: Optional[List[str]] = None

    # AWS-specific fields
    cloud_service: Optional[str] = None    # e.g. "s3"
    resource_id: Optional[str] = None      # e.g. bucket name
    region: Optional[str] = None           # AWS region


stored_findings: List[Finding] = []

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/findings")
def receive_findings(findings: List[Finding]):
    stored_findings.extend(findings)
    return {
        "received": len(findings),
        "total_stored": len(stored_findings)
    }

@app.get("/findings")
def list_findings():
    return stored_findings
