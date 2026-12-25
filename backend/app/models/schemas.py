from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class FindingOut(BaseModel):
    id: str
    check_id: str
    title: str
    severity: str
    confidence: str
    tool_used: str
    location: str
    code_snippet: str | None = None
    explanation: str
    suggested_fix: str
    ai_prompt: str
    fingerprint: str
    metadata: dict[str, Any] | None = None
    dismissed: bool = False
    dismissal_reason: str | None = None
    dismissed_at: datetime | None = None


class DismissFindingRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500, description="Why this finding is a false positive")


class BulkDismissRequest(BaseModel):
    finding_ids: list[str] = Field(..., min_length=1, max_length=500)
    reason: str = Field(..., min_length=3, max_length=500)


class ScanDiffOut(BaseModel):
    current_scan_id: str
    previous_scan_id: str
    current_target: str
    previous_target: str
    current_score: int | None
    previous_score: int | None
    score_delta: int | None
    fixed_count: int
    new_count: int
    remaining_count: int
    fixed: list[FindingOut]
    new: list[FindingOut]
    remaining: list[FindingOut]


class ScanSummaryOut(BaseModel):
    id: str
    mode: str
    target_label: str
    status: str
    files_scanned: int | None = None
    score: int | None = None
    adjusted_score: int | None = None
    dismissed_count: int = 0
    score_label: str | None = None
    coverage: dict[str, list[str]] | None = None
    summary_counts: dict[str, int] | None = None
    database_engine: str | None = None
    error_message: str | None = None
    created_at: datetime
    completed_at: datetime | None = None


class ScanDetailOut(ScanSummaryOut):
    score_breakdown: dict[str, Any] | None = None
    adjusted_score_breakdown: dict[str, Any] | None = None
    checks_ran: list[dict[str, Any]] | None = None
    checks_skipped: list[dict[str, Any]] | None = None
    findings: list[FindingOut] = []


class GitHubScanRequest(BaseModel):
    repo_url: str = Field(..., min_length=15, max_length=300, description="Public https://github.com/<owner>/<repo> URL")


class LiveScanRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=500, description="Verified https:// or http:// target URL")


class VerifyStartRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)
    method: str = Field(..., pattern="^(dns_txt|well_known)$")


class DomainVerificationOut(BaseModel):
    id: str
    domain: str
    method: str
    token: str
    instruction: str
    verified: bool
    verified_at: datetime | None = None
    expires_at: datetime | None = None
    created_at: datetime


class VerifyCheckResultOut(BaseModel):
    verification: DomainVerificationOut
    message: str


class HealthOut(BaseModel):
    status: str
    app: str
    bind_host: str
    database: dict[str, Any]
    tools: dict[str, bool]
    single_user_localhost_only: bool = True
    scans_enabled: bool = True
    invite_required: bool = False
