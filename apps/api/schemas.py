"""Core Pydantic request/response schemas and FastAPI app state."""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str | None = None
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8)
    role: str = "viewer"


class ProjectCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = ""
    source_type: str
    location: str
    branch: str | None = None
    access_token: str | None = None
    exclusions: list[str] = Field(default_factory=list)
    allow_private_network: bool = False
    read_only_inplace: bool = True


class StartScanRequest(BaseModel):
    project_id: str
    mode: str = "quick"
    profile_id: str | None = None
    baseline_scan_id: str | None = None
    modules: list[str] | None = None
    scanners: list[str] | None = None
    offline: bool = False
    target_url: str | None = None
    allow_private: bool = False
    timeout_seconds: int = 300
    authorized_by: str = "local-operator"
    authorization_note: str = "Authorized local/staging security assessment"
    auth_headers: dict[str, str] | None = None


class VulnerabilityStatusRequest(BaseModel):
    status: str
    reason: str = ""
    assigned_to: str | None = None
    due_date: str | None = None
    justification: str | None = None
    evidence: str | None = None


class ApplyFixRequest(BaseModel):
    explicit_approval: bool = False


class AIExplainRequest(BaseModel):
    vulnerability_id: str
    provider: str = "none"
    language: str = "en"
    cloud_consent: bool = False
    model_name: str | None = None


class GenerateReportRequest(BaseModel):
    project_id: str
    scan_id: str
    format: str = "pdf"
    template_id: str = "tpl-default"


class ScheduleCreateRequest(BaseModel):
    project_id: str
    schedule_type: str = "daily"
    cron_or_interval: str = "24h"
    profile_id: str = "profile-quick"


class IntegrationSaveRequest(BaseModel):
    provider: str
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    secret_value: str | None = None


class BackupCreateRequest(BaseModel):
    passphrase: str = Field(min_length=8)


class BackupActionRequest(BaseModel):
    file_path: str
    passphrase: str
    confirm: bool = False


class SupabaseAdvisorImportRequest(BaseModel):
    project_id: str
    scan_id: str
    findings_json: Any


class ChecklistUpdateRequest(BaseModel):
    status: str
    evidence: str = ""
