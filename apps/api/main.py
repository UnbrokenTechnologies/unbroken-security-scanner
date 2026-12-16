"""Main FastAPI application for Unbroken Security Scanner."""

from __future__ import annotations

import json
import re
import shutil
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from apps.api.schemas import (
    AIExplainRequest,
    ApplyFixRequest,
    BackupActionRequest,
    BackupCreateRequest,
    ChecklistUpdateRequest,
    CreateUserRequest,
    GenerateReportRequest,
    IntegrationSaveRequest,
    LoginRequest,
    ProjectCreateRequest,
    ScheduleCreateRequest,
    StartScanRequest,
    SupabaseAdvisorImportRequest,
    VulnerabilityStatusRequest,
)
from backend.ai_assistant.assistant import AIConsentError, explain_vulnerability_with_ai
from backend.config import Settings, configure_logging, get_settings
from backend.database.backup import create_encrypted_backup, preview_backup, restore_backup
from backend.database.db import DatabaseManager
from backend.reports.generator import export_report
from backend.scan_workers.orchestrator import ScanOrchestrator
from backend.scanner_adapters.external_adapters import get_all_adapters
from backend.scanner_engine.analyzers.sca_analyzer import extract_dependencies, generate_cyclonedx_sbom, generate_spdx_sbom
from backend.scanner_engine.analyzers.supabase_db_analyzer import parse_supabase_advisor_import
from backend.scanner_engine.importer import (
    SUPPORTED_IMPORT_TYPES,
    import_github_repo,
    import_local_folder,
    import_uploaded_artifact,
    import_url_target,
    import_zip_file,
)
from backend.scheduler.manager import LocalScanScheduler
from backend.security.auth import (
    Actor,
    create_access_token,
    get_current_actor,
    get_jwt_secret,
    require_permission,
)
from backend.security.crypto import hash_password, verify_password
from backend.security.validators import SecurityValidationError, validate_local_path


settings = get_settings()
logger = configure_logging(settings.data_dir)
db = DatabaseManager(settings)
orchestrator = ScanOrchestrator(settings, db)
scheduler = LocalScanScheduler(db, orchestrator)


# Simple in-memory rate limiter for auth and sensitive endpoints
_RATE_LIMIT_BUCKETS: dict[str, list[float]] = {}


def _check_rate_limit(key: str, max_calls: int = 30, window_sec: int = 60) -> None:
    now = time.monotonic()
    arr = [t for t in _RATE_LIMIT_BUCKETS.get(key, []) if now - t < window_sec]
    if len(arr) >= max_calls:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Please wait before retrying.")
    arr.append(now)
    _RATE_LIMIT_BUCKETS[key] = arr


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await db.initialize()
    scheduler.start()
    logger.info("Unbroken Security Scanner API started on %s:%s", settings.host, settings.port)
    yield
    await scheduler.stop()


app = FastAPI(
    title="Unbroken Security Scanner API",
    version=settings.version,
    description="Open-source-first software security testing, vulnerability assessment, and security audit platform by Unbroken Technologies.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.web_origin, "http://localhost:3000", "http://127.0.0.1:3000", "tauri://localhost"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "app": settings.app_name,
        "vendor": settings.vendor,
        "version": settings.version,
        "auth_mode": settings.auth_mode,
        "host": settings.host,
    }


# --- Authentication & Users ---
@app.post("/api/auth/login")
async def login(body: LoginRequest, request: Request):
    _check_rate_limit(f"login:{request.client.host if request.client else 'local'}", max_calls=15, window_sec=60)
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM users WHERE username = ? AND is_active = 1", (body.username,))
        user = await cur.fetchone()
        if not user or not verify_password(body.password, user["password_hash"]):
            await db.log_audit(body.username, "login_failed", "user", "", {"reason": "invalid_credentials"})
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")
        cur = await conn.execute(
            "SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = ?",
            (user["id"],),
        )
        roles = [r["name"] for r in await cur.fetchall()]
        token = create_access_token(user["id"], user["username"], roles or ["viewer"], get_jwt_secret(settings))
        await conn.execute("UPDATE users SET last_login_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?", (user["id"],))
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(user["username"], "login_success", "user", user["id"])
    return {"access_token": token, "token_type": "bearer", "user": {"id": user["id"], "username": user["username"], "roles": roles}}


@app.get("/api/auth/me")
async def auth_me(actor: Actor = Depends(get_current_actor)):
    return {
        "user_id": actor.user_id,
        "username": actor.username,
        "roles": actor.roles,
        "permissions": sorted(actor.permissions),
        "is_local_default": actor.is_local_default,
        "auth_mode": settings.auth_mode,
    }


@app.get("/api/users")
async def list_users(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute(
            """
            SELECT u.id, u.username, u.email, u.display_name, u.is_active, u.last_login_at, u.created_at,
                   GROUP_CONCAT(r.name) as roles
            FROM users u
            LEFT JOIN user_roles ur ON ur.user_id = u.id
            LEFT JOIN roles r ON r.id = ur.role_id
            GROUP BY u.id
            ORDER BY u.created_at DESC
            """
        )
        return [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()


@app.post("/api/users")
async def create_user(body: CreateUserRequest, actor: Actor = Depends(require_permission("users:manage"))):
    uid = f"user-{uuid.uuid4().hex[:10]}"
    pw_hash = hash_password(body.password)
    conn = await db.connect()
    try:
        await conn.execute(
            "INSERT INTO users (id, username, email, display_name, password_hash) VALUES (?, ?, ?, ?, ?)",
            (uid, body.username, body.email, body.display_name, pw_hash),
        )
        await conn.execute(
            "INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)",
            (uid, f"role-{body.role}"),
        )
        await conn.commit()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not create user: {exc}") from exc
    finally:
        await conn.close()
    await db.log_audit(actor.username, "create_user", "user", uid, {"role": body.role})
    return {"id": uid, "username": body.username, "role": body.role}


# --- Dashboard ---
@app.get("/api/dashboard/summary")
async def dashboard_summary(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT COUNT(*) as c FROM projects")
        total_projects = (await cur.fetchone())["c"]

        cur = await conn.execute("SELECT COUNT(*) as c FROM scans WHERE status IN ('completed', 'partial_failure')")
        total_completed_scans = (await cur.fetchone())["c"]

        cur = await conn.execute(
            "SELECT AVG(assessment_score) as avg_score, AVG(scan_coverage) as avg_cov FROM security_scores WHERE assessment_score IS NOT NULL"
        )
        score_row = await cur.fetchone()

        cur = await conn.execute(
            """
            SELECT severity, status, COUNT(*) as cnt
            FROM vulnerabilities
            GROUP BY severity, status
            """
        )
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        resolved_cnt = 0
        unresolved_cnt = 0
        for r in await cur.fetchall():
            if r["status"] in ("resolved", "false_positive"):
                resolved_cnt += r["cnt"]
            else:
                unresolved_cnt += r["cnt"]
                if r["severity"] in sev_counts:
                    sev_counts[r["severity"]] += r["cnt"]

        cur = await conn.execute(
            """
            SELECT s.id, s.project_id, p.name as project_name, s.mode, s.status, s.progress_percent, s.created_at, s.completed_at,
                   sc.assessment_score, sc.scan_coverage, sc.release_gate_status
            FROM scans s
            JOIN projects p ON p.id = s.project_id
            LEFT JOIN security_scores sc ON sc.scan_id = s.id
            ORDER BY s.created_at DESC LIMIT 10
            """
        )
        recent_scans = [dict(r) for r in await cur.fetchall()]

        cur = await conn.execute(
            """
            SELECT category, COUNT(*) as count
            FROM vulnerabilities
            WHERE status NOT IN ('resolved', 'false_positive')
            GROUP BY category
            ORDER BY count DESC
            """
        )
        by_category = [dict(r) for r in await cur.fetchall()]

        cur = await conn.execute(
            """
            SELECT p.id, p.name, COUNT(v.id) as open_findings,
                   SUM(CASE WHEN v.severity = 'critical' THEN 1 ELSE 0 END) as critical_count,
                   SUM(CASE WHEN v.severity = 'high' THEN 1 ELSE 0 END) as high_count
            FROM projects p
            LEFT JOIN vulnerabilities v ON v.project_id = p.id AND v.status NOT IN ('resolved', 'false_positive')
            GROUP BY p.id
            ORDER BY open_findings DESC LIMIT 10
            """
        )
        by_project = [dict(r) for r in await cur.fetchall()]

        cur = await conn.execute(
            """
            SELECT s.created_at, sc.assessment_score, sc.scan_coverage
            FROM scans s
            JOIN security_scores sc ON sc.scan_id = s.id
            ORDER BY s.created_at ASC LIMIT 20
            """
        )
        trends = [dict(r) for r in await cur.fetchall()]

        cur = await conn.execute("SELECT name, display_name, category, enabled FROM scanner_engines")
        scanners = [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()

    total_all = resolved_cnt + unresolved_cnt
    rem_progress = round((resolved_cnt / total_all) * 100.0, 1) if total_all > 0 else 0.0

    return {
        "total_projects": total_projects,
        "total_completed_scans": total_completed_scans,
        "average_assessment_score": round(score_row["avg_score"], 1) if score_row and score_row["avg_score"] is not None else None,
        "average_scan_coverage": round(score_row["avg_cov"], 1) if score_row and score_row["avg_cov"] is not None else 0.0,
        "severity_counts": sev_counts,
        "resolved_vulnerabilities": resolved_cnt,
        "unresolved_vulnerabilities": unresolved_cnt,
        "remediation_progress": rem_progress,
        "recent_scans": recent_scans,
        "findings_by_category": by_category,
        "findings_by_project": by_project,
        "security_trends": trends,
        "scanner_engines": scanners,
    }


# --- Projects & 12 Import Methods ---
@app.get("/api/projects")
async def list_projects(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute(
            """
            SELECT p.*, ps.source_type, ps.location, ps.branch, ps.commit_sha, ps.local_workspace_path,
                   (SELECT assessment_score FROM security_scores WHERE project_id = p.id ORDER BY calculated_at DESC LIMIT 1) as latest_score,
                   (SELECT release_gate_status FROM security_scores WHERE project_id = p.id ORDER BY calculated_at DESC LIMIT 1) as release_gate_status,
                   (SELECT COUNT(*) FROM vulnerabilities WHERE project_id = p.id AND status NOT IN ('resolved', 'false_positive')) as open_findings
            FROM projects p
            LEFT JOIN project_sources ps ON ps.id = (
                SELECT id FROM project_sources WHERE project_id = p.id ORDER BY created_at DESC LIMIT 1
            )
            ORDER BY p.created_at DESC
            """
        )
        rows = []
        for r in await cur.fetchall():
            d = dict(r)
            d["detected_technologies"] = json.loads(d.pop("detected_technologies_json", "[]"))
            d["unsupported_technologies"] = json.loads(d.pop("unsupported_technologies_json", "[]"))
            d["exclusions"] = json.loads(d.pop("exclusions_json", "[]"))
            rows.append(d)
        return rows
    finally:
        await conn.close()


@app.post("/api/projects")
async def create_project(body: ProjectCreateRequest, actor: Actor = Depends(require_permission("projects:write"))):
    if body.source_type not in SUPPORTED_IMPORT_TYPES:
        raise HTTPException(status_code=400, detail=f"Unsupported source_type '{body.source_type}'.")

    proj_id = f"proj-{uuid.uuid4().hex[:10]}"
    slug = re.sub(r"[^a-z0-9\-]+", "-", body.name.lower()).strip("-") + f"-{proj_id[-4:]}"
    ws_dir = settings.data_dir / "workspaces" / proj_id
    src_id = f"src-{uuid.uuid4().hex[:10]}"

    try:
        if body.source_type == "local_folder":
            res = import_local_folder(
                body.location,
                ws_dir,
                exclusions=body.exclusions,
                read_only_inplace=body.read_only_inplace,
            )
        elif body.source_type in ("github_public", "github_private"):
            res = import_github_repo(
                body.location,
                ws_dir,
                branch=body.branch,
                access_token=body.access_token if body.source_type == "github_private" else None,
                exclusions=body.exclusions,
            )
            if body.access_token:
                await db.store_secret(f"project_{proj_id}_git_token", body.access_token)
        elif body.source_type in ("live_url", "localhost_url"):
            res = import_url_target(body.location, body.source_type, allow_private=body.allow_private_network)
        elif body.source_type == "database_connection":
            await db.store_secret(f"project_{proj_id}_db_conn", body.location)
            res = {
                "local_workspace_path": None,
                "technologies": {"detected": ["Database"], "unsupported": [], "evidence": {}, "file_count": 0},
            }
            body.location = "[ENCRYPTED_IN_SECRET_STORE]"
        elif body.source_type == "docker_image":
            res = {
                "local_workspace_path": None,
                "technologies": {"detected": ["Docker-based application"], "unsupported": [], "evidence": {}, "file_count": 0},
            }
        else:
            # Spec/binary file path already staged or local file
            fpath = validate_local_path(body.location)
            if not fpath.exists():
                raise SecurityValidationError(f"File not found: {fpath}")
            if body.source_type == "zip_archive":
                res = import_zip_file(fpath, ws_dir, settings, exclusions=body.exclusions)
            else:
                res = import_uploaded_artifact(fpath, ws_dir, body.source_type)
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    tech = res.get("technologies", {})
    detected = tech.get("detected", [])
    unsupported = tech.get("unsupported", [])
    proj_type = detected[0] if detected else body.source_type

    conn = await db.connect()
    try:
        await conn.execute(
            """
            INSERT INTO projects (id, name, slug, description, project_type, detected_technologies_json, unsupported_technologies_json, exclusions_json, authorization_scope_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                proj_id,
                body.name,
                slug,
                body.description,
                proj_type,
                json.dumps(detected),
                json.dumps(unsupported),
                json.dumps(body.exclusions),
                json.dumps({"allow_private_network": body.allow_private_network}),
            ),
        )
        await conn.execute(
            """
            INSERT INTO project_sources (id, project_id, source_type, location, branch, commit_sha, local_workspace_path, file_count, total_bytes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                src_id,
                proj_id,
                body.source_type,
                body.location,
                res.get("branch") or body.branch,
                res.get("commit_sha"),
                res.get("local_workspace_path"),
                res.get("file_count", 0),
                res.get("total_bytes", 0),
            ),
        )
        await conn.commit()
    finally:
        await conn.close()

    await db.log_audit(actor.username, "create_project", "project", proj_id, {"source_type": body.source_type})
    return {
        "id": proj_id,
        "name": body.name,
        "source_type": body.source_type,
        "detected_technologies": detected,
        "unsupported_technologies": unsupported,
        "local_workspace_path": res.get("local_workspace_path"),
        "commit_sha": res.get("commit_sha"),
    }


@app.post("/api/projects/upload")
async def upload_project_artifact(
    name: str = Form(...),
    source_type: str = Form(...),
    description: str = Form(""),
    file: UploadFile = File(...),
    actor: Actor = Depends(require_permission("projects:write")),
):
    """Upload ZIP archive, OpenAPI/Swagger, Postman collection, Android APK, or Windows EXE/MSI safely."""
    if source_type not in ("zip_archive", "openapi_spec", "postman_collection", "android_apk", "windows_binary"):
        raise HTTPException(status_code=400, detail="Invalid upload source_type.")

    safe_name = Path(file.filename or "upload.bin").name
    upload_dir = settings.data_dir / "uploads" / uuid.uuid4().hex[:10]
    upload_dir.mkdir(parents=True, exist_ok=True)
    staged_file = upload_dir / safe_name

    max_bytes = settings.max_upload_mb * 1024 * 1024
    written = 0
    with staged_file.open("wb") as out:
        while True:
            chunk = await file.read(65536)
            if not chunk:
                break
            written += len(chunk)
            if written > max_bytes:
                staged_file.unlink(missing_ok=True)
                raise HTTPException(status_code=413, detail=f"Upload exceeds {settings.max_upload_mb} MB limit.")
            out.write(chunk)

    req = ProjectCreateRequest(
        name=name,
        description=description,
        source_type=source_type,
        location=str(staged_file),
    )
    return await create_project(req, actor=actor)


@app.get("/api/projects/{project_id}")
async def get_project(project_id: str, _: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,))
        proj = await cur.fetchone()
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        cur = await conn.execute("SELECT * FROM project_sources WHERE project_id = ? ORDER BY created_at DESC", (project_id,))
        sources = [dict(r) for r in await cur.fetchall()]
        d = dict(proj)
        d["detected_technologies"] = json.loads(d.pop("detected_technologies_json", "[]"))
        d["unsupported_technologies"] = json.loads(d.pop("unsupported_technologies_json", "[]"))
        d["exclusions"] = json.loads(d.pop("exclusions_json", "[]"))
        d["sources"] = sources
        return d
    finally:
        await conn.close()


@app.delete("/api/projects/{project_id}")
async def delete_project(project_id: str, actor: Actor = Depends(require_permission("projects:write"))):
    conn = await db.connect()
    try:
        await conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        await conn.commit()
    finally:
        await conn.close()
    ws_dir = settings.data_dir / "workspaces" / project_id
    if ws_dir.exists():
        shutil.rmtree(ws_dir, ignore_errors=True)
    await db.log_audit(actor.username, "delete_project", "project", project_id)
    return {"deleted": True}


# --- Scans & Live Progress ---
@app.get("/api/scan-profiles")
async def list_scan_profiles(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM scan_profiles")
        out = []
        for r in await cur.fetchall():
            d = dict(r)
            d["enabled_modules"] = json.loads(d.pop("enabled_modules_json", "[]"))
            d["enabled_scanners"] = json.loads(d.pop("enabled_scanners_json", "[]"))
            d["config"] = json.loads(d.pop("config_json", "{}"))
            out.append(d)
        return out
    finally:
        await conn.close()


@app.post("/api/scans")
async def start_scan(body: StartScanRequest, actor: Actor = Depends(require_permission("scans:run"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT id FROM projects WHERE id = ?", (body.project_id,))
        if not await cur.fetchone():
            raise HTTPException(status_code=404, detail="Project not found.")

        modules = body.modules
        scanners = body.scanners
        if body.profile_id:
            cur = await conn.execute("SELECT * FROM scan_profiles WHERE id = ?", (body.profile_id,))
            prof = await cur.fetchone()
            if prof:
                if modules is None:
                    modules = json.loads(prof["enabled_modules_json"])
                if scanners is None:
                    scanners = json.loads(prof["enabled_scanners_json"])

        if modules is None:
            if body.mode == "quick":
                modules = ["secrets", "dependencies", "source_code", "configuration", "web_passive"]
            elif body.mode == "full":
                modules = ["secrets", "dependencies", "source_code", "configuration", "infrastructure", "database", "supabase", "auth", "api", "web_passive", "mobile", "windows", "payment", "erp"]
            else:
                modules = ["secrets", "dependencies", "source_code", "configuration"]

        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        await conn.execute(
            """
            INSERT INTO scans (id, project_id, profile_id, baseline_scan_id, mode, status, offline_mode, vuln_db_freshness_date, authorized_by, authorization_note)
            VALUES (?, ?, ?, ?, ?, 'queued', ?, '2026-12-16', ?, ?)
            """,
            (
                scan_id,
                body.project_id,
                body.profile_id,
                body.baseline_scan_id,
                body.mode,
                1 if body.offline else 0,
                body.authorized_by or actor.username,
                body.authorization_note,
            ),
        )
        await conn.commit()
    finally:
        await conn.close()

    await db.log_audit(actor.username, "start_scan", "scan", scan_id, {"project_id": body.project_id, "mode": body.mode})
    await orchestrator.start_scan(
        scan_id,
        {
            "modules": modules,
            "scanners": scanners or [],
            "offline": body.offline or body.mode == "offline",
            "target_url": body.target_url,
            "allow_private": body.allow_private,
            "timeout_seconds": body.timeout_seconds,
            "auth_headers": body.auth_headers,
        },
    )
    return {"scan_id": scan_id, "status": "queued", "mode": body.mode}


@app.get("/api/scans")
async def list_scans(project_id: str | None = None, _: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        sql = """
            SELECT s.*, p.name as project_name, sc.assessment_score, sc.scan_coverage, sc.evidence_confidence,
                   sc.remediation_progress, sc.is_provisional, sc.release_gate_status
            FROM scans s
            JOIN projects p ON p.id = s.project_id
            LEFT JOIN security_scores sc ON sc.scan_id = s.id
        """
        params: tuple[Any, ...] = ()
        if project_id:
            sql += " WHERE s.project_id = ?"
            params = (project_id,)
        sql += " ORDER BY s.created_at DESC LIMIT 100"
        cur = await conn.execute(sql, params)
        rows = []
        for r in await cur.fetchall():
            d = dict(r)
            d["summary"] = json.loads(d.pop("summary_json", "{}") or "{}")
            rows.append(d)
        return rows
    finally:
        await conn.close()


@app.get("/api/scans/{scan_id}")
async def get_scan_detail(scan_id: str, _: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT s.*, p.name as project_name FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?", (scan_id,))
        scan = await cur.fetchone()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found.")
        cur = await conn.execute("SELECT * FROM scan_jobs WHERE scan_id = ? ORDER BY started_at ASC", (scan_id,))
        jobs = [dict(r) for r in await cur.fetchall()]
        cur = await conn.execute("SELECT * FROM scan_events WHERE scan_id = ? ORDER BY id ASC LIMIT 500", (scan_id,))
        events = [dict(r) for r in await cur.fetchall()]
        cur = await conn.execute("SELECT * FROM security_scores WHERE scan_id = ?", (scan_id,))
        score_row = await cur.fetchone()
        score = None
        if score_row:
            score = dict(score_row)
            score["release_gate_reasons"] = json.loads(score.pop("release_gate_reasons_json", "[]"))
            score["category_breakdown"] = json.loads(score.pop("category_breakdown_json", "[]"))

        d = dict(scan)
        d["summary"] = json.loads(d.pop("summary_json", "{}") or "{}")
        d["jobs"] = jobs
        d["events"] = events
        d["security_score"] = score
        return d
    finally:
        await conn.close()


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str, actor: Actor = Depends(require_permission("scans:run"))):
    await orchestrator.cancel_scan(scan_id)
    await db.log_audit(actor.username, "cancel_scan", "scan", scan_id)
    return {"scan_id": scan_id, "status": "cancelled"}


@app.websocket("/ws/scans/{scan_id}")
async def ws_scan_progress(websocket: WebSocket, scan_id: str):
    await orchestrator.ws_manager.connect(scan_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        orchestrator.ws_manager.disconnect(scan_id, websocket)


# --- Vulnerabilities & Security Fix Center ---
@app.get("/api/vulnerabilities")
async def list_vulnerabilities(
    project_id: str | None = None,
    scan_id: str | None = None,
    category: str | None = None,
    module: str | None = None,
    severity: str | None = None,
    status_filter: str | None = None,
    _: Actor = Depends(require_permission("vulnerabilities:read")),
):
    conn = await db.connect()
    try:
        clauses = []
        params: list[Any] = []
        if project_id:
            clauses.append("v.project_id = ?")
            params.append(project_id)
        if scan_id:
            clauses.append("v.scan_id = ?")
            params.append(scan_id)
        if category:
            clauses.append("v.category = ?")
            params.append(category)
        if module:
            clauses.append("v.module = ?")
            params.append(module)
        if severity:
            clauses.append("v.severity = ?")
            params.append(severity)
        if status_filter:
            clauses.append("v.status = ?")
            params.append(status_filter)

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        cur = await conn.execute(
            f"""
            SELECT v.*, p.name as project_name
            FROM vulnerabilities v
            JOIN projects p ON p.id = v.project_id
            {where}
            ORDER BY CASE v.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, v.first_seen_at DESC
            LIMIT 500
            """,
            tuple(params),
        )
        vulns = [dict(r) for r in await cur.fetchall()]
        for v in vulns:
            c2 = await conn.execute("SELECT * FROM affected_files WHERE vulnerability_id = ?", (v["id"],))
            v["affected_files"] = [dict(af) for af in await c2.fetchall()]
            c3 = await conn.execute("SELECT * FROM vulnerability_evidence WHERE vulnerability_id = ?", (v["id"],))
            v["evidence"] = [dict(ev) for ev in await c3.fetchall()]
            c4 = await conn.execute("SELECT * FROM remediation_patches WHERE vulnerability_id = ? ORDER BY created_at DESC LIMIT 1", (v["id"],))
            patch = await c4.fetchone()
            v["patch"] = dict(patch) if patch else None
        return vulns
    finally:
        await conn.close()


@app.patch("/api/vulnerabilities/{vuln_id}/status")
async def update_vulnerability_status(
    vuln_id: str,
    body: VulnerabilityStatusRequest,
    actor: Actor = Depends(require_permission("vulnerabilities:triage")),
):
    allowed = {"open", "in_progress", "fixed_pending_verification", "resolved", "accepted_risk", "false_positive"}
    if body.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {sorted(allowed)}")

    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Vulnerability not found.")

        if body.status == "accepted_risk" and not body.justification:
            raise HTTPException(status_code=400, detail="Accepting risk requires a written justification.")
        if body.status == "false_positive" and not body.evidence:
            raise HTTPException(status_code=400, detail="Marking false positive requires supporting evidence.")

        await conn.execute(
            """
            UPDATE vulnerabilities
            SET status = ?, assigned_to = COALESCE(?, assigned_to), due_date = COALESCE(?, due_date),
                resolved_at = CASE WHEN ? = 'resolved' THEN strftime('%Y-%m-%dT%H:%M:%fZ','now') ELSE resolved_at END
            WHERE id = ?
            """,
            (body.status, body.assigned_to, body.due_date, body.status, vuln_id),
        )
        await conn.execute(
            "INSERT INTO vulnerability_status_history (id, vulnerability_id, old_status, new_status, changed_by, reason) VALUES (?, ?, ?, ?, ?, ?)",
            (f"vsh-{uuid.uuid4().hex[:10]}", vuln_id, row["status"], body.status, actor.username, body.reason),
        )
        if body.status == "accepted_risk" and body.justification:
            await conn.execute(
                "INSERT INTO accepted_risks (id, vulnerability_id, justification, approved_by) VALUES (?, ?, ?, ?)",
                (f"ar-{uuid.uuid4().hex[:10]}", vuln_id, body.justification, actor.username),
            )
        if body.status == "false_positive" and body.evidence:
            await conn.execute(
                "INSERT INTO false_positive_reviews (id, vulnerability_id, evidence, reviewed_by) VALUES (?, ?, ?, ?)",
                (f"fp-{uuid.uuid4().hex[:10]}", vuln_id, body.evidence, actor.username),
            )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "update_vulnerability_status", "vulnerability", vuln_id, {"new_status": body.status})
    return {"id": vuln_id, "status": body.status}


@app.post("/api/fixes/{patch_id}/apply")
async def apply_remediation_fix(
    patch_id: str,
    body: ApplyFixRequest,
    actor: Actor = Depends(require_permission("fixes:apply")),
):
    if not body.explicit_approval:
        raise HTTPException(status_code=400, detail="Explicit approval is required before modifying any project file.")

    conn = await db.connect()
    try:
        cur = await conn.execute(
            """
            SELECT rp.*, v.project_id, ps.local_workspace_path
            FROM remediation_patches rp
            JOIN vulnerabilities v ON v.id = rp.vulnerability_id
            JOIN project_sources ps ON ps.project_id = v.project_id
            WHERE rp.id = ?
            ORDER BY ps.created_at DESC LIMIT 1
            """,
            (patch_id,),
        )
        patch = await cur.fetchone()
        if not patch or not patch["local_workspace_path"]:
            raise HTTPException(status_code=404, detail="Patch or local project workspace not found.")

        ws_root = Path(patch["local_workspace_path"]).resolve()
        target_file = validate_local_path(ws_root / patch["file_path"], allowed_root=ws_root)
        if not target_file.exists():
            raise HTTPException(status_code=404, detail="Target file does not exist in workspace.")

        content = target_file.read_text(encoding="utf-8")
        if patch["original_code"] not in content:
            raise HTTPException(status_code=409, detail="Original code snippet no longer matches file contents.")

        # Backup before applying
        backup_dir = settings.data_dir / "backups" / "fix_backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_file = backup_dir / f"{patch_id}_{target_file.name}.bak"
        shutil.copy2(target_file, backup_file)

        new_content = content.replace(patch["original_code"], patch["proposed_code"], 1)
        target_file.write_text(new_content, encoding="utf-8")

        await conn.execute(
            "UPDATE remediation_patches SET status = 'applied', backup_path = ?, applied_by = ?, applied_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
            (str(backup_file), actor.username, patch_id),
        )
        # Mark pending verification, NEVER auto-resolved without re-scan
        await conn.execute(
            "UPDATE vulnerabilities SET status = 'fixed_pending_verification' WHERE id = ?",
            (patch["vulnerability_id"],),
        )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "apply_fix", "remediation_patch", patch_id)
    return {"patch_id": patch_id, "status": "applied", "vulnerability_status": "fixed_pending_verification"}


@app.post("/api/fixes/{patch_id}/rollback")
async def rollback_remediation_fix(patch_id: str, actor: Actor = Depends(require_permission("fixes:apply"))):
    conn = await db.connect()
    try:
        cur = await conn.execute(
            """
            SELECT rp.*, ps.local_workspace_path
            FROM remediation_patches rp
            JOIN vulnerabilities v ON v.id = rp.vulnerability_id
            JOIN project_sources ps ON ps.project_id = v.project_id
            WHERE rp.id = ?
            ORDER BY ps.created_at DESC LIMIT 1
            """,
            (patch_id,),
        )
        patch = await cur.fetchone()
        if not patch or not patch["backup_path"] or not Path(patch["backup_path"]).exists():
            raise HTTPException(status_code=404, detail="Backup file for rollback not found.")
        ws_root = Path(patch["local_workspace_path"]).resolve()
        target_file = validate_local_path(ws_root / patch["file_path"], allowed_root=ws_root)
        shutil.copy2(Path(patch["backup_path"]), target_file)
        await conn.execute("UPDATE remediation_patches SET status = 'rolled_back' WHERE id = ?", (patch_id,))
        await conn.execute("UPDATE vulnerabilities SET status = 'open' WHERE id = ?", (patch["vulnerability_id"],))
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "rollback_fix", "remediation_patch", patch_id)
    return {"patch_id": patch_id, "status": "rolled_back"}


# --- Scanner Manager ---
@app.get("/api/scanners")
async def list_scanners(_: Actor = Depends(require_permission("projects:read"))):
    adapters = get_all_adapters()
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM scanner_engines ORDER BY category, display_name")
        rows = [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()

    results = []
    for r in rows:
        name = r["name"]
        platforms = json.loads(r.pop("platforms_json", "[]"))
        if name.startswith("builtin-"):
            det = {
                "status": "available",
                "installed_version": "1.0.0 (Native)",
                "binary_path": "built-in",
                "health_status": "healthy",
            }
        elif name in adapters:
            det = await adapters[name].detect()
        else:
            det = {"status": "unavailable", "installed_version": None, "binary_path": None, "health_status": "not_installed"}

        results.append(
            {
                **r,
                "platforms": platforms,
                "latest_known_version": "Latest Official Release",
                **det,
            }
        )
    return results


@app.post("/api/scanners/{scanner_name}/toggle")
async def toggle_scanner(scanner_name: str, enabled: bool = True, actor: Actor = Depends(require_permission("scanners:manage"))):
    conn = await db.connect()
    try:
        await conn.execute("UPDATE scanner_engines SET enabled = ? WHERE name = ?", (1 if enabled else 0, scanner_name))
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "toggle_scanner", "scanner_engine", scanner_name, {"enabled": enabled})
    return {"name": scanner_name, "enabled": enabled}


@app.post("/api/scanners/{scanner_name}/test")
async def test_scanner(scanner_name: str, _: Actor = Depends(require_permission("scanners:manage"))):
    if scanner_name.startswith("builtin-"):
        return {"scanner_name": scanner_name, "status": "available", "health_status": "healthy", "installed_version": "1.0.0 (Native)"}
    adapters = get_all_adapters()
    if scanner_name not in adapters:
        raise HTTPException(status_code=404, detail="Scanner adapter not found.")
    return await adapters[scanner_name].detect()


# --- AI Security Assistant ---
@app.post("/api/ai/explain")
async def ai_explain(body: AIExplainRequest, actor: Actor = Depends(require_permission("ai:use"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM vulnerabilities WHERE id = ?", (body.vulnerability_id,))
        vuln = await cur.fetchone()
        if not vuln:
            raise HTTPException(status_code=404, detail="Vulnerability not found.")
        cur = await conn.execute("SELECT * FROM affected_files WHERE vulnerability_id = ? LIMIT 1", (body.vulnerability_id,))
        af = await cur.fetchone()
        cur = await conn.execute("SELECT * FROM vulnerability_evidence WHERE vulnerability_id = ? LIMIT 1", (body.vulnerability_id,))
        ev = await cur.fetchone()
        cur = await conn.execute("SELECT * FROM remediation_patches WHERE vulnerability_id = ? LIMIT 1", (body.vulnerability_id,))
        patch = await cur.fetchone()
    finally:
        await conn.close()

    finding_dict = dict(vuln)
    if af:
        finding_dict["file_path"] = af["file_path"]
        finding_dict["start_line"] = af["start_line"]
    if ev:
        finding_dict["evidence_redacted"] = ev["redacted_content"]
    if patch:
        finding_dict["original_code"] = patch["original_code"]
        finding_dict["proposed_code"] = patch["proposed_code"]

    try:
        reply = await explain_vulnerability_with_ai(
            finding=finding_dict,
            settings=settings,
            db=db,
            provider=body.provider,
            language=body.language,
            cloud_consent=body.cloud_consent,
            model_name=body.model_name,
        )
    except AIConsentError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    await db.log_audit(actor.username, "ai_explain", "vulnerability", body.vulnerability_id, {"provider": body.provider, "lang": body.language})
    return reply


# --- Compliance & Checklists ---
@app.get("/api/compliance/frameworks")
async def list_compliance_frameworks(project_id: str | None = None, _: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM compliance_frameworks")
        frameworks = [dict(r) for r in await cur.fetchall()]
        for fw in frameworks:
            c2 = await conn.execute("SELECT * FROM compliance_controls WHERE framework_id = ?", (fw["id"],))
            ctrls = [dict(c) for c in await c2.fetchall()]
            if project_id:
                for c in ctrls:
                    c3 = await conn.execute(
                        "SELECT status, evidence_summary, linked_vulnerability_ids_json FROM compliance_assessments WHERE project_id = ? AND control_id = ? ORDER BY updated_at DESC LIMIT 1",
                        (project_id, c["id"]),
                    )
                    arow = await c3.fetchone()
                    c["assessment_status"] = arow["status"] if arow else "not_tested"
                    c["evidence_summary"] = arow["evidence_summary"] if arow else ""
            fw["controls"] = ctrls
        return frameworks
    finally:
        await conn.close()


@app.post("/api/supabase/import-advisor")
async def import_supabase_advisor(body: SupabaseAdvisorImportRequest, actor: Actor = Depends(require_permission("vulnerabilities:triage"))):
    normalized = parse_supabase_advisor_import(body.findings_json)
    conn = await db.connect()
    try:
        for nf in normalized:
            vid = f"vuln-{uuid.uuid4().hex[:12]}"
            await conn.execute(
                """
                INSERT INTO vulnerabilities (id, project_id, scan_id, fingerprint, title, description, category, module, scanner_name, rule_id, severity, owasp_category, confidence, remediation_summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (vid, body.project_id, body.scan_id, nf.compute_fingerprint(), nf.title, nf.description, nf.category, nf.module, nf.scanner_name, nf.rule_id, nf.severity, nf.owasp_category, nf.confidence, nf.remediation_summary),
            )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "import_supabase_advisor", "project", body.project_id, {"count": len(normalized)})
    return {"imported": len(normalized)}


@app.get("/api/projects/{project_id}/sbom")
async def get_project_sbom(project_id: str, fmt: str = "cyclonedx", _: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT name FROM projects WHERE id = ?", (project_id,))
        proj = await cur.fetchone()
        cur = await conn.execute("SELECT local_workspace_path FROM project_sources WHERE project_id = ? ORDER BY created_at DESC LIMIT 1", (project_id,))
        src = await cur.fetchone()
    finally:
        await conn.close()
    if not proj or not src or not src["local_workspace_path"]:
        raise HTTPException(status_code=404, detail="Project workspace not found.")
    ws = Path(src["local_workspace_path"])
    deps = extract_dependencies(ws) if ws.exists() else []
    if fmt == "spdx":
        return generate_spdx_sbom(proj["name"], deps)
    return generate_cyclonedx_sbom(proj["name"], deps)


# --- Reports ---
@app.post("/api/reports/generate")
async def generate_report_endpoint(body: GenerateReportRequest, actor: Actor = Depends(require_permission("reports:export"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM projects WHERE id = ?", (body.project_id,))
        proj = await cur.fetchone()
        cur = await conn.execute("SELECT * FROM project_sources WHERE project_id = ? ORDER BY created_at DESC LIMIT 1", (body.project_id,))
        src = await cur.fetchone()
        cur = await conn.execute("SELECT * FROM scans WHERE id = ?", (body.scan_id,))
        scan = await cur.fetchone()
        cur = await conn.execute("SELECT * FROM security_scores WHERE scan_id = ?", (body.scan_id,))
        score = await cur.fetchone()
        cur = await conn.execute("SELECT * FROM scan_jobs WHERE scan_id = ?", (body.scan_id,))
        jobs = [dict(r) for r in await cur.fetchall()]
        cur = await conn.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (body.scan_id,))
        vulns = [dict(r) for r in await cur.fetchall()]
        for v in vulns:
            c2 = await conn.execute("SELECT * FROM affected_files WHERE vulnerability_id = ?", (v["id"],))
            v["affected_files"] = [dict(af) for af in await c2.fetchall()]
        cur = await conn.execute("SELECT * FROM report_templates WHERE id = ?", (body.template_id,))
        tpl = await cur.fetchone()
    finally:
        await conn.close()

    if not proj or not scan:
        raise HTTPException(status_code=404, detail="Project or scan not found.")

    ext_map = {"pdf": "pdf", "xlsx": "xlsx", "csv": "csv", "html": "html", "json": "json", "sarif": "sarif.json", "cyclonedx": "cdx.json", "spdx": "spdx.json"}
    if body.format not in ext_map:
        raise HTTPException(status_code=400, detail=f"Unsupported format '{body.format}'.")

    rep_id = f"rep-{uuid.uuid4().hex[:10]}"
    out_file = settings.data_dir / "reports" / f"{rep_id}_{proj['slug']}.{ext_map[body.format]}"
    meta = export_report(
        fmt=body.format,
        output_path=out_file,
        project=dict(proj),
        source=dict(src) if src else None,
        scan=dict(scan),
        score=dict(score) if score else None,
        findings=vulns,
        jobs=jobs,
        template=dict(tpl) if tpl else None,
    )

    conn = await db.connect()
    try:
        await conn.execute(
            "INSERT INTO reports (id, project_id, scan_id, template_id, format, file_path, file_size, sha256_hash, generated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (rep_id, body.project_id, body.scan_id, body.template_id, body.format, meta["file_path"], meta["file_size"], meta["sha256_hash"], actor.username),
        )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "generate_report", "report", rep_id, {"format": body.format})
    return {"id": rep_id, "format": body.format, **meta}


@app.get("/api/reports")
async def list_reports(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute(
            """
            SELECT r.*, p.name as project_name
            FROM reports r JOIN projects p ON p.id = r.project_id
            ORDER BY r.created_at DESC LIMIT 100
            """
        )
        return [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()


@app.get("/api/reports/{report_id}/download")
async def download_report(report_id: str, _: Actor = Depends(require_permission("reports:export"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,))
        rep = await cur.fetchone()
    finally:
        await conn.close()
    if not rep or not Path(rep["file_path"]).exists():
        raise HTTPException(status_code=404, detail="Report file not found.")
    return FileResponse(rep["file_path"], filename=Path(rep["file_path"]).name)


# --- Schedules, Notifications, Audit Logs, Integrations, Backups ---
@app.get("/api/schedules")
async def list_schedules(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute(
            "SELECT sc.*, p.name as project_name FROM scan_schedules sc JOIN projects p ON p.id = sc.project_id ORDER BY sc.created_at DESC"
        )
        return [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()


@app.post("/api/schedules")
async def create_schedule(body: ScheduleCreateRequest, actor: Actor = Depends(require_permission("scans:run"))):
    sid = f"sched-{uuid.uuid4().hex[:10]}"
    from datetime import datetime, timedelta, timezone
    next_run = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    conn = await db.connect()
    try:
        await conn.execute(
            "INSERT INTO scan_schedules (id, project_id, profile_id, schedule_type, cron_or_interval, next_run_at) VALUES (?, ?, ?, ?, ?, ?)",
            (sid, body.project_id, body.profile_id, body.schedule_type, body.cron_or_interval, next_run),
        )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "create_schedule", "scan_schedule", sid)
    return {"id": sid, "next_run_at": next_run, "note": "Local scheduler runs while the Unbroken backend/desktop service is active."}


@app.get("/api/notifications")
async def list_notifications(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM notifications ORDER BY created_at DESC LIMIT 100")
        return [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()


@app.post("/api/notifications/{notif_id}/read")
async def mark_notification_read(notif_id: str, _: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        await conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (notif_id,))
        await conn.commit()
    finally:
        await conn.close()
    return {"id": notif_id, "is_read": True}


@app.get("/api/audit-logs")
async def list_audit_logs(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200")
        return [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()


@app.get("/api/integrations")
async def list_integrations(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT id, provider, enabled, config_json, secret_ref, updated_at FROM integrations")
        out = []
        for r in await cur.fetchall():
            d = dict(r)
            d["config"] = json.loads(d.pop("config_json", "{}"))
            d["has_secret"] = bool(d.pop("secret_ref"))
            out.append(d)
        return out
    finally:
        await conn.close()


@app.post("/api/integrations")
async def save_integration(body: IntegrationSaveRequest, actor: Actor = Depends(require_permission("settings:manage"))):
    secret_ref = None
    if body.secret_value:
        secret_ref = f"ai_{body.provider}_api_key" if body.provider in ("openai", "gemini", "claude") else f"int_{body.provider}_secret"
        await db.store_secret(secret_ref, body.secret_value)
    conn = await db.connect()
    try:
        await conn.execute(
            """
            INSERT INTO integrations (id, provider, enabled, config_json, secret_ref, updated_at)
            VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            ON CONFLICT(provider) DO UPDATE SET
                enabled = excluded.enabled,
                config_json = excluded.config_json,
                secret_ref = COALESCE(excluded.secret_ref, integrations.secret_ref),
                updated_at = excluded.updated_at
            """,
            (f"int-{body.provider}", body.provider, 1 if body.enabled else 0, json.dumps(body.config), secret_ref),
        )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "save_integration", "integration", body.provider)
    return {"provider": body.provider, "enabled": body.enabled, "secret_stored_encrypted": bool(secret_ref)}


@app.get("/api/backups")
async def list_backups(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT * FROM backup_history ORDER BY created_at DESC LIMIT 50")
        return [dict(r) for r in await cur.fetchall()]
    finally:
        await conn.close()


@app.post("/api/backups")
async def create_backup_endpoint(body: BackupCreateRequest, actor: Actor = Depends(require_permission("backups:manage"))):
    res = create_encrypted_backup(settings, body.passphrase, backup_type="manual")
    bid = f"bak-{uuid.uuid4().hex[:10]}"
    conn = await db.connect()
    try:
        await conn.execute(
            "INSERT INTO backup_history (id, backup_type, file_path, encrypted, sha256_hash, size_bytes) VALUES (?, 'manual', ?, 1, ?, ?)",
            (bid, res["file_path"], res["sha256_hash"], res["size_bytes"]),
        )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "create_backup", "backup", bid)
    return {"id": bid, **res}


@app.post("/api/backups/preview")
async def preview_backup_endpoint(body: BackupActionRequest, _: Actor = Depends(require_permission("backups:manage"))):
    try:
        bp = validate_local_path(body.file_path, allowed_root=settings.data_dir / "backups")
        return preview_backup(bp, body.passphrase)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/backups/restore")
async def restore_backup_endpoint(body: BackupActionRequest, actor: Actor = Depends(require_permission("backups:manage"))):
    try:
        bp = validate_local_path(body.file_path, allowed_root=settings.data_dir / "backups")
        res = restore_backup(settings, bp, body.passphrase, confirm=body.confirm)
        await db.log_audit(actor.username, "restore_backup", "backup", bp.name)
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/settings")
async def get_app_settings(_: Actor = Depends(require_permission("projects:read"))):
    conn = await db.connect()
    try:
        cur = await conn.execute("SELECT key, value_json FROM application_settings")
        return {r["key"]: json.loads(r["value_json"]) for r in await cur.fetchall()}
    finally:
        await conn.close()


@app.put("/api/settings")
async def update_app_settings(payload: dict[str, Any], actor: Actor = Depends(require_permission("settings:manage"))):
    conn = await db.connect()
    try:
        for k, v in payload.items():
            await conn.execute(
                """
                INSERT INTO application_settings (key, value_json, updated_at)
                VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                """,
                (k, json.dumps(v)),
            )
        await conn.commit()
    finally:
        await conn.close()
    await db.log_audit(actor.username, "update_settings", "application_settings", "global", {"keys": list(payload.keys())})
    return {"updated": True}
