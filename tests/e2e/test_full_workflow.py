"""End-to-End FastAPI workflow test: import -> scan -> findings -> fix apply & rollback -> reports -> cancel."""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from fastapi.testclient import TestClient

import apps.api.main as api_main
from backend.config import Settings
from backend.database.db import DatabaseManager
from backend.scan_workers.orchestrator import ScanOrchestrator


FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "vulnerable_app"


def test_full_api_workflow(tmp_path: Path):
    # Isolate database and workspace in tmp_path
    work_copy = tmp_path / "target_repo"
    shutil.copytree(FIXTURE_DIR, work_copy)

    test_settings = Settings(data_dir=tmp_path / "data", database_path=(tmp_path / "data" / "e2e.db"))
    test_settings.data_dir.mkdir(parents=True, exist_ok=True)
    api_main.settings = test_settings
    api_main.db = DatabaseManager(test_settings)
    api_main.orchestrator = ScanOrchestrator(test_settings, api_main.db)

    with TestClient(api_main.app) as client:
        # 1. Health check
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        # 2. Import local folder
        r = client.post(
            "/api/projects",
            json={
                "name": "E2E Vulnerable App",
                "source_type": "local_folder",
                "location": str(work_copy),
                "read_only_inplace": True,
            },
        )
        assert r.status_code == 200, r.text
        proj = r.json()
        assert "Python" in proj["detected_technologies"]

        # 3. Start Offline Quick/Full Scan
        r = client.post(
            "/api/scans",
            json={
                "project_id": proj["id"],
                "mode": "offline",
                "offline": True,
                "modules": ["secrets", "source_code", "dependencies", "supabase", "api"],
            },
        )
        assert r.status_code == 200
        scan_id = r.json()["scan_id"]

        # Wait for async scan completion
        detail = None
        for _ in range(40):
            res = client.get(f"/api/scans/{scan_id}")
            assert res.status_code == 200
            detail = res.json()
            if detail["status"] in ("completed", "partial_failure", "failed"):
                break
            time.sleep(0.25)

        assert detail is not None
        assert detail["status"] in ("completed", "partial_failure"), f"Scan failed: {detail}"
        assert detail["security_score"] is not None

        # 4. Fetch vulnerabilities & verify patch apply + rollback
        vulns = client.get(f"/api/vulnerabilities?scan_id={scan_id}").json()
        assert len(vulns) > 0
        patchable = next((v for v in vulns if v.get("patch")), None)
        assert patchable is not None
        patch_id = patchable["patch"]["id"]

        # Must fail without explicit approval
        r_deny = client.post(f"/api/fixes/{patch_id}/apply", json={"explicit_approval": False})
        assert r_deny.status_code == 400

        # Apply with explicit approval -> pending verification (NOT auto-resolved)
        r_apply = client.post(f"/api/fixes/{patch_id}/apply", json={"explicit_approval": True})
        assert r_apply.status_code == 200
        assert r_apply.json()["vulnerability_status"] == "fixed_pending_verification"

        # Rollback patch
        r_rb = client.post(f"/api/fixes/{patch_id}/rollback")
        assert r_rb.status_code == 200
        assert r_rb.json()["status"] == "rolled_back"

        # 5. Generate PDF and SARIF reports
        for fmt in ("pdf", "sarif"):
            r_rep = client.post("/api/reports/generate", json={"project_id": proj["id"], "scan_id": scan_id, "format": fmt})
            assert r_rep.status_code == 200
            rep_id = r_rep.json()["id"]
            dl = client.get(f"/api/reports/{rep_id}/download")
            assert dl.status_code == 200
            assert len(dl.content) > 50

        # 6. Verify Dashboard summary & Audit logs
        dash = client.get("/api/dashboard/summary").json()
        assert dash["total_projects"] >= 1
        logs = client.get("/api/audit-logs").json()
        assert any(l["action"] == "apply_fix" for l in logs)
