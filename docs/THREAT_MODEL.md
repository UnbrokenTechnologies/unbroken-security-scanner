# Threat Model — Unbroken Security Scanner

| Threat | Mitigation Implemented | Verification |
|---|---|---|
| Malicious ZIP upload (Zip Slip / Zip Bomb / Symlink) | `safe_extract_zip` pre-validates paths, Unix symlink bits, compression ratio, and streams with byte limit | `tests/security/test_security_controls.py` |
| SSRF via Live URL / Redirects | `validate_url_ssrf` blocks `file://`, `169.254.0.0/16`, RFC1918/loopback (unless explicitly authorized), and checks redirects | `tests/security/test_security_controls.py` |
| Command Injection in Scanner Adapters / Git Clone | List-form `create_subprocess_exec` / `subprocess.run(..., shell=False)`, `validate_git_url`, `validate_safe_subprocess_args` | `tests/security/test_security_controls.py` |
| Secret Leakage in Logs, Evidence, DB, Backups, or AI Prompts | `redact_secrets` masks tokens/keys/DB passwords; `encrypted_secrets` uses Fernet; portable backups drop `encrypted_secrets` | `tests/security/test_security_controls.py` |
| Unauthorized Code Modification by Auto-Fix | `apply_remediation_fix` rejects `explicit_approval=False`, creates backup, supports rollback, sets `fixed_pending_verification` | `tests/e2e/test_full_workflow.py` |
| Prompt Injection from Scanned Code to AI Assistant | Untrusted data wrapped in `<untrusted_finding_data>` tags; AI cannot execute tools, alter scope, or mark issues resolved | `backend/ai_assistant/assistant.py` |
| Unauthorized Cloud Data Exfiltration | Cloud AI providers blocked with HTTP 403 unless `cloud_consent=True` | `tests/security/test_security_controls.py` |
