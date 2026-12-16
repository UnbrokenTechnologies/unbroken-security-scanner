# Security Architecture

## Trust Boundaries & Hardening Controls

1. **Network Binding & CORS**:
   - Backend API binds to `127.0.0.1:8742` by default (`USS_HOST=127.0.0.1`).
   - Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy`) are applied to every API response.
2. **Authentication & RBAC**:
   - Supports `local_single_user` mode for desktop/localhost usage and `rbac_required` mode for multi-user network setups.
   - Passwords hashed with `PBKDF2-HMAC-SHA256` (600,000 iterations, random 16-byte salt, constant-time verify).
   - Roles: `super_admin`, `security_engineer`, `auditor`, `viewer`.
3. **Encrypted Secret Store**:
   - GitHub tokens, DB connection strings, and optional AI API keys are encrypted via Fernet (`cryptography`) in `encrypted_secrets` and never stored in plaintext DB columns or portable backups.
4. **Input & Archive Safety**:
   - `safe_extract_zip` validates every ZIP entry before extraction to block Zip Slip (`..`, absolute/drive paths), symlinks, file-count bombs, and decompression bombs.
   - Imported source code and uploaded Windows/Android binaries are never automatically executed.
5. **SSRF & Subprocess Safety**:
   - `validate_url_ssrf` blocks non-HTTP schemes, cloud metadata (`169.254.169.254`), and private/loopback IPs unless explicitly authorized for localhost/staging assessment.
   - All scanner subprocess invocations use list-form `asyncio.create_subprocess_exec` (`shell=False` equivalent) and argument validation.
6. **AI Prompt-Injection & Privacy Containment**:
   - All finding data is secret-redacted before leaving the local engine.
   - Untrusted code/evidence is isolated inside `<untrusted_finding_data>` XML delimiters.
   - Cloud AI providers require explicit per-request `cloud_consent=True`.
