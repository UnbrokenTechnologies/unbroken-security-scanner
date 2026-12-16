# Supported Feature & Limitation Matrix

| Capability | Status | Notes & Limitations |
|---|---|---|
| Project Import (All 12 Methods) | Implemented | Local folder, ZIP, Public/Private GitHub, Live/Localhost URL, OpenAPI, Postman, APK, DB connection, Docker ref, Windows EXE/MSI. |
| Tech & Framework Detection | Implemented | Detects 25+ stacks; explicitly flags C/C++ and Go as unsupported in built-in analyzers unless external scanners are installed. |
| Built-in SAST, Secret, SCA/SBOM | Implemented | Offline curated OSV subset + optional live OSV.dev batch query; CycloneDX 1.5 & SPDX 2.3 SBOM generation. |
| External Scanner Adapters | Implemented | Real CLI detection and JSON parsing; marks missing tools as `unavailable`/`unsupported` cleanly. |
| Web Passive Security | Implemented | Security headers, HSTS, cookie flags, CORS reflection, TLS scheme check. Active fuzzing is intentionally disabled by default. |
| API Security | Implemented | OpenAPI 3/Swagger 2, Postman v2, GraphQL schema inventory and OWASP API Top 10 checks. |
| Supabase & Database Security | Implemented | SQL migration RLS/SECURITY DEFINER/storage/grant checks, `config.toml` Edge JWT check, role matrix, Security Advisor JSON import. |
| Mobile (Android APK & Flutter) | Implemented | Static APK archive/manifest/signature and Flutter Dart checks mapped to OWASP MASVS without needing Android Studio. |
| Windows Desktop Static | Implemented | Pure-Python PE/COFF ASLR/DEP/CFG/Authenticode table inspection & bounded string secret scan without executing binaries. |
| Payment & Retail ERP Security | Implemented | Code pattern detection + explicit manual/authenticated checklists; business-logic checks are never fabricated. |
| Security Scoring & Release Gate | Implemented | Transparent weighted formula; insufficient coverage marks score provisional/blocked. |
| Report Exports (8 Formats) | Implemented | PDF, XLSX, CSV, HTML, JSON, SARIF 2.1.0, CycloneDX, SPDX. |
| Optional AI Assistant | Implemented | Offline deterministic fallback + Ollama + OpenAI/Gemini/Claude (explicit consent required), English & Bengali. |
| Tauri Desktop Installer | Scaffolded | `src-tauri` configured; compiling `.exe`/`.msi` on this host requires Rust (`cargo`) and C++ Build Tools (not pre-installed). |
