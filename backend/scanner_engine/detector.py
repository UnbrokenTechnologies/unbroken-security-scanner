"""Project technology, framework, and ecosystem detector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


DEFAULT_EXCLUDED_DIRS = {
    "node_modules",
    ".next",
    "dist",
    "build",
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "target",
    ".dart_tool",
    "Pods",
    "coverage",
}


def detect_technologies(root: Path, exclusions: list[str] | None = None) -> dict[str, Any]:
    """
    Detect languages, frameworks, databases, infrastructure, and unsupported technologies
    inside a project directory or uploaded artifact folder.
    """
    excluded = set(DEFAULT_EXCLUDED_DIRS) | set(exclusions or [])
    detected: set[str] = set()
    unsupported: list[dict[str, str]] = []
    evidence: dict[str, list[str]] = {}

    def add_tech(name: str, file_hint: str) -> None:
        detected.add(name)
        evidence.setdefault(name, []).append(file_hint)

    if not root.exists():
        return {"detected": [], "unsupported": [], "evidence": {}, "file_count": 0}

    files: list[Path] = []
    if root.is_file():
        files = [root]
    else:
        for p in root.rglob("*"):
            if any(part in excluded for part in p.parts):
                continue
            if p.is_file():
                files.append(p)
            if len(files) >= 20000:
                break

    for fp in files:
        rel = fp.name.lower()
        suffix = fp.suffix.lower()
        rel_str = str(fp.relative_to(root)) if root.is_dir() else fp.name

        if rel == "package.json":
            add_tech("Node.js", rel_str)
            try:
                pkg = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
                deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                if "next" in deps:
                    add_tech("Next.js", rel_str)
                if "react" in deps:
                    add_tech("React", rel_str)
                if "@angular/core" in deps:
                    add_tech("Angular", rel_str)
                if "vue" in deps:
                    add_tech("Vue.js", rel_str)
                if "express" in deps:
                    add_tech("Express.js", rel_str)
                if "@nestjs/core" in deps:
                    add_tech("NestJS", rel_str)
                if "electron" in deps:
                    add_tech("Electron", rel_str)
                if "@tauri-apps/api" in deps or "@tauri-apps/cli" in deps:
                    add_tech("Tauri", rel_str)
                if "@supabase/supabase-js" in deps:
                    add_tech("Supabase", rel_str)
                if "graphql" in deps or "apollo-server" in deps or "@apollo/server" in deps:
                    add_tech("GraphQL API", rel_str)
                if "pg" in deps or "postgres" in deps:
                    add_tech("PostgreSQL", rel_str)
                if "mysql2" in deps or "mysql" in deps:
                    add_tech("MySQL", rel_str)
                if "sqlite3" in deps or "better-sqlite3" in deps:
                    add_tech("SQLite", rel_str)
            except Exception:
                pass
        elif suffix == ".py":
            add_tech("Python", rel_str)
        elif suffix == ".php":
            add_tech("PHP", rel_str)
        elif suffix in (".js", ".jsx", ".ts", ".tsx"):
            add_tech("Node.js", rel_str)
        elif rel in ("requirements.txt", "pyproject.toml", "pipfile", "setup.py"):
            add_tech("Python", rel_str)
            txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
            if "django" in txt:
                add_tech("Django", rel_str)
            if "flask" in txt:
                add_tech("Flask", rel_str)
            if "fastapi" in txt:
                add_tech("FastAPI", rel_str)
            if "supabase" in txt:
                add_tech("Supabase", rel_str)
            if "psycopg" in txt or "asyncpg" in txt:
                add_tech("PostgreSQL", rel_str)
            if "pymysql" in txt or "mysqlclient" in txt:
                add_tech("MySQL", rel_str)
            if "strawberry" in txt or "graphene" in txt or "ariadne" in txt:
                add_tech("GraphQL API", rel_str)
        elif rel == "composer.json":
            add_tech("PHP", rel_str)
            txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
            if "laravel/framework" in txt:
                add_tech("Laravel", rel_str)
        elif rel in ("wp-config.php", "wp-login.php"):
            add_tech("PHP", rel_str)
            add_tech("WordPress", rel_str)
        elif rel in ("pom.xml", "build.gradle", "build.gradle.kts"):
            add_tech("Java", rel_str)
            txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
            if "spring-boot" in txt or "springframework" in txt:
                add_tech("Spring Boot", rel_str)
        elif suffix in (".csproj", ".sln"):
            add_tech("ASP.NET", rel_str)
        elif rel == "pubspec.yaml":
            add_tech("Dart", rel_str)
            txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
            if "flutter:" in txt:
                add_tech("Flutter", rel_str)
            if "supabase_flutter" in txt:
                add_tech("Supabase", rel_str)
        elif rel == "tauri.conf.json":
            add_tech("Tauri", rel_str)
        elif rel.startswith("dockerfile") or rel in ("docker-compose.yml", "docker-compose.yaml", "compose.yml"):
            add_tech("Docker-based application", rel_str)
        elif rel == "config.toml" and "supabase" in rel_str.lower():
            add_tech("Supabase", rel_str)
        elif suffix == ".apk":
            add_tech("Android APK", rel_str)
        elif suffix in (".exe", ".msi"):
            add_tech("Windows desktop software", rel_str)
        elif suffix in (".graphql", ".gql"):
            add_tech("GraphQL API", rel_str)
        elif suffix == ".sql":
            txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
            if "enable row level security" in txt or "auth.uid()" in txt:
                add_tech("Supabase", rel_str)
                add_tech("PostgreSQL", rel_str)
            elif "create table" in txt:
                add_tech("SQLite" if "autoincrement" in txt else "PostgreSQL", rel_str)
        elif rel in ("openapi.json", "openapi.yaml", "openapi.yml", "swagger.json", "swagger.yaml"):
            add_tech("REST API", rel_str)
        elif suffix in (".c", ".cpp", ".cc", ".h", ".hpp"):
            unsupported.append(
                {
                    "technology": "C/C++ Native Code",
                    "reason": "Native C/C++ memory-safety static analysis (e.g. cppcheck/clang-tidy) is not enabled in built-in analyzers.",
                    "file": rel_str,
                }
            )
        elif suffix == ".go" or rel == "go.mod":
            unsupported.append(
                {
                    "technology": "Go",
                    "reason": "Go-specific gosec rules require external Semgrep/Trivy/OSV-Scanner installation.",
                    "file": rel_str,
                }
            )
        elif suffix == ".rs" or rel == "cargo.toml":
            add_tech("Rust/Tauri Native" if "Tauri" in detected else "Rust", rel_str)

    # Deduplicate unsupported by technology name
    seen_unsup = set()
    dedup_unsup = []
    for item in unsupported:
        if item["technology"] not in seen_unsup:
            seen_unsup.add(item["technology"])
            dedup_unsup.append(item)

    return {
        "detected": sorted(detected),
        "unsupported": dedup_unsup,
        "evidence": {k: v[:5] for k, v in evidence.items()},
        "file_count": len(files),
    }
