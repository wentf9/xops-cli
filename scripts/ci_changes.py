#!/usr/bin/env python3
"""Classify changed files for GitHub Actions CI matrix optimization."""

from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

DOCS_EXACT = {
    "README.md",
    "README_en.md",
    "AGENTS.md",
    "LICENSE",
    ".github/workflows/docs.yml",
    ".github/dependabot.yml",
}

CORE_EXACT = {
    "go.work",
    "go.work.sum",
    "go.mod",
    "go.sum",
    "core/go.mod",
    "core/go.sum",
    "tools/xopsvet/go.mod",
    "tools/xopsvet/go.sum",
    ".golangci.yml",
    ".github/workflows/ci.yml",
    "scripts/ci/verify.go",
    "scripts/gen/i18n/gen.go",
    "scripts/ci_changes.py",
    "scripts/test_ci_changes.py",
}

CROSS_PLATFORM_PREFIXES = (
    "core/domain/pathalg/",
    "core/osfs/",
    "core/ports/",
    "core/conc/",
    "core/engine/",
    "core/internal/foundation/",
    "core/internal/sshnet/",
    "core/internal/pool/",
    "core/internal/gate/",
    "core/internal/usecase/",
    "tools/xopsvet/",
    "internal/host/",
    "internal/entry/",
    "internal/migrate/",
    "cmd/xops/",
    "cmd/xops-migrate/",
)

CROSS_PLATFORM_EXACT = {
    "Makefile",
    ".gitattributes",
    "go.work",
    "go.work.sum",
    "go.mod",
    "go.sum",
    "core/go.mod",
    "core/go.sum",
    "tools/xopsvet/go.mod",
    "tools/xopsvet/go.sum",
    ".golangci.yml",
    "scripts/ci/verify.go",
    "scripts/gen/i18n/gen.go",
    "scripts/release/package.go",
    "scripts/release/distgen.go",
    "install.sh",
    "install.ps1",
    ".github/workflows/ci.yml",
    "scripts/ci_changes.py",
    "scripts/test_ci_changes.py",
}

FORMAL_EXACT = {
    ".github/workflows/ci.yml",
    "scripts/ci/verify.go",
    "scripts/ci_changes.py",
    "scripts/test_ci_changes.py",
    "specs/tla/check.sh",
    "specs/tla/audit_spec.py",
    "specs/tla/manifest.json",
    "specs/tla/test_audit_spec.py",
}

PLATFORM_GO_RE = re.compile(
    r"_(windows|darwin|unix|linux|freebsd|bsd|posix|nonwindows|other|platform|amd64|arm64)(_test)?\.go$"
)


def load_formal_spec_to_module(manifest_path: Path | None = None) -> dict[str, str]:
    """Map each registered `specs/tla/*.{tla,cfg}` path to its module name from manifest.json."""
    if manifest_path is None:
        manifest_path = Path(__file__).resolve().parent.parent / "specs" / "tla" / "manifest.json"
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    mapping: dict[str, str] = {}
    for mod in data.get("modules", []):
        mname = mod.get("name", "")
        if not mname:
            continue
        spec = mod.get("spec")
        if spec:
            mapping[f"specs/tla/{spec}"] = mname
        for entry in mod.get("nominal_configs", []):
            cfg = entry.get("cfg")
            if cfg:
                mapping[f"specs/tla/{cfg}"] = mname
        for entry in mod.get("hazard_configs", []):
            cfg = entry.get("cfg")
            if cfg:
                mapping[f"specs/tla/{cfg}"] = mname
    return mapping


def select_formal_modules(
    changed_files: list[str],
    fallback: bool,
    spec_to_module: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Return (run_tlc, formal_modules_csv). Empty CSV with run_tlc=True runs all modules.

    TLC does not execute Go code: pure Go edits (including contract_sources and
    assumption_sources) are surfaced via `audit_spec.py --preflight` in the detect
    job rather than re-running TLC on unchanged `.tla` specs. Only `.tla`/`.cfg`
    edits, formal tooling/CI workflow changes, or fallback trigger the TLC job.
    """
    if fallback:
        return True, ""
    if spec_to_module is None:
        spec_to_module = load_formal_spec_to_module()
    modules: set[str] = set()
    for raw in changed_files:
        path = normalize_path(raw)
        if not path or is_docs_only_file(path):
            continue
        if path in FORMAL_EXACT:
            return True, ""
        if path.startswith("specs/tla/"):
            if path.endswith(".md"):
                # Audited by `audit_spec.py` (TLA-08, TLA-14) in detect without running TLC.
                continue
            owner = spec_to_module.get(path)
            if owner:
                modules.add(owner)
            else:
                # Unregistered non-markdown file under specs/tla/: conservatively run full.
                return True, ""
    if modules:
        return True, ",".join(sorted(modules))
    return False, ""

def normalize_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/")
    posix = PurePosixPath(cleaned).as_posix()
    while posix.startswith("./"):
        posix = posix[2:]
    return posix

def is_docs_only_file(path: str) -> bool:
    if path.startswith("docs/"):
        return True
    if path in DOCS_EXACT:
        return True
    if path.endswith("/AGENTS.md"):
        return True
    if path.startswith("skills/") or path.startswith(".agents/skills/"):
        return True
    return False

def is_core_file(path: str) -> bool:
    if is_docs_only_file(path):
        return False
    if path.startswith("core/") or path.startswith("tools/xopsvet/"):
        return True
    if path in CORE_EXACT:
        return True
    return False

def is_cross_platform_file(path: str) -> bool:
    if is_docs_only_file(path):
        return False
    for prefix in CROSS_PLATFORM_PREFIXES:
        if path.startswith(prefix):
            return True
    if path in CROSS_PLATFORM_EXACT:
        return True
    if path.endswith(".go"):
        basename = path.rsplit("/", 1)[-1]
        if PLATFORM_GO_RE.search(basename):
            return True
    return False

def is_formal_file(path: str, spec_to_module: dict[str, str] | None = None) -> bool:
    """Return True when changing `path` requires running the TLC formal job."""
    run_tlc, _ = select_formal_modules([path], fallback=False, spec_to_module=spec_to_module)
    return run_tlc


def is_zero_sha(sha: str) -> bool:
    s = sha.strip()
    return not s or all(c == "0" for c in s)

def default_git_runner(args: list[str], cwd: str | None = None) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotePath=false"] + args,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return -1, ""

def get_changed_files(
    event_name: str,
    base_sha: str = "",
    before_sha: str = "",
    cwd: str | None = None,
    git_runner=None,
) -> tuple[list[str], bool]:
    """Obtain changed file list for the event.

    Returns:
        (changed_files, fallback)
    """
    if git_runner is None:
        git_runner = default_git_runner

    if not event_name or event_name == "workflow_dispatch":
        return [], True

    if event_name == "pull_request":
        code, _ = git_runner(["rev-parse", "--verify", "--quiet", "HEAD^2"], cwd=cwd)
        if code == 0:
            diff_code, out = git_runner(
                ["diff", "--name-only", "HEAD^1", "HEAD"], cwd=cwd
            )
            if diff_code == 0:
                files = [
                    normalize_path(line)
                    for line in out.splitlines()
                    if line.strip()
                ]
                return files, False
            return [], True

        if base_sha and not is_zero_sha(base_sha):
            diff_code, out = git_runner(
                ["diff", "--name-only", f"{base_sha}...HEAD"], cwd=cwd
            )
            if diff_code == 0:
                files = [
                    normalize_path(line)
                    for line in out.splitlines()
                    if line.strip()
                ]
                return files, False
            return [], True

        return [], True

    if event_name == "push":
        if not before_sha or is_zero_sha(before_sha):
            return [], True
        diff_code, out = git_runner(
            ["diff", "--name-only", before_sha, "HEAD"], cwd=cwd
        )
        if diff_code == 0:
            files = [
                normalize_path(line)
                for line in out.splitlines()
                if line.strip()
            ]
            return files, False
        return [], True

    return [], True

def classify_changes(
    changed_files: list[str],
    fallback: bool,
    event_name: str,
    is_draft: bool,
    spec_to_module: dict[str, str] | None = None,
) -> dict[str, bool]:
    """Classify changes into code, core, cross_platform, and formal."""
    if fallback:
        code = True
        core = True
        formal = True
        if event_name == "pull_request" and is_draft:
            cross_platform = False
        elif event_name != "pull_request":
            cross_platform = code
        else:
            cross_platform = True
        return {"code": code, "core": core, "cross_platform": cross_platform, "formal": formal}

    code = any(not is_docs_only_file(p) for p in changed_files)
    core = any(is_core_file(p) for p in changed_files)
    formal, _ = select_formal_modules(changed_files, fallback=False, spec_to_module=spec_to_module)

    if event_name == "pull_request" and is_draft:
        cross_platform = False
    elif event_name != "pull_request":
        cross_platform = code
    else:
        cross_platform = any(is_cross_platform_file(p) for p in changed_files)

    return {"code": code, "core": core, "cross_platform": cross_platform, "formal": formal}

def main() -> None:
    event_name = os.environ.get("GITHUB_EVENT_NAME", "").strip()
    base_sha = os.environ.get("GITHUB_BASE_SHA", "").strip()
    before_sha = os.environ.get("GITHUB_BEFORE_SHA", "").strip()
    is_draft = os.environ.get("PR_DRAFT", "false").strip().lower() == "true"

    changed_files, fallback = get_changed_files(
        event_name=event_name,
        base_sha=base_sha,
        before_sha=before_sha,
    )

    if not fallback and len(changed_files) == 0:
        if event_name == "push":
            fallback = True

    result = classify_changes(
        changed_files=changed_files,
        fallback=fallback,
        event_name=event_name,
        is_draft=is_draft,
    )
    _, formal_modules = select_formal_modules(changed_files=changed_files, fallback=fallback)

    sys.stderr.write(
        f"[ci_changes] event={event_name!r} draft={is_draft} fallback={fallback} "
        f"files_count={len(changed_files)}\n"
    )
    if changed_files:
        sample = changed_files[:5]
        sys.stderr.write(f"[ci_changes] sample files: {sample}\n")
    sys.stderr.write(
        f"[ci_changes] classification: code={result['code']} core={result['core']} "
        f"cross_platform={result['cross_platform']} formal={result['formal']} "
        f"formal_modules={formal_modules!r}\n"
    )

    sys.stdout.write(f"code={'true' if result['code'] else 'false'}\n")
    sys.stdout.write(f"core={'true' if result['core'] else 'false'}\n")
    sys.stdout.write(f"cross_platform={'true' if result['cross_platform'] else 'false'}\n")
    sys.stdout.write(f"formal={'true' if result['formal'] else 'false'}\n")
    sys.stdout.write(f"formal_modules={formal_modules}\n")
    sys.stdout.flush()

if __name__ == "__main__":
    main()
