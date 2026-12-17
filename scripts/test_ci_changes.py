#!/usr/bin/env python3
"""Unit and integration tests for CI change detection script."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_changes

class TestCIChangesClassification(unittest.TestCase):
    """Test classification rules in isolation."""

    def test_docs_only_pr(self):
        """Case 1: Docs-only PR -> code=false, core=false, cross_platform=false."""
        docs_batches = {
            "primary_docs": [
                "docs/guide/intro.md",
                "README.md",
                "core/domain/AGENTS.md",
                "skills/foo/SKILL.md",
                ".agents/skills/formal-concurrency-review/SKILL.md",
                ".github/workflows/docs.yml",
            ],
            "additional_docs": [
                "README_en.md",
                "AGENTS.md",
                "LICENSE",
                ".github/dependabot.yml",
                "docs/development/v2-architecture-rfc.md",
            ],
        }
        for case_name, files in docs_batches.items():
            with self.subTest(case=case_name):
                result = ci_changes.classify_changes(
                    changed_files=files,
                    fallback=False,
                    event_name="pull_request",
                    is_draft=False,
                )
                self.assertEqual(
                    result,
                    {"code": False, "core": False, "cross_platform": False, "formal": False},
                )

    def test_draft_pr_with_core_osfs(self):
        """Case 2: Draft PR even with core/osfs/root.go -> code=true, core=true, cross_platform=false."""
        files = ["core/osfs/root.go"]
        result = ci_changes.classify_changes(
            changed_files=files,
            fallback=False,
            event_name="pull_request",
            is_draft=True,
        )
        self.assertEqual(
            result,
            {"code": True, "core": True, "cross_platform": False, "formal": False},
        )

    def test_ready_pr_core_pure_math_and_scripts(self):
        """Case 3: Ready PR changing non-cross-platform script or pure domain logic."""
        cases = [
            ("docs_check_script", ["scripts/docs/check-locales.mjs"], {"code": True, "core": False, "cross_platform": False, "formal": False}),
            ("core_pure_domain", ["core/domain/algebraic/duration.go"], {"code": True, "core": True, "cross_platform": False, "formal": False}),
            ("release_only_workflow", [".github/workflows/release.yml"], {"code": True, "core": False, "cross_platform": False, "formal": False}),
            ("linux_only_repo_builder", ["scripts/release/build-linux-repos.sh"], {"code": True, "core": False, "cross_platform": False, "formal": False}),
        ]
        for case_name, files, expected in cases:
            with self.subTest(case=case_name):
                result = ci_changes.classify_changes(
                    changed_files=files,
                    fallback=False,
                    event_name="pull_request",
                    is_draft=False,
                )
                self.assertEqual(result, expected)

    def test_ready_pr_cross_platform_paths(self):
        """Case 4: Ready PR changing cross-platform paths -> cross_platform=true."""
        paths_to_verify = [
            ("core/osfs/root.go", True, True, True, False),
            ("internal/host/sys/pty.go", True, False, True, False),
            ("internal/entry/cli/root.go", True, False, True, False),
            ("Makefile", True, False, True, False),
            ("go.mod", True, True, True, False),
        ]
        for path, exp_code, exp_core, exp_cross, exp_formal in paths_to_verify:
            with self.subTest(path=path):
                result = ci_changes.classify_changes(
                    changed_files=[path],
                    fallback=False,
                    event_name="pull_request",
                    is_draft=False,
                )
                self.assertEqual(
                    result,
                    {"code": exp_code, "core": exp_core, "cross_platform": exp_cross, "formal": exp_formal},
                )

        additional_paths = [
            ("core/domain/pathalg/local_dir.go", True, True, True, False),
            ("core/ports/fs.go", True, True, True, False),
            ("core/conc/nursery.go", True, True, True, False),
            ("core/internal/foundation/actor/dual_actor.go", True, True, True, False),
            ("core/internal/sshnet/dial/dialer.go", True, True, True, False),
            ("core/internal/pool/actor.go", True, True, True, False),
            ("core/internal/gate/gate.go", True, True, True, False),
            ("core/internal/usecase/credential/internal/creddoctor/inspect.go", True, True, True, False),
            ("core/internal/usecase/observability/emitter.go", True, True, True, False),
            ("tools/xopsvet/cmd/xopsvet/main.go", True, True, True, False),
            ("internal/migrate/legacyvault/reader.go", True, False, True, False),
            ("internal/migrate/transform/plan.go", True, False, True, False),
            ("cmd/xops/main.go", True, False, True, False),
            ("cmd/xops-migrate/main.go", True, False, True, False),
            ("go.work", True, True, True, False),
            ("go.work.sum", True, True, True, False),
            ("go.sum", True, True, True, False),
            ("core/go.mod", True, True, True, False),
            ("core/go.sum", True, True, True, False),
            ("tools/xopsvet/go.mod", True, True, True, False),
            ("tools/xopsvet/go.sum", True, True, True, False),
            (".golangci.yml", True, True, True, False),
            ("scripts/ci/verify.go", True, True, True, True),
            ("scripts/gen/i18n/gen.go", True, True, True, False),
            ("scripts/release/package.go", True, False, True, False),
            ("scripts/release/distgen.go", True, False, True, False),
            ("install.sh", True, False, True, False),
            ("install.ps1", True, False, True, False),
            (".github/workflows/ci.yml", True, True, True, True),
            ("scripts/ci_changes.py", True, True, True, True),
            ("scripts/test_ci_changes.py", True, True, True, True),
            ("core/internal/mcpruntime/journal_windows.go", True, True, True, False),
            ("core/conc/nursery_windows_test.go", True, True, True, False),
            (".gitattributes", True, False, True, False),
            ("core/engine/engine.go", True, True, True, False),
            ("core/domain/secret/mem_linux.go", True, True, True, False),
            ("core/domain/secret/mem_freebsd.go", True, True, True, False),
            ("core/domain/secret/mem_arm64.go", True, True, True, False),
        ]
        for path, exp_code, exp_core, exp_cross, exp_formal in additional_paths:
            with self.subTest(path=path):
                result = ci_changes.classify_changes(
                    changed_files=[path],
                    fallback=False,
                    event_name="pull_request",
                    is_draft=False,
                )
                self.assertEqual(
                    result,
                    {"code": exp_code, "core": exp_core, "cross_platform": exp_cross, "formal": exp_formal},
                )

    def test_formal_classification_and_module_selection(self):
        """Only specs/tla/*.{tla,cfg} and formal tooling trigger TLC; Go-only and README edits skip TLC."""
        cases = [
            (["specs/tla/DualActor.tla"], True, "DualActor"),
            (["specs/tla/DualActor_Check3Hazard.cfg"], True, "DualActor"),
            (["specs/tla/DualActor.tla", "specs/tla/ConnectionPool.cfg"], True, "ConnectionPool,DualActor"),
            (["specs/tla/manifest.json"], True, ""),
            (["specs/tla/check.sh"], True, ""),
            (["specs/tla/audit_spec.py"], True, ""),
            (["specs/tla/test_audit_spec.py"], True, ""),
            (["specs/tla/UnregisteredNew.tla"], True, ""),
            (["specs/tla/README.md"], False, ""),
            (["docs/development/formal-abstraction-layering.md"], False, ""),
            (["core/internal/pool/slotmap.go"], False, ""),
            (["core/internal/pool/slotmap_test.go"], False, ""),
            (["internal/host/vault/offline/vault.go"], False, ""),
            (["internal/host/sys/color_console.go"], False, ""),
            (["core/internal/mcpruntime/tools/tool_exec.go"], False, ""),
            (["internal/host/store/journal_store.go"], False, ""),
            (["cmd/xops/wire_vault_offline.go"], False, ""),
        ]
        for files, exp_formal, exp_modules in cases:
            with self.subTest(files=files):
                res = ci_changes.classify_changes(
                    changed_files=files,
                    fallback=False,
                    event_name="pull_request",
                    is_draft=False,
                )
                self.assertEqual(res["formal"], exp_formal, f"formal mismatch for {files}")
                self.assertEqual(
                    ci_changes.select_formal_modules(files, fallback=False),
                    (exp_formal, exp_modules),
                )

    def test_push_to_master(self):
        """Case 5: push to master."""
        with self.subTest(case="upper_script_mainline_fallback"):
            res_code = ci_changes.classify_changes(
                changed_files=["scripts/release/build-linux-repos.sh"],
                fallback=False,
                event_name="push",
                is_draft=False,
            )
            self.assertEqual(
                res_code,
                {"code": True, "core": False, "cross_platform": True, "formal": False},
            )

        with self.subTest(case="docs_only_push"):
            res_docs = ci_changes.classify_changes(
                changed_files=["docs/guide/intro.md"],
                fallback=False,
                event_name="push",
                is_draft=False,
            )
            self.assertEqual(
                res_docs,
                {"code": False, "core": False, "cross_platform": False, "formal": False},
            )

        with self.subTest(case="initial_push_zero_sha_fallback"):
            files, fallback = ci_changes.get_changed_files(
                event_name="push",
                before_sha="0000000000000000000000000000000000000000",
            )
            self.assertTrue(fallback)
            res_initial = ci_changes.classify_changes(
                changed_files=files,
                fallback=fallback,
                event_name="push",
                is_draft=False,
            )
            self.assertEqual(
                res_initial,
                {"code": True, "core": True, "cross_platform": True, "formal": True},
            )

    def test_workflow_dispatch(self):
        """Case 6: workflow_dispatch -> all true without git diff."""
        for case_name, event_name in [("workflow_dispatch", "workflow_dispatch"), ("unset_event_name", "")]:
            with self.subTest(case=case_name):
                files, fallback = ci_changes.get_changed_files(event_name=event_name)
                self.assertTrue(fallback)
                self.assertEqual(files, [])
                result = ci_changes.classify_changes(
                    changed_files=files,
                    fallback=fallback,
                    event_name=event_name,
                    is_draft=False,
                )
                self.assertEqual(
                    result,
                    {"code": True, "core": True, "cross_platform": True, "formal": True},
                )

    def test_empty_diff_handling(self):
        """Case 4 of file detection: empty diff on push vs pull_request."""
        with self.subTest(case="push_empty_diff_fallback"):
            files = []
            fallback = False
            event_name = "push"
            if not fallback and len(files) == 0:
                if event_name == "push":
                    fallback = True
            res_push = ci_changes.classify_changes(files, fallback, event_name, is_draft=False)
            self.assertEqual(res_push, {"code": True, "core": True, "cross_platform": True, "formal": True})

        with self.subTest(case="pr_empty_diff_all_false"):
            res_pr = ci_changes.classify_changes([], False, "pull_request", is_draft=False)
            self.assertEqual(res_pr, {"code": False, "core": False, "cross_platform": False, "formal": False})

    def test_path_normalization(self):
        """Test Windows backslashes and leading ./ normalization."""
        self.assertEqual(ci_changes.normalize_path(".\\core\\osfs\\root.go"), "core/osfs/root.go")
        self.assertEqual(ci_changes.normalize_path("./core/domain/AGENTS.md"), "core/domain/AGENTS.md")
        self.assertEqual(ci_changes.normalize_path(".///internal/host/sys/pty_windows.go"), "internal/host/sys/pty_windows.go")

class TestGitIntegrationAndFailSafe(unittest.TestCase):
    """Case 7: Git integration tests in temporary repository and fail-safe fallbacks."""

    def _run_git(self, repo: str, *args: str) -> str:
        proc = subprocess.run(
            ["git"] + list(args),
            cwd=repo,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    def test_synthetic_merge_commit_calculation(self):
        """Verify GitHub PR synthetic merge commit (HEAD^1 and HEAD^2).

        Verifies that even if GITHUB_BASE_SHA is behind HEAD^1, diffing HEAD^1..HEAD
        only captures the net PR changes and ignores changes committed on master.
        """
        with tempfile.TemporaryDirectory() as td:
            self._run_git(td, "init", "-b", "master")
            self._run_git(td, "config", "user.name", "CI Tester")
            self._run_git(td, "config", "user.email", "ci@example.com")
            self._run_git(td, "config", "commit.gpgsign", "false")

            base_file = Path(td) / "base.txt"
            base_file.write_text("initial base\n")
            self._run_git(td, "add", "base.txt")
            self._run_git(td, "commit", "-m", "C0: initial base commit")
            c0_sha = self._run_git(td, "rev-parse", "HEAD")

            self._run_git(td, "checkout", "-b", "feature")
            script_dir = Path(td) / "scripts" / "release"
            script_dir.mkdir(parents=True, exist_ok=True)
            (script_dir / "build-linux-repos.sh").write_text("#!/usr/bin/env bash\n")
            self._run_git(td, "add", "scripts/release/build-linux-repos.sh")
            self._run_git(td, "commit", "-m", "C1: feature change")
            c1_sha = self._run_git(td, "rev-parse", "HEAD")

            self._run_git(td, "checkout", "master")
            core_dir = Path(td) / "core" / "osfs"
            core_dir.mkdir(parents=True, exist_ok=True)
            (core_dir / "root.go").write_text("package osfs\n")
            self._run_git(td, "add", "core/osfs/root.go")
            self._run_git(td, "commit", "-m", "C2: master advanced")

            self._run_git(td, "merge", "--no-ff", "feature", "-m", "Merge PR synthetic commit")
            merge_head = self._run_git(td, "rev-parse", "HEAD")

            self.assertEqual(self._run_git(td, "rev-parse", "--verify", "--quiet", "HEAD^2"), c1_sha)

            changed_files, fallback = ci_changes.get_changed_files(
                event_name="pull_request",
                base_sha=c0_sha,
                cwd=td,
            )
            self.assertFalse(fallback)
            self.assertEqual(changed_files, ["scripts/release/build-linux-repos.sh"])

            res = ci_changes.classify_changes(
                changed_files=changed_files,
                fallback=fallback,
                event_name="pull_request",
                is_draft=False,
            )
            self.assertEqual(res, {"code": True, "core": False, "cross_platform": False, "formal": False})

    def test_non_merge_pr_commit_diff(self):
        """Test PR branch diff when HEAD is not a merge commit."""
        with tempfile.TemporaryDirectory() as td:
            self._run_git(td, "init", "-b", "master")
            self._run_git(td, "config", "user.name", "CI Tester")
            self._run_git(td, "config", "user.email", "ci@example.com")
            self._run_git(td, "config", "commit.gpgsign", "false")

            base_file = Path(td) / "base.txt"
            base_file.write_text("initial\n")
            self._run_git(td, "add", "base.txt")
            self._run_git(td, "commit", "-m", "C0")
            c0_sha = self._run_git(td, "rev-parse", "HEAD")

            self._run_git(td, "checkout", "-b", "feature")
            doc_file = Path(td) / "README.md"
            doc_file.write_text("new readme\n")
            self._run_git(td, "add", "README.md")
            self._run_git(td, "commit", "-m", "C1")

            changed_files, fallback = ci_changes.get_changed_files(
                event_name="pull_request",
                base_sha=c0_sha,
                cwd=td,
            )
            self.assertFalse(fallback)
            self.assertEqual(changed_files, ["README.md"])

    def test_failsafe_fallback_on_git_failure(self):
        """Test fail-safe fallback when git fails or repository is invalid."""
        with tempfile.TemporaryDirectory() as non_repo:
            with self.subTest(case="non_repo_pr_ready_fallback"):
                files, fallback = ci_changes.get_changed_files(
                    event_name="pull_request",
                    base_sha="invalid-sha",
                    cwd=non_repo,
                )
                self.assertTrue(fallback)
                self.assertEqual(files, [])
                res_ready = ci_changes.classify_changes(
                    changed_files=files,
                    fallback=fallback,
                    event_name="pull_request",
                    is_draft=False,
                )
                self.assertEqual(res_ready, {"code": True, "core": True, "cross_platform": True, "formal": True})

            with self.subTest(case="non_repo_pr_draft_cross_platform_false"):
                res_draft = ci_changes.classify_changes(
                    changed_files=[],
                    fallback=True,
                    event_name="pull_request",
                    is_draft=True,
                )
                self.assertEqual(res_draft, {"code": True, "core": True, "cross_platform": False, "formal": True})

            with self.subTest(case="non_repo_push_fallback"):
                files_push, fallback_push = ci_changes.get_changed_files(
                    event_name="push",
                    before_sha="invalid-sha",
                    cwd=non_repo,
                )
                self.assertTrue(fallback_push)
                res_push = ci_changes.classify_changes(
                    changed_files=files_push,
                    fallback=fallback_push,
                    event_name="push",
                    is_draft=False,
                )
                self.assertEqual(res_push, {"code": True, "core": True, "cross_platform": True, "formal": True})

    def test_cli_execution_and_stdout_format(self):
        """Test CLI execution produces exactly 5 lines of key=value on stdout."""
        script_path = SCRIPTS_DIR / "ci_changes.py"

        with self.subTest(case="workflow_dispatch_cli"):
            env = os.environ.copy()
            env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
            proc = subprocess.run(
                [sys.executable, str(script_path)],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(
                proc.stdout.splitlines(),
                ["code=true", "core=true", "cross_platform=true", "formal=true", "formal_modules="],
            )
            self.assertIn("[ci_changes]", proc.stderr)

        with self.subTest(case="draft_pr_failsafe_cli"):
            env = os.environ.copy()
            env["GITHUB_EVENT_NAME"] = "pull_request"
            env["PR_DRAFT"] = "TRUE"
            env["GITHUB_BASE_SHA"] = ""
            proc_draft = subprocess.run(
                [sys.executable, str(script_path)],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(
                proc_draft.stdout.splitlines(),
                ["code=true", "core=true", "cross_platform=false", "formal=true", "formal_modules="],
            )

class TestReleaseArchiveParity(unittest.TestCase):
    """Verify scripts/release/distgen.go coreArchiveNames matches scripts/release/package.go."""

    def test_core_archive_names_match_package_targets(self):
        distgen_src = (SCRIPTS_DIR / "release" / "distgen.go").read_text(encoding="utf-8")
        package_src = (SCRIPTS_DIR / "release" / "package.go").read_text(encoding="utf-8")

        m = re.search(r"var\s+coreArchiveNames\s*=\s*\[\]string\s*\{(.*?)\}", distgen_src, re.S)
        self.assertIsNotNone(m, "coreArchiveNames block not found in scripts/release/distgen.go")
        distgen_archives = re.findall(r'"([^"]+)"', m.group(1))
        package_archives = sorted(re.findall(r'(?:cliArchive|migArchive):\s*"([^"]+)"', package_src))

        self.assertEqual(distgen_archives, sorted(distgen_archives), "coreArchiveNames must stay sorted")
        self.assertEqual(distgen_archives, package_archives)

if __name__ == "__main__":
    unittest.main()
