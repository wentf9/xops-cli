#!/usr/bin/env python3
"""Automated loopback integration tests for install.sh (zero external network)."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "install.sh"
RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
EXPECTED_RECEIPT_KEYS = {
    "schema_version",
    "install_method",
    "repo",
    "install_dir",
    "binary_path",
    "installed_version",
    "installed_at",
}

STRIPPED_ENV_VARS = (
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "XOPS_VERSION",
    "XOPS_REPO",
    "XOPS_INSTALL_DIR",
    "XOPS_HOME",
    "XOPS_API_BASE_URL",
    "XOPS_DOWNLOAD_BASE_URL",
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
)

def make_tar_gz(entries: list[tuple[str, bytes]]) -> tuple[bytes, str]:
    """Create a deterministic gzipped tar archive containing regular files."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o755
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    return raw, hashlib.sha256(raw).hexdigest()

def make_symlink_tar_gz(name: str, target: str) -> tuple[bytes, str]:
    """Create a gzipped tar archive containing a single symlink entry."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name=name)
        info.type = tarfile.SYMTYPE
        info.linkname = target
        info.mtime = 0
        tf.addfile(info)
    raw = buf.getvalue()
    return raw, hashlib.sha256(raw).hexdigest()

class StubGitHubServer:
    """In-process loopback HTTP stub emulating GitHub Releases API + downloads."""

    def __init__(self) -> None:
        self.releases: dict[str, dict] = {}
        self.latest_tag: str = ""
        self.blobs: dict[str, bytes] = {}
        self.redirects: dict[str, str] = {}
        self.requested_paths: list[str] = []
        self.requests: list[tuple[str, str | None, str | None]] = []
        self._lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                auth_header = self.headers.get("Authorization")
                accept_header = self.headers.get("Accept")
                with owner._lock:
                    owner.requested_paths.append(path)
                    owner.requests.append((path, auth_header, accept_header))
                    if path in owner.redirects:
                        location = owner.redirects[path]
                        self.send_response(302)
                        self.send_header("Location", location)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if path in owner.blobs:
                        body = owner.blobs[path]
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return

                    if path.endswith("/releases/latest"):
                        release = owner.releases.get(owner.latest_tag)
                    elif "/releases/tags/" in path:
                        tag = path.rsplit("/releases/tags/", 1)[1]
                        release = owner.releases.get(tag)
                    else:
                        release = None

                if release is None:
                    self.send_response(404)
                    self.end_headers()
                    return

                payload = json.dumps(release).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def register_release(
        self,
        tag: str,
        assets: dict[str, tuple[bytes, str]],
        *,
        repo: str = "wentf9/xops-cli",
        is_latest: bool = True,
    ) -> None:
        """Register a release tag with {asset_name: (raw_bytes, digest_str)}."""
        asset_entries = []
        with self._lock:
            for idx, (name, (raw, digest)) in enumerate(assets.items(), start=100):
                dl_path = f"/{repo}/releases/download/{tag}/{name}"
                api_asset_path = f"/repos/{repo}/releases/assets/{idx}"
                self.blobs[dl_path] = raw
                self.blobs[api_asset_path] = raw
                asset_entries.append(
                    {
                        "id": idx,
                        "name": name,
                        "browser_download_url": f"{self.base_url}{dl_path}",
                        "digest": digest,
                    }
                )
            self.releases[tag] = {
                "tag_name": tag,
                "assets": asset_entries,
            }
            if is_latest:
                self.latest_tag = tag

    def register_blob(self, path: str, data: bytes) -> None:
        """Register a raw binary blob served at the given HTTP path."""
        with self._lock:
            self.blobs[path] = data

    def register_redirect(self, path: str, location: str) -> None:
        """Register an HTTP 302 redirect for the given HTTP path."""
        with self._lock:
            self.redirects[path] = location

    def clear_requests(self) -> None:
        with self._lock:
            self.requested_paths.clear()
            self.requests.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

def write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)

def build_fake_uname(bin_dir: Path, fake_os: str, fake_arch: str) -> None:
    real_uname = shutil.which("uname") or "/usr/bin/uname"
    script = (
        "#!/bin/sh\n"
        'case "$1" in\n'
        f"  -s) printf '%s\\n' {shlex.quote(fake_os)} ;;\n"
        f"  -m) printf '%s\\n' {shlex.quote(fake_arch)} ;;\n"
        f'  *) exec {shlex.quote(real_uname)} "$@" ;;\n'
        "esac\n"
    )
    write_executable(bin_dir / "uname", script)

def build_fake_freebsd_sha256(bin_dir: Path, marker_file: Path) -> None:
    """Create a FreeBSD-compatible `sha256` wrapper asserting `-q` is passed."""
    py = shlex.quote(sys.executable)
    marker = repr(str(marker_file))
    code = (
        "import hashlib, pathlib, sys; "
        "assert len(sys.argv) == 3 and sys.argv[1] == '-q', f'bad args: {sys.argv}'; "
        f"pathlib.Path({marker}).write_text('sha256 -q\\n', encoding='utf-8'); "
        "print(hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest())"
    )
    script = f"#!/bin/sh\nexec {py} -c {shlex.quote(code)} \"$@\"\n"
    write_executable(bin_dir / "sha256", script)

def build_restricted_path(
    bin_dir: Path,
    *,
    include_jq: bool = True,
    include_sha256sum: bool = True,
    include_shasum: bool = True,
) -> str:
    """Populate bin_dir with symlinks to required utilities while hiding omitted ones."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    required_tools = [
        "bash",
        "curl",
        "mktemp",
        "tar",
        "gzip",
        "mkdir",
        "chmod",
        "mv",
        "cp",
        "rm",
        "tr",
        "wc",
        "date",
        "grep",
    ]
    if include_jq:
        required_tools.append("jq")
    if include_sha256sum:
        required_tools.append("sha256sum")
    if include_shasum:
        required_tools.append("shasum")

    for tool in required_tools:
        dest = bin_dir / tool
        if dest.exists() or dest.is_symlink():
            continue
        found = shutil.which(tool)
        if found:
            dest.symlink_to(found)

    py_dest = bin_dir / "python3"
    if not py_dest.exists() and not py_dest.is_symlink():
        py_dest.symlink_to(sys.executable)

    return str(bin_dir)

@unittest.skipIf(os.name == "nt", "install.sh tests require a POSIX environment")
class TestInstallSh(unittest.TestCase):
    """End-to-end loopback tests for install.sh."""

    def setUp(self) -> None:
        self.server = StubGitHubServer()
        self.addCleanup(self.server.close)
        self.tmp = tempfile.TemporaryDirectory(prefix="xops-install-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bash = shutil.which("bash") or "/bin/bash"

    def _make_env(
        self,
        *,
        home: Path,
        xops_home: Path,
        path_override: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in STRIPPED_ENV_VARS}
        env["HOME"] = str(home)
        env["XOPS_HOME"] = str(xops_home)
        env["XOPS_API_BASE_URL"] = self.server.base_url
        env["XOPS_DOWNLOAD_BASE_URL"] = self.server.base_url
        env["POSIXLY_CORRECT"] = "1"
        if path_override is not None:
            env["PATH"] = path_override
        if extra:
            env.update(extra)
        return env

    def _run_installer(
        self,
        args: list[str],
        env: dict[str, str],
        *,
        bash_flags: list[str] | None = None,
        stdin_script: bool = False,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        flags = bash_flags or []
        if stdin_script:
            cmd = [self.bash, *flags, "-s", "--", *args]
            script_input: str | None = INSTALL_SH.read_text(encoding="utf-8")
        else:
            cmd = [self.bash, *flags, str(INSTALL_SH), *args]
            script_input = None
        return subprocess.run(
            cmd,
            input=script_input,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def _assert_receipt(
        self,
        xops_home: Path,
        install_dir: Path,
        *,
        expected_version: str,
        expected_repo: str = "wentf9/xops-cli",
        expected_files: list[str] | None = None,
    ) -> None:
        self.assertEqual(stat.S_IMODE(xops_home.stat().st_mode), 0o700)
        if expected_files is None:
            self.assertFalse((xops_home / "config.yaml").exists())
            self.assertEqual(sorted(os.listdir(xops_home)), ["install-receipt.json"])
        else:
            self.assertEqual(sorted(os.listdir(xops_home)), sorted(expected_files))

        receipt_path = xops_home / "install-receipt.json"
        self.assertEqual(stat.S_IMODE(receipt_path.stat().st_mode), 0o600)
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

        resolved_dir = os.path.realpath(install_dir)
        self.assertEqual(set(receipt.keys()), EXPECTED_RECEIPT_KEYS)
        self.assertEqual(receipt["schema_version"], 1)
        self.assertEqual(receipt["install_method"], "script")
        self.assertEqual(receipt["repo"], expected_repo)
        self.assertEqual(receipt["install_dir"], resolved_dir)
        self.assertEqual(receipt["binary_path"], os.path.join(resolved_dir, "xops"))
        self.assertEqual(receipt["installed_version"], expected_version)
        self.assertRegex(receipt["installed_at"], RFC3339_UTC_RE)

    def test_standard_install_linux_and_macos(self) -> None:
        """a) Standard Linux & macOS install: 0755 binary, --no-path, 0700/0600 receipt."""
        cases = [
            ("Linux", "x86_64", "xops-linux-amd64.tar.gz", True),
            ("Linux", "aarch64", "xops-linux-aarch64.tar.gz", False),
            ("Darwin", "arm64", "xops-darwin-arm64.tar.gz", True),
        ]
        for idx, (fake_os, fake_arch, asset_name, use_jq) in enumerate(cases):
            with self.subTest(os=fake_os, arch=fake_arch, use_jq=use_jq):
                payload = f"#!/bin/sh\necho xops-{fake_os}-{fake_arch}\n".encode("utf-8")
                archive, sha = make_tar_gz([("xops", payload)])
                self.server.register_release(
                    "v2.1.0",
                    {asset_name: (archive, f"sha256:{sha}")},
                )

                case_dir = self.root / f"std-{idx}"
                home = case_dir / "home"
                home.mkdir(parents=True)
                xops_home = case_dir / "xops-home"
                install_dir = case_dir / "bin"
                fake_bin = case_dir / "fake-bin"
                fake_bin.mkdir()
                build_fake_uname(fake_bin, fake_os, fake_arch)
                restricted_path = build_restricted_path(fake_bin, include_jq=use_jq)

                env = self._make_env(
                    home=home,
                    xops_home=xops_home,
                    path_override=restricted_path,
                )
                proc = self._run_installer(
                    ["--no-path", "--install-dir", str(install_dir)],
                    env,
                )
                self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")

                binary = install_dir / "xops"
                self.assertTrue(binary.is_file())
                self.assertEqual(binary.read_bytes(), payload)
                self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o755)
                self.assertEqual(sorted(os.listdir(install_dir)), ["xops"])
                self._assert_receipt(
                    xops_home,
                    install_dir,
                    expected_version="v2.1.0",
                )

    def test_unknown_option_rejected(self) -> None:
        """b) Removed --with-migrate flag is rejected as an unknown option."""
        case_dir = self.root / "unknown-opt"
        home = case_dir / "home"
        home.mkdir(parents=True)
        xops_home = case_dir / "xops-home"
        install_dir = case_dir / "bin"

        env = self._make_env(home=home, xops_home=xops_home)
        proc = self._run_installer(
            ["--with-migrate", "--no-path", "--install-dir", str(install_dir)],
            env,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Unknown option: --with-migrate", proc.stderr)
        self.assertFalse(install_dir.exists())
        self.assertFalse((xops_home / "install-receipt.json").exists())

    def test_sha256_mismatch_fails_closed_and_preserves_existing(self) -> None:
        """c) SHA-256 digest mismatch aborts without modifying existing xops binary."""
        archive, _ = make_tar_gz([("xops", b"tampered-binary")])
        wrong_sha = "0" * 64
        self.server.register_release(
            "v2.3.0",
            {"xops-linux-amd64.tar.gz": (archive, f"sha256:{wrong_sha}")},
        )

        case_dir = self.root / "sha-fail"
        home = case_dir / "home"
        home.mkdir(parents=True)
        xops_home = case_dir / "xops-home"
        install_dir = case_dir / "bin"
        install_dir.mkdir(parents=True)
        existing_bin = install_dir / "xops"
        original_bytes = b"#!/bin/sh\necho original-good-xops\n"
        existing_bin.write_bytes(original_bytes)
        existing_bin.chmod(0o755)

        fake_bin = case_dir / "fake-bin"
        fake_bin.mkdir()
        build_fake_uname(fake_bin, "Linux", "x86_64")
        env = self._make_env(
            home=home,
            xops_home=xops_home,
            path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
        )
        proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("SHA256 mismatch", proc.stderr)
        self.assertEqual(existing_bin.read_bytes(), original_bytes)
        self.assertEqual(sorted(os.listdir(install_dir)), ["xops"])
        self.assertFalse((xops_home / "install-receipt.json").exists())

    def test_malicious_tar_fails_closed_and_preserves_existing(self) -> None:
        """d) Malicious tar archives (extra entry, path traversal, symlink) fail closed."""
        bad_archives = [
            ("extra-entry", make_tar_gz([("xops", b"ok"), ("evil", b"bad")])),
            ("path-traversal", make_tar_gz([("../escape-xops", b"bad")])),
            ("symlink-entry", make_symlink_tar_gz("xops", "/etc/passwd")),
        ]
        for label, (archive, sha) in bad_archives:
            with self.subTest(attack=label):
                self.server.register_release(
                    "v2.4.0",
                    {"xops-linux-amd64.tar.gz": (archive, f"sha256:{sha}")},
                )
                case_dir = self.root / f"tar-{label}"
                home = case_dir / "home"
                home.mkdir(parents=True)
                xops_home = case_dir / "xops-home"
                install_dir = case_dir / "bin"
                install_dir.mkdir(parents=True)
                existing_bin = install_dir / "xops"
                original_bytes = b"#!/bin/sh\necho untouched-binary\n"
                existing_bin.write_bytes(original_bytes)
                existing_bin.chmod(0o755)

                fake_bin = case_dir / "fake-bin"
                fake_bin.mkdir()
                build_fake_uname(fake_bin, "Linux", "x86_64")
                env = self._make_env(
                    home=home,
                    xops_home=xops_home,
                    path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
                )
                proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
                self.assertNotEqual(proc.returncode, 0, msg=f"expected failure for {label}")
                self.assertEqual(existing_bin.read_bytes(), original_bytes)
                self.assertEqual(sorted(os.listdir(install_dir)), ["xops"])
                self.assertFalse((case_dir / "escape-xops").exists())
                self.assertFalse((xops_home / "install-receipt.json").exists())

    def test_freebsd_platform_and_native_sha256_fallback(self) -> None:
        """e) FreeBSD amd64/arm64 selection and native `sha256 -q` fallback."""
        cases = [
            ("amd64", "xops-freebsd-amd64.tar.gz"),
            ("arm64", "xops-freebsd-arm64.tar.gz"),
        ]
        for arch, cli_asset in cases:
            with self.subTest(arch=arch):
                cli_payload = f"#!/bin/sh\necho freebsd-{arch}-xops\n".encode("utf-8")
                cli_tgz, cli_sha = make_tar_gz([("xops", cli_payload)])
                self.server.register_release(
                    "v2.5.0",
                    {cli_asset: (cli_tgz, f"sha256:{cli_sha}")},
                )

                case_dir = self.root / f"freebsd-{arch}"
                home = case_dir / "home"
                home.mkdir(parents=True)
                xops_home = case_dir / "xops-home"
                install_dir = case_dir / "bin"
                fake_bin = case_dir / "fake-bin"
                fake_bin.mkdir()
                marker = case_dir / "sha256-called.txt"

                build_fake_uname(fake_bin, "FreeBSD", arch)
                build_fake_freebsd_sha256(fake_bin, marker)
                restricted_path = build_restricted_path(
                    fake_bin,
                    include_jq=True,
                    include_sha256sum=False,
                    include_shasum=False,
                )

                args = ["--no-path", "--install-dir", str(install_dir)]
                env = self._make_env(
                    home=home,
                    xops_home=xops_home,
                    path_override=restricted_path,
                )
                proc = self._run_installer(args, env)
                self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
                self.assertTrue(marker.exists(), msg="expected FreeBSD `sha256 -q` fallback to be used")
                self.assertEqual((install_dir / "xops").read_bytes(), cli_payload)
                self.assertEqual(sorted(os.listdir(install_dir)), ["xops"])
                self._assert_receipt(
                    xops_home,
                    install_dir,
                    expected_version="v2.5.0",
                )

    def test_upgrade_replaces_existing_binary_and_updates_receipt(self) -> None:
        """f) Re-installing a newer version atomically replaces binary and updates receipt."""
        v1_payload = b"#!/bin/sh\necho xops-v2.0.0\n"
        v2_payload = b"#!/bin/sh\necho xops-v2.6.0\n"
        v1_tgz, v1_sha = make_tar_gz([("xops", v1_payload)])
        v2_tgz, v2_sha = make_tar_gz([("xops", v2_payload)])

        self.server.register_release(
            "v2.0.0",
            {"xops-linux-amd64.tar.gz": (v1_tgz, f"sha256:{v1_sha}")},
            is_latest=False,
        )
        self.server.register_release(
            "v2.6.0",
            {"xops-linux-amd64.tar.gz": (v2_tgz, f"sha256:{v2_sha}")},
            is_latest=True,
        )

        case_dir = self.root / "upgrade"
        home = case_dir / "home"
        home.mkdir(parents=True)
        xops_home = case_dir / "xops-home"
        install_dir = case_dir / "bin"
        fake_bin = case_dir / "fake-bin"
        fake_bin.mkdir()
        build_fake_uname(fake_bin, "Linux", "x86_64")
        env = self._make_env(
            home=home,
            xops_home=xops_home,
            path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
        )

        proc1 = self._run_installer(
            ["--version", "2.0.0", "--no-path", "--install-dir", str(install_dir)],
            env,
        )
        self.assertEqual(proc1.returncode, 0, msg=f"stderr:\n{proc1.stderr}")
        self.assertEqual((install_dir / "xops").read_bytes(), v1_payload)
        self._assert_receipt(
            xops_home,
            install_dir,
            expected_version="v2.0.0",
        )

        proc2 = self._run_installer(
            ["--version", "v2.6.0", "--no-path", "--install-dir", str(install_dir)],
            env,
        )
        self.assertEqual(proc2.returncode, 0, msg=f"stderr:\n{proc2.stderr}")
        self.assertEqual((install_dir / "xops").read_bytes(), v2_payload)
        self.assertEqual(sorted(os.listdir(install_dir)), ["xops"])
        self._assert_receipt(
            xops_home,
            install_dir,
            expected_version="v2.6.0",
        )

    def test_legacy_uncompressed_asset_fallback(self) -> None:
        """Backward compatibility: falls back to legacy uncompressed asset when .tar.gz is absent."""
        payload = b"#!/bin/sh\necho legacy-xops\n"
        sha = hashlib.sha256(payload).hexdigest()
        self.server.register_release(
            "v0.14.0",
            {"xops-linux-amd64": (payload, f"sha256:{sha}")},
        )

        case_dir = self.root / "legacy"
        home = case_dir / "home"
        home.mkdir(parents=True)
        xops_home = case_dir / "xops-home"
        install_dir = case_dir / "bin"
        fake_bin = case_dir / "fake-bin"
        fake_bin.mkdir()
        build_fake_uname(fake_bin, "Linux", "x86_64")
        env = self._make_env(
            home=home,
            xops_home=xops_home,
            path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
        )
        proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}")
        self.assertEqual((install_dir / "xops").read_bytes(), payload)
        self._assert_receipt(
            xops_home,
            install_dir,
            expected_version="v0.14.0",
        )

    def test_non_loopback_http_urls_rejected(self) -> None:
        """Security guard: plain HTTP base URLs are rejected unless targeting loopback."""
        case_dir = self.root / "http-reject"
        home = case_dir / "home"
        home.mkdir(parents=True)
        xops_home = case_dir / "xops-home"
        install_dir = case_dir / "bin"

        bad_envs = [
            {"XOPS_API_BASE_URL": "http://example.com"},
            {"XOPS_API_BASE_URL": "http://127.0.0.1.evil.com"},
            {"XOPS_API_BASE_URL": "http://localhost.evil.com"},
            {"XOPS_API_BASE_URL": "http://127.0.0.1@evil.com"},
            {"XOPS_API_BASE_URL": "http://localhost@evil.com"},
            {
                "XOPS_API_BASE_URL": "https://api.github.com",
                "XOPS_DOWNLOAD_BASE_URL": "http://127.0.0.1:8080",
            },
            {
                "XOPS_API_BASE_URL": self.server.base_url,
                "XOPS_DOWNLOAD_BASE_URL": "http://evil.example.com",
            },
            {
                "XOPS_API_BASE_URL": self.server.base_url,
                "XOPS_DOWNLOAD_BASE_URL": "http://127.0.0.1.evil.com",
            },
            {
                "XOPS_API_BASE_URL": self.server.base_url,
                "XOPS_DOWNLOAD_BASE_URL": "http://localhost.evil.com",
            },
            {
                "XOPS_API_BASE_URL": self.server.base_url,
                "XOPS_DOWNLOAD_BASE_URL": "http://127.0.0.1@evil.com",
            },
        ]
        for idx, overrides in enumerate(bad_envs):
            with self.subTest(case=idx, overrides=overrides):
                env = self._make_env(home=home, xops_home=xops_home, extra=overrides)
                proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("HTTPS", proc.stderr)

    def test_profile_update_quoting_compat32_and_receipt_json_escaping(self) -> None:
        """Profile PATH quoting works under default bash (and bash -O compat32 when supported); receipt JSON escapes quotes/backslashes."""
        payload = b"#!/bin/sh\necho quoted-xops\n"
        archive, sha = make_tar_gz([("xops", payload)])
        self.server.register_release(
            "v2.7.0",
            {"xops-linux-amd64.tar.gz": (archive, f"sha256:{sha}")},
        )
        compat32_supported = (
            subprocess.run(
                [self.bash, "-O", "compat32", "-c", ":"],
                capture_output=True,
                text=True,
                timeout=10,
            ).returncode
            == 0
        )
        cases = [
            ("default-jq-apostrophe", [], True, "o'connor bin"),
            ("default-py-injection", [], False, "a';echo PWNED;#' \"q\" \\ bin"),
        ]
        if compat32_supported:
            cases.extend(
                [
                    ("compat32-jq-apostrophe", ["-O", "compat32"], True, "o'connor bin"),
                    ("compat32-py-injection", ["-O", "compat32"], False, "a';echo PWNED;#' \"q\" \\ bin"),
                ]
            )
        for label, bash_flags, use_jq, dir_name in cases:
            with self.subTest(case=label):
                case_dir = self.root / f"quote-{label}"
                home = case_dir / "home"
                home.mkdir(parents=True)
                xops_home = case_dir / "xops-home"
                install_dir = case_dir / dir_name
                fake_bin = case_dir / "fake-bin"
                fake_bin.mkdir()
                build_fake_uname(fake_bin, "Linux", "x86_64")
                restricted_path = build_restricted_path(fake_bin, include_jq=use_jq)

                env = self._make_env(
                    home=home,
                    xops_home=xops_home,
                    path_override=restricted_path,
                    extra={"SHELL": "/bin/bash"},
                )
                proc = self._run_installer(
                    ["--install-dir", str(install_dir)],
                    env,
                    bash_flags=bash_flags,
                )
                self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")

                profile = home / ".bashrc"
                self.assertTrue(profile.is_file(), msg="expected ~/.bashrc to be updated")
                for shell_cmd in ("/bin/sh", self.bash):
                    syntax = subprocess.run(
                        [shell_cmd, "-n", str(profile)],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(syntax.returncode, 0, msg=f"{shell_cmd} -n failed:\n{syntax.stderr}")

                    out_path_file = case_dir / f"eval-path-{Path(shell_cmd).name}.txt"
                    eval_proc = subprocess.run(
                        [
                            shell_cmd,
                            "-c",
                            'PATH=/usr/bin; . "$1"; printf "%s" "${PATH%:/usr/bin}" > "$2"',
                            "_",
                            str(profile),
                            str(out_path_file),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(eval_proc.returncode, 0, msg=f"{shell_cmd} source failed:\n{eval_proc.stderr}")
                    self.assertEqual(eval_proc.stdout, "", msg=f"injected command produced stdout: {eval_proc.stdout!r}")
                    self.assertEqual(eval_proc.stderr, "", msg=f"unexpected stderr: {eval_proc.stderr!r}")
                    self.assertEqual(out_path_file.read_text(encoding="utf-8"), os.path.realpath(install_dir))

                proc_again = self._run_installer(
                    ["--install-dir", str(install_dir)],
                    env,
                    bash_flags=bash_flags,
                )
                self.assertEqual(proc_again.returncode, 0, msg=f"stderr:\n{proc_again.stderr}")
                export_lines = [
                    line for line in profile.read_text(encoding="utf-8").splitlines()
                    if line.startswith("export PATH=")
                ]
                self.assertEqual(len(export_lines), 1, msg=f"unexpected duplicate lines: {export_lines}")

                self._assert_receipt(xops_home, install_dir, expected_version="v2.7.0")

    def test_github_token_auth_redirect_strips_authorization_and_rejects_invalid_tokens(self) -> None:
        """GITHUB_TOKEN/GH_TOKEN uses API asset URL, strips Authorization on cross-origin redirect, rejects bad chars."""
        payload = b"#!/bin/sh\necho private-xops\n"
        archive, sha = make_tar_gz([("xops", payload)])
        self.server.register_release(
            "v2.8.0",
            {"xops-linux-amd64.tar.gz": (archive, f"sha256:{sha}")},
        )

        cdn_server = StubGitHubServer()
        self.addCleanup(cdn_server.close)
        cdn_path = "/objects/xops-linux-amd64.tar.gz"
        cdn_server.register_blob(cdn_path, archive)
        self.server.register_redirect(
            "/repos/wentf9/xops-cli/releases/assets/100",
            f"{cdn_server.base_url}{cdn_path}",
        )

        for env_var, token in (
            ("GITHUB_TOKEN", "ghp_test_secret_alpha_123"),
            ("GH_TOKEN", "ghp_test_secret_beta_456"),
        ):
            with self.subTest(token_env=env_var):
                self.server.clear_requests()
                cdn_server.clear_requests()

                case_dir = self.root / f"auth-{env_var.lower()}"
                home = case_dir / "home"
                home.mkdir(parents=True)
                xops_home = case_dir / "xops-home"
                install_dir = case_dir / "bin"
                fake_bin = case_dir / "fake-bin"
                fake_bin.mkdir()
                build_fake_uname(fake_bin, "Linux", "x86_64")

                env = self._make_env(
                    home=home,
                    xops_home=xops_home,
                    path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
                    extra={env_var: token},
                )
                proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
                self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
                self.assertNotIn(token, proc.stdout)
                self.assertNotIn(token, proc.stderr)
                self.assertEqual((install_dir / "xops").read_bytes(), payload)
                self._assert_receipt(xops_home, install_dir, expected_version="v2.8.0")

                self.assertIn(
                    ("/repos/wentf9/xops-cli/releases/latest", f"Bearer {token}", "application/vnd.github+json"),
                    self.server.requests,
                )
                self.assertIn(
                    ("/repos/wentf9/xops-cli/releases/assets/100", f"Bearer {token}", "application/octet-stream"),
                    self.server.requests,
                )
                self.assertNotIn(
                    "/wentf9/xops-cli/releases/download/v2.8.0/xops-linux-amd64.tar.gz",
                    self.server.requested_paths,
                )
                self.assertEqual(len(cdn_server.requests), 1)
                req_path, req_auth, _ = cdn_server.requests[0]
                self.assertEqual(req_path, cdn_path)
                self.assertIsNone(req_auth, msg=f"Authorization leaked across redirect: {req_auth!r}")

        bad_tokens = [
            "tok\nheader = evil",
            "tok\revil",
            'tok"evil',
            "tok\\evil",
        ]
        for idx, bad_token in enumerate(bad_tokens):
            with self.subTest(bad_token_idx=idx):
                case_dir = self.root / f"bad-token-{idx}"
                home = case_dir / "home"
                home.mkdir(parents=True)
                xops_home = case_dir / "xops-home"
                install_dir = case_dir / "bin"
                env = self._make_env(
                    home=home,
                    xops_home=xops_home,
                    extra={"GITHUB_TOKEN": bad_token},
                )
                proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("invalid characters", proc.stderr)
                self.assertNotIn("evil", proc.stderr)

    def test_curl_pipe_bash_stdin_mode(self) -> None:
        """Script executes cleanly when piped over stdin (`curl | bash -s -- ...`)."""
        payload = b"#!/bin/sh\necho stdin-xops\n"
        archive, sha = make_tar_gz([("xops", payload)])
        self.server.register_release(
            "v2.9.0",
            {"xops-linux-amd64.tar.gz": (archive, f"sha256:{sha}")},
        )
        for use_jq in (True, False):
            with self.subTest(use_jq=use_jq):
                case_dir = self.root / f"stdin-jq-{use_jq}"
                home = case_dir / "home"
                home.mkdir(parents=True)
                xops_home = case_dir / "xops-home"
                install_dir = case_dir / "bin"
                fake_bin = case_dir / "fake-bin"
                fake_bin.mkdir()
                build_fake_uname(fake_bin, "Linux", "x86_64")
                restricted_path = build_restricted_path(fake_bin, include_jq=use_jq)

                env = self._make_env(
                    home=home,
                    xops_home=xops_home,
                    path_override=restricted_path,
                )
                proc = self._run_installer(
                    ["--no-path", "--install-dir", str(install_dir)],
                    env,
                    stdin_script=True,
                )
                self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
                self.assertEqual((install_dir / "xops").read_bytes(), payload)
                self.assertEqual(stat.S_IMODE((install_dir / "xops").stat().st_mode), 0o755)
                self._assert_receipt(xops_home, install_dir, expected_version="v2.9.0")

    def test_existing_xops_home_preserves_config_yaml(self) -> None:
        """Pre-existing XOPS_HOME/config.yaml stays untouched alongside new 0600 install-receipt.json."""
        payload = b"#!/bin/sh\necho preserve-cfg-xops\n"
        archive, sha = make_tar_gz([("xops", payload)])
        self.server.register_release(
            "v2.10.0",
            {"xops-linux-amd64.tar.gz": (archive, f"sha256:{sha}")},
        )

        case_dir = self.root / "preserve-config"
        home = case_dir / "home"
        home.mkdir(parents=True)
        xops_home = case_dir / "xops-home"
        xops_home.mkdir(mode=0o700, parents=True)
        xops_home.chmod(0o700)
        config_path = xops_home / "config.yaml"
        original_config = "version: 2\nprofile: production\n"
        config_path.write_text(original_config, encoding="utf-8")
        config_path.chmod(0o600)

        install_dir = case_dir / "bin"
        fake_bin = case_dir / "fake-bin"
        fake_bin.mkdir()
        build_fake_uname(fake_bin, "Linux", "x86_64")
        env = self._make_env(
            home=home,
            xops_home=xops_home,
            path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
        )
        proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}")

        self.assertEqual(config_path.read_text(encoding="utf-8"), original_config)
        self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o600)
        self._assert_receipt(
            xops_home,
            install_dir,
            expected_version="v2.10.0",
            expected_files=["config.yaml", "install-receipt.json"],
        )

    def test_invalid_repo_path_traversal_rejected(self) -> None:
        """REPO validation rejects '.' and '..' path segments such as '../..'."""
        case_dir = self.root / "bad-repo"
        home = case_dir / "home"
        home.mkdir(parents=True)
        xops_home = case_dir / "xops-home"
        install_dir = case_dir / "bin"

        bad_repos = ["../..", "../repo", "owner/..", "./repo", "owner/.", "./."]
        for bad_repo in bad_repos:
            with self.subTest(flag_repo=bad_repo):
                env = self._make_env(home=home, xops_home=xops_home)
                proc = self._run_installer(
                    ["--repo", bad_repo, "--no-path", "--install-dir", str(install_dir)],
                    env,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("Repo must be owner/repository.", proc.stderr)
                self.assertFalse(install_dir.exists())

        with self.subTest(env_repo="../.."):
            env = self._make_env(home=home, xops_home=xops_home, extra={"XOPS_REPO": "../.."})
            proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Repo must be owner/repository.", proc.stderr)

    def test_relative_leading_dash_xops_home_csh_hint_and_help(self) -> None:
        """P2 hardening: leading-dash relative XOPS_HOME, csh/tcsh hint without ~/.profile, bash in --help."""
        payload = b"#!/bin/sh\necho hardening-xops\n"
        archive, sha = make_tar_gz([("xops", payload)])
        self.server.register_release(
            "v2.11.0",
            {"xops-linux-amd64.tar.gz": (archive, f"sha256:{sha}")},
        )

        case_dir = self.root / "dash-home"
        home = case_dir / "home"
        home.mkdir(parents=True)
        install_dir = case_dir / "bin"
        fake_bin = case_dir / "fake-bin"
        fake_bin.mkdir()
        build_fake_uname(fake_bin, "Linux", "x86_64")
        env = self._make_env(
            home=home,
            xops_home=Path("-xops-home"),
            path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
        )
        proc = self._run_installer(["--no-path", "--install-dir", str(install_dir)], env, cwd=case_dir)
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self._assert_receipt(case_dir / "-xops-home", install_dir, expected_version="v2.11.0")

        for shell_path in ("/bin/csh", "/usr/local/bin/tcsh"):
            with self.subTest(shell=shell_path):
                csh_dir = self.root / f"shell-{Path(shell_path).name}"
                csh_home = csh_dir / "home"
                csh_home.mkdir(parents=True)
                csh_xops_home = csh_dir / "xops-home"
                csh_install_dir = csh_dir / "bin"
                csh_env = self._make_env(
                    home=csh_home,
                    xops_home=csh_xops_home,
                    path_override=f"{fake_bin}:{os.environ.get('PATH', '')}",
                    extra={"SHELL": shell_path},
                )
                csh_proc = self._run_installer(["--install-dir", str(csh_install_dir)], csh_env)
                self.assertEqual(csh_proc.returncode, 0, msg=f"stderr:\n{csh_proc.stderr}")
                self.assertIn("setenv PATH", csh_proc.stdout)
                self.assertFalse((csh_home / ".profile").exists())

        help_proc = self._run_installer(["--help"], env)
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("Requires bash,", help_proc.stdout)

if __name__ == "__main__":
    unittest.main()
