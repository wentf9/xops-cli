#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: build-linux-repos.sh \
  --repo-dir <gh-pages-dir> \
  --pkg-dir <dist-pkg-dir> \
  --meta-dir <linux-repo-meta-dir> \
  --gpg-key-file <gpg-private-key-path> \
  [--gpg-passphrase-file <passphrase-file>] \
  --apk-key-file <apk-rsa-private-key-path> \
  --apk-pub-file <apk-rsa-public-key-path> \
  [--retain <count>] \
  [--alpine-image <image>]
EOF
}

REPO_DIR=""
PKG_DIR=""
META_DIR=""
GPG_KEY_FILE=""
GPG_PASSPHRASE_FILE=""
APK_KEY_FILE=""
APK_PUB_FILE=""
RETAIN="5"
ALPINE_IMAGE="alpine:3.21"

require_value() {
  if [ "$#" -lt 2 ]; then
    echo "[linux-repos] ERROR: missing value for option $1" >&2
    usage >&2
    exit 2
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo-dir)              require_value "$@"; REPO_DIR="$2"; shift 2 ;;
    --repo-dir=*)            REPO_DIR="${1#*=}"; shift ;;
    --pkg-dir)               require_value "$@"; PKG_DIR="$2"; shift 2 ;;
    --pkg-dir=*)             PKG_DIR="${1#*=}"; shift ;;
    --meta-dir)              require_value "$@"; META_DIR="$2"; shift 2 ;;
    --meta-dir=*)            META_DIR="${1#*=}"; shift ;;
    --gpg-key-file)          require_value "$@"; GPG_KEY_FILE="$2"; shift 2 ;;
    --gpg-key-file=*)        GPG_KEY_FILE="${1#*=}"; shift ;;
    --gpg-passphrase-file)   require_value "$@"; GPG_PASSPHRASE_FILE="$2"; shift 2 ;;
    --gpg-passphrase-file=*) GPG_PASSPHRASE_FILE="${1#*=}"; shift ;;
    --apk-key-file)          require_value "$@"; APK_KEY_FILE="$2"; shift 2 ;;
    --apk-key-file=*)        APK_KEY_FILE="${1#*=}"; shift ;;
    --apk-pub-file)          require_value "$@"; APK_PUB_FILE="$2"; shift 2 ;;
    --apk-pub-file=*)        APK_PUB_FILE="${1#*=}"; shift ;;
    --retain)                require_value "$@"; RETAIN="$2"; shift 2 ;;
    --retain=*)              RETAIN="${1#*=}"; shift ;;
    --alpine-image)          require_value "$@"; ALPINE_IMAGE="$2"; shift 2 ;;
    --alpine-image=*)        ALPINE_IMAGE="${1#*=}"; shift ;;
    -h|--help)               usage; exit 0 ;;
    *)
      echo "[linux-repos] ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

for req_name in REPO_DIR PKG_DIR META_DIR GPG_KEY_FILE APK_KEY_FILE APK_PUB_FILE; do
  if [ -z "${!req_name}" ]; then
    echo "[linux-repos] ERROR: missing required option for ${req_name}" >&2
    usage >&2
    exit 2
  fi
done

if ! [[ "$RETAIN" =~ ^[1-9][0-9]*$ ]]; then
  echo "[linux-repos] ERROR: --retain must be a positive integer (got '$RETAIN')" >&2
  exit 2
fi

for dir in "$REPO_DIR" "$PKG_DIR" "$META_DIR"; do
  if [ ! -d "$dir" ]; then
    echo "[linux-repos] ERROR: directory not found: $dir" >&2
    exit 1
  fi
done

for f in "$GPG_KEY_FILE" "$APK_KEY_FILE" "$APK_PUB_FILE" "$META_DIR/index.html" "$META_DIR/rpm/xops.repo"; do
  if [ ! -s "$f" ]; then
    echo "[linux-repos] ERROR: required file missing or empty: $f" >&2
    exit 1
  fi
done

for tool in gpg dpkg-scanpackages apt-ftparchive createrepo_c rpm docker python3 gzip; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[linux-repos] ERROR: required tool not found in PATH: $tool" >&2
    exit 1
  fi
done

REPO_DIR="$(cd "$REPO_DIR" && pwd)"
PKG_DIR="$(cd "$PKG_DIR" && pwd)"
META_DIR="$(cd "$META_DIR" && pwd)"

TMP_WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_WORK"
}
trap cleanup EXIT

export GNUPGHOME="$TMP_WORK/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"

GPG_BASE_OPTS=(--batch --yes --pinentry-mode loopback)
if [ -n "$GPG_PASSPHRASE_FILE" ] && [ -s "$GPG_PASSPHRASE_FILE" ]; then
  GPG_BASE_OPTS+=(--passphrase-file "$GPG_PASSPHRASE_FILE")
else
  GPG_BASE_OPTS+=(--passphrase "")
fi

echo "[linux-repos] Importing GPG signing key into isolated GNUPGHOME..."
gpg "${GPG_BASE_OPTS[@]}" --import "$GPG_KEY_FILE" >/dev/null 2>&1

GPG_FPR="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ { print $10; exit }')"
if [ -z "$GPG_FPR" ]; then
  echo "[linux-repos] ERROR: failed to resolve imported GPG secret key fingerprint" >&2
  exit 1
fi
echo "[linux-repos] Loaded GPG key fingerprint: ${GPG_FPR}"

GPG_SIGN_OPTS=("${GPG_BASE_OPTS[@]}" --local-user "$GPG_FPR" --digest-algo SHA256)

gpg --batch --yes --armor --export "$GPG_FPR" > "$REPO_DIR/gpg.key"
if ! grep -q '^-----BEGIN PGP PUBLIC KEY BLOCK-----' "$REPO_DIR/gpg.key"; then
  echo "[linux-repos] ERROR: exported gpg.key is invalid" >&2
  exit 1
fi

tr -d '\r' < "$APK_PUB_FILE" > "$REPO_DIR/xops-release.rsa.pub"
if ! grep -q '^-----BEGIN PUBLIC KEY-----' "$REPO_DIR/xops-release.rsa.pub"; then
  echo "[linux-repos] ERROR: xops-release.rsa.pub is not a valid PEM public key" >&2
  exit 1
fi

touch "$REPO_DIR/.nojekyll"
mkdir -p "$REPO_DIR/rpm"
cp "$META_DIR/index.html" "$REPO_DIR/index.html"
cp "$META_DIR/rpm/xops.repo" "$REPO_DIR/rpm/xops.repo"

mkdir -p "$REPO_DIR/apt/pool/main/x/xops"
mkdir -p "$REPO_DIR/rpm/x86_64" "$REPO_DIR/rpm/aarch64"
mkdir -p "$REPO_DIR/apk/x86_64" "$REPO_DIR/apk/aarch64"

shopt -s nullglob
deb_files=("$PKG_DIR"/*.deb)
rpm_files=("$PKG_DIR"/*.rpm)
apk_files=("$PKG_DIR"/*.apk)
shopt -u nullglob

if [ "${#deb_files[@]}" -lt 2 ] || [ "${#rpm_files[@]}" -lt 2 ] || [ "${#apk_files[@]}" -lt 2 ]; then
  echo "[linux-repos] ERROR: incomplete package set in $PKG_DIR (deb=${#deb_files[@]}, rpm=${#rpm_files[@]}, apk=${#apk_files[@]})" >&2
  exit 1
fi

for deb in "${deb_files[@]}"; do
  cp "$deb" "$REPO_DIR/apt/pool/main/x/xops/$(basename "$deb")"
done

RPM_DB="$TMP_WORK/rpmdb"
mkdir -p "$RPM_DB"
rpm --dbpath "$RPM_DB" --import "$REPO_DIR/gpg.key"

STAGED_RPM_X86_64=""
STAGED_RPM_AARCH64=""
for rpm_file in "${rpm_files[@]}"; do
  base="$(basename "$rpm_file")"
  sig_rc=0
  sig_out="$(rpm --dbpath "$RPM_DB" --checksig "$rpm_file" 2>&1)" || sig_rc=$?
  if [ "$sig_rc" -ne 0 ] || ! printf '%s\n' "$sig_out" | grep -q 'signatures OK'; then
    echo "[linux-repos] ERROR: RPM GPG signature verification failed for ${base}: ${sig_out}" >&2
    exit 1
  fi
  case "$base" in
    *.x86_64.rpm)
      cp "$rpm_file" "$REPO_DIR/rpm/x86_64/$base"
      STAGED_RPM_X86_64="$base"
      ;;
    *.aarch64.rpm)
      cp "$rpm_file" "$REPO_DIR/rpm/aarch64/$base"
      STAGED_RPM_AARCH64="$base"
      ;;
    *)
      echo "[linux-repos] ERROR: unexpected RPM architecture filename: $base" >&2
      exit 1
      ;;
  esac
done
if [ -z "$STAGED_RPM_X86_64" ] || [ -z "$STAGED_RPM_AARCH64" ]; then
  echo "[linux-repos] ERROR: expected both x86_64 and aarch64 newly staged RPM packages" >&2
  exit 1
fi

STAGED_APK_MANIFEST="$TMP_WORK/staged-apks.txt"
python3 - "$REPO_DIR/apk" "$STAGED_APK_MANIFEST" "${apk_files[@]}" <<'PY'
import io
import os
import shutil
import sys
import tarfile
import zlib

apk_root = sys.argv[1]
manifest_path = sys.argv[2]
apk_files = sys.argv[3:]
expected_sig = ".SIGN.RSA.xops-release.rsa.pub"

def iter_gzip_streams(raw: bytes):
    data = raw
    while data:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunk = dec.decompress(data)
        chunk += dec.flush()
        yield chunk
        data = dec.unused_data

staged_by_arch = {}
for apk_path in apk_files:
    with open(apk_path, "rb") as f:
        raw = f.read()
    has_sig = False
    pkginfo = {}
    for stream in iter_gzip_streams(raw):
        if not stream:
            continue
        with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as tf:
            for member in tf.getmembers():
                if member.name == expected_sig:
                    has_sig = True
                elif member.name == ".PKGINFO":
                    ef = tf.extractfile(member)
                    if ef is None:
                        continue
                    for line in ef.read().decode("utf-8").splitlines():
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        pkginfo[k.strip()] = v.strip()
    if not has_sig:
        raise SystemExit(
            f"[linux-repos] ERROR: {os.path.basename(apk_path)} missing required RSA signature {expected_sig}"
        )
    pkgname = pkginfo.get("pkgname", "")
    pkgver = pkginfo.get("pkgver", "")
    arch = pkginfo.get("arch", "")
    if pkgname != "xops" or not pkgver or arch not in ("x86_64", "aarch64"):
        raise SystemExit(
            f"[linux-repos] ERROR: invalid .PKGINFO in {os.path.basename(apk_path)}: {pkginfo!r}"
        )
    dst_name = f"{pkgname}-{pkgver}.apk"
    dst = os.path.join(apk_root, arch, dst_name)
    shutil.copy2(apk_path, dst)
    staged_by_arch[arch] = dst_name
    print(f"[linux-repos] Staged APK: {arch}/{dst_name}")

if set(staged_by_arch.keys()) != {"x86_64", "aarch64"}:
    raise SystemExit(f"[linux-repos] ERROR: expected x86_64 and aarch64 APKs, got {sorted(staged_by_arch.keys())}")

with open(manifest_path, "w", encoding="utf-8") as mf:
    for arch in ("x86_64", "aarch64"):
        mf.write(f"{arch}={staged_by_arch[arch]}\n")
PY

STAGED_APK_X86_64="$(awk -F= '$1 == "x86_64" { print $2; exit }' "$STAGED_APK_MANIFEST")"
STAGED_APK_AARCH64="$(awk -F= '$1 == "aarch64" { print $2; exit }' "$STAGED_APK_MANIFEST")"
if [ -z "$STAGED_APK_X86_64" ] || [ -z "$STAGED_APK_AARCH64" ]; then
  echo "[linux-repos] ERROR: failed to resolve newly staged APK filenames" >&2
  exit 1
fi

python3 - "$REPO_DIR" "$RETAIN" <<'PY'
import os
import re
import sys

repo_dir = sys.argv[1]
retain = int(sys.argv[2])

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[~_-](.+))?$")

def semver_key(ver: str):
    m = SEMVER_RE.match(ver)
    if not m:
        return (0, 0, 0, -1, ((1, 0, ver),))
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre = m.group(4)
    if not pre:
        return (major, minor, patch, 1, ())
    parts = []
    for tok in re.findall(r"\d+|[A-Za-z]+", pre):
        if tok.isdigit():
            parts.append((0, int(tok), ""))
        else:
            parts.append((1, 0, tok))
    return (major, minor, patch, 0, tuple(parts))

def prune_dir(directory: str, pattern: re.Pattern, label: str):
    if not os.path.isdir(directory):
        return
    groups = {}
    for name in os.listdir(directory):
        m = pattern.match(name)
        if not m:
            continue
        ver = m.group("ver")
        arch = m.groupdict().get("arch", "all")
        groups.setdefault(arch, []).append((semver_key(ver), name))
    for arch, items in sorted(groups.items()):
        items.sort(key=lambda x: (x[0], x[1]), reverse=True)
        for _, old_name in items[retain:]:
            old_path = os.path.join(directory, old_name)
            os.remove(old_path)
            print(f"[linux-repos] Pruned old {label} ({arch}): {old_name}")

prune_dir(
    os.path.join(repo_dir, "apt", "pool", "main", "x", "xops"),
    re.compile(r"^xops_(?P<ver>[^_]+)_(?P<arch>amd64|arm64)\.deb$"),
    "deb",
)
for arch in ("x86_64", "aarch64"):
    prune_dir(
        os.path.join(repo_dir, "rpm", arch),
        re.compile(r"^xops-(?P<ver>.+)-\d+\.(?P<arch>x86_64|aarch64)\.rpm$"),
        "rpm",
    )
    prune_dir(
        os.path.join(repo_dir, "apk", arch),
        re.compile(r"^xops-(?P<ver>.+?)(?:-r\d+)?\.apk$"),
        f"apk/{arch}",
    )
PY

echo "[linux-repos] Building and signing APT repository..."
rm -rf "$REPO_DIR/apt/dists/stable"
mkdir -p \
  "$REPO_DIR/apt/dists/stable/main/binary-amd64" \
  "$REPO_DIR/apt/dists/stable/main/binary-arm64"

(
  cd "$REPO_DIR/apt"
  for arch in amd64 arm64; do
    pkg_idx="dists/stable/main/binary-${arch}/Packages"
    dpkg-scanpackages --multiversion --arch "$arch" pool/main > "$pkg_idx"
    if [ ! -s "$pkg_idx" ]; then
      echo "[linux-repos] ERROR: APT Packages index is empty for arch ${arch}" >&2
      exit 1
    fi
    gzip -9nc "$pkg_idx" > "${pkg_idx}.gz"
  done

  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="XOps" \
    -o APT::FTPArchive::Release::Label="XOps" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="XOps CLI Official APT Repository" \
    release dists/stable > "$TMP_WORK/Release"
  mv "$TMP_WORK/Release" dists/stable/Release

  gpg "${GPG_SIGN_OPTS[@]}" --armor --detach-sign \
    -o dists/stable/Release.gpg dists/stable/Release
  gpg "${GPG_SIGN_OPTS[@]}" --clearsign \
    -o dists/stable/InRelease dists/stable/Release

  gpg --batch --verify dists/stable/Release.gpg dists/stable/Release >/dev/null 2>&1
  gpg --batch --verify dists/stable/InRelease >/dev/null 2>&1
)

echo "[linux-repos] Verifying retained RPM signatures against active GPG key and building RPM repositories..."
RPM_VERIFY_DB="$TMP_WORK/rpmdb-verify"
rm -rf "$RPM_VERIFY_DB"
mkdir -p "$RPM_VERIFY_DB"
rpm --dbpath "$RPM_VERIFY_DB" --import "$REPO_DIR/gpg.key"

for arch in x86_64 aarch64; do
  if [ "$arch" = "x86_64" ]; then
    staged_rpm="$STAGED_RPM_X86_64"
  else
    staged_rpm="$STAGED_RPM_AARCH64"
  fi
  shopt -s nullglob
  retained_rpms=("$REPO_DIR/rpm/${arch}"/*.rpm)
  shopt -u nullglob
  kept_rpms=0
  for rpm_file in "${retained_rpms[@]}"; do
    base="$(basename "$rpm_file")"
    sig_rc=0
    sig_out="$(rpm --dbpath "$RPM_VERIFY_DB" --checksig "$rpm_file" 2>&1)" || sig_rc=$?
    if [ "$sig_rc" -eq 0 ] && printf '%s\n' "$sig_out" | grep -q 'signatures OK'; then
      kept_rpms=$((kept_rpms + 1))
    else
      if [ "$base" = "$staged_rpm" ]; then
        echo "[linux-repos] ERROR: newly staged RPM failed verification against active GPG key (${arch}/${base}): ${sig_out}" >&2
        exit 1
      fi
      rm -f "$rpm_file"
      echo "[linux-repos] Pruned legacy RPM failing GPG verification against active key (${arch}): ${base}"
    fi
  done
  if [ "$kept_rpms" -lt 1 ]; then
    echo "[linux-repos] ERROR: no verifiable RPM packages remain for ${arch} after key check" >&2
    exit 1
  fi

  rm -rf "$REPO_DIR/rpm/${arch}/repodata"
  createrepo_c --general-compress-type=gz "$REPO_DIR/rpm/${arch}"
  repomd="$REPO_DIR/rpm/${arch}/repodata/repomd.xml"
  gpg "${GPG_SIGN_OPTS[@]}" --armor --detach-sign -o "${repomd}.asc" "$repomd"
  gpg --batch --verify "${repomd}.asc" "$repomd" >/dev/null 2>&1
done

echo "[linux-repos] Verifying retained APK signatures and building Alpine APK repositories using ${ALPINE_IMAGE}..."
APK_KEY_DIR="$TMP_WORK/apk-keys"
mkdir -p "$APK_KEY_DIR"
tr -d '\r' < "$APK_KEY_FILE" > "$APK_KEY_DIR/xops-release.rsa"
tr -d '\r' < "$APK_PUB_FILE" > "$APK_KEY_DIR/xops-release.rsa.pub"
chmod 600 "$APK_KEY_DIR/xops-release.rsa"
chmod 644 "$APK_KEY_DIR/xops-release.rsa.pub"

docker run --rm \
  -e HOST_UID="$(id -u)" \
  -e HOST_GID="$(id -g)" \
  -e STAGED_APK_X86_64="$STAGED_APK_X86_64" \
  -e STAGED_APK_AARCH64="$STAGED_APK_AARCH64" \
  -v "$REPO_DIR/apk:/repo" \
  -v "$APK_KEY_DIR:/keys:ro" \
  "$ALPINE_IMAGE" \
  sh -eu -c '
    mkdir -p /tmp/active-apk-keys
    cp /keys/xops-release.rsa.pub /tmp/active-apk-keys/xops-release.rsa.pub
    cp /keys/xops-release.rsa.pub /etc/apk/keys/xops-release.rsa.pub
    apk add --no-cache abuild >/dev/null
    for arch in x86_64 aarch64; do
      if [ "${arch}" = "x86_64" ]; then
        staged_apk="${STAGED_APK_X86_64}"
      else
        staged_apk="${STAGED_APK_AARCH64}"
      fi
      cd "/repo/${arch}"
      rm -f APKINDEX.tar.gz APKINDEX.unsigned.tar.gz
      kept=0
      for apk_file in ./*.apk; do
        [ -e "${apk_file}" ] || continue
        base="$(basename "${apk_file}")"
        if verify_out="$(apk verify --repositories-file /dev/null --keys-dir /tmp/active-apk-keys "${apk_file}" 2>&1)"; then
          kept=$((kept + 1))
        else
          if [ "${base}" = "${staged_apk}" ]; then
            echo "[linux-repos] ERROR: newly staged APK failed RSA verification against active key (${arch}/${base}): ${verify_out}" >&2
            exit 1
          fi
          rm -f "${apk_file}"
          echo "[linux-repos] Pruned legacy APK failing RSA verification against active key (${arch}): ${base}"
        fi
      done
      if [ "${kept}" -lt 1 ]; then
        echo "[linux-repos] ERROR: no verifiable APK packages remain for ${arch} after key check" >&2
        exit 1
      fi
      apk index --rewrite-arch "${arch}" -o APKINDEX.unsigned.tar.gz ./*.apk
      cp APKINDEX.unsigned.tar.gz APKINDEX.tar.gz
      abuild-sign -k /keys/xops-release.rsa -p /keys/xops-release.rsa.pub APKINDEX.tar.gz
      rm -f APKINDEX.unsigned.tar.gz
      chmod 0644 APKINDEX.tar.gz
      chown "${HOST_UID}:${HOST_GID}" APKINDEX.tar.gz
    done
  '

python3 - "$REPO_DIR/apk" <<'PY'
import io
import os
import sys
import tarfile
import zlib

apk_root = sys.argv[1]
for arch in ("x86_64", "aarch64"):
    idx_path = os.path.join(apk_root, arch, "APKINDEX.tar.gz")
    if not os.path.isfile(idx_path) or os.path.getsize(idx_path) == 0:
        raise SystemExit(f"[linux-repos] ERROR: missing APKINDEX.tar.gz for {arch}")
    with open(idx_path, "rb") as f:
        data = f.read()
    names = []
    while data:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunk = dec.decompress(data) + dec.flush()
        if chunk:
            with tarfile.open(fileobj=io.BytesIO(chunk), mode="r:") as tf:
                names.extend(m.name for m in tf.getmembers())
        data = dec.unused_data
    if ".SIGN.RSA.xops-release.rsa.pub" not in names or "APKINDEX" not in names:
        raise SystemExit(
            f"[linux-repos] ERROR: APKINDEX.tar.gz for {arch} missing signature or index (entries={names})"
        )
PY

echo "[linux-repos] Successfully built and signed APT, RPM, and APK repositories in ${REPO_DIR}"
