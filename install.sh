#!/usr/bin/env bash
# XOps CLI installer: Linux, macOS and FreeBSD, amd64 and arm64. Bash 3.2+.
set -euo pipefail

VERSION=${XOPS_VERSION:-latest}
REPO=${XOPS_REPO:-wentf9/xops-cli}
INSTALL_DIR=${XOPS_INSTALL_DIR:-"$HOME/.local/bin"}
XOPS_HOME_DIR=${XOPS_HOME:-"$HOME/.xops"}
API_BASE_URL=${XOPS_API_BASE_URL:-https://api.github.com}
DOWNLOAD_BASE_URL=${XOPS_DOWNLOAD_BASE_URL:-https://github.com}
TOKEN=${GITHUB_TOKEN:-${GH_TOKEN:-}}
NO_PATH=0
STAGE='Preparing installation'
TEMP_DIR=''
TEMP_BIN=''
TEMP_RECEIPT=''
RELEASE_TAG=''

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: bash install.sh [options]
  --version VERSION   latest (default), v0.14.0 or 0.14.0
  --repo OWNER/REPO   Default: wentf9/xops-cli
  --install-dir DIR   Default: ~/.local/bin
  --no-path           Do not update the shell profile
  -h, --help          Show help
Environment defaults: XOPS_VERSION, XOPS_REPO, XOPS_INSTALL_DIR, XOPS_HOME,
  XOPS_API_BASE_URL, XOPS_DOWNLOAD_BASE_URL.
Authentication: GITHUB_TOKEN, falling back to GH_TOKEN.
Requires bash, curl, tar (for .tar.gz archives), jq or Python 3, and sha256sum, shasum, or sha256.
HELP
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version|--repo|--install-dir)
            [[ $# -ge 2 && -n "$2" ]] || fail "$1 requires a value."
            case "$1" in
                --version) VERSION=$2 ;;
                --repo) REPO=$2 ;;
                --install-dir) INSTALL_DIR=$2 ;;
            esac
            shift 2 ;;
        --no-path) NO_PATH=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown option: $1. Use --help." ;;
    esac
done
REPO_RE='^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$'
VERSION_RE='^[a-zA-Z0-9_.+-]+$'
[[ "$REPO" =~ $REPO_RE ]] || fail 'Repo must be owner/repository.'
case "${REPO%%/*}" in .|..) fail 'Repo must be owner/repository.' ;; esac
case "${REPO#*/}" in .|..) fail 'Repo must be owner/repository.' ;; esac
[[ "$VERSION" =~ $VERSION_RE ]] || fail 'Version must be latest or a release version.'
case "$TOKEN" in *$'\n'*|*$'\r'*|*'"'*|*'\'*) fail 'GitHub token contains invalid characters.' ;; esac
case "$INSTALL_DIR" in *:*|*$'\n'*|*$'\r'*) fail 'Install directory cannot contain a colon or newline.' ;; esac
case "$XOPS_HOME_DIR" in *$'\n'*|*$'\r'*) fail 'XOPS_HOME cannot contain a newline.' ;; esac

API_BASE_URL=${API_BASE_URL%/}
DOWNLOAD_BASE_URL=${DOWNLOAD_BASE_URL%/}
HTTPS_BASE_RE='^https://[a-zA-Z0-9._-]+(:[0-9]+)?(/[a-zA-Z0-9._~/-]*)?$'
LOOPBACK_HTTP_RE='^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/[a-zA-Z0-9._~/-]*)?$'
CURL_PROTO='=https'
ALLOW_LOOPBACK_HTTP=0
if [[ "$API_BASE_URL" =~ $LOOPBACK_HTTP_RE ]]; then
    CURL_PROTO='=http,https'
    ALLOW_LOOPBACK_HTTP=1
elif ! [[ "$API_BASE_URL" =~ $HTTPS_BASE_RE ]]; then
    fail 'XOPS_API_BASE_URL must use HTTPS (or http://127.0.0.1 / http://localhost for local testing).'
fi
if [[ "$ALLOW_LOOPBACK_HTTP" == 1 ]]; then
    if ! [[ "$DOWNLOAD_BASE_URL" =~ $HTTPS_BASE_RE || "$DOWNLOAD_BASE_URL" =~ $LOOPBACK_HTTP_RE ]]; then
        fail 'XOPS_DOWNLOAD_BASE_URL must use HTTPS (or loopback HTTP when XOPS_API_BASE_URL targets loopback).'
    fi
else
    if ! [[ "$DOWNLOAD_BASE_URL" =~ $HTTPS_BASE_RE ]]; then
        fail 'XOPS_DOWNLOAD_BASE_URL must use HTTPS.'
    fi
fi

for tool in curl mktemp; do command -v "$tool" >/dev/null 2>&1 || fail "Required tool not found: $tool."; done
if command -v jq >/dev/null 2>&1; then
    JSON_TOOL=jq
elif command -v python3 >/dev/null 2>&1; then
    JSON_TOOL=python3
else
    fail 'JSON parsing requires jq or Python 3. Install one and retry.'
fi
if command -v sha256sum >/dev/null 2>&1; then
    HASH_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then
    HASH_TOOL=shasum
elif command -v sha256 >/dev/null 2>&1; then
    HASH_TOOL=sha256
else
    fail 'SHA256 verification requires sha256sum, shasum, or sha256.'
fi

OS=$(uname -s)
ARCH=$(uname -m)
case "$OS/$ARCH" in
    Linux/x86_64|Linux/amd64) PLATFORM_SUFFIX='linux-amd64' ;;
    Linux/aarch64|Linux/arm64) PLATFORM_SUFFIX='linux-aarch64' ;;
    Darwin/x86_64|Darwin/amd64) PLATFORM_SUFFIX='darwin-amd64' ;;
    Darwin/arm64|Darwin/aarch64) PLATFORM_SUFFIX='darwin-arm64' ;;
    FreeBSD/x86_64|FreeBSD/amd64) PLATFORM_SUFFIX='freebsd-amd64' ;;
    FreeBSD/arm64|FreeBSD/aarch64) PLATFORM_SUFFIX='freebsd-arm64' ;;
    *) fail "Unsupported system: $OS/$ARCH. See $DOWNLOAD_BASE_URL/$REPO/releases." ;;
esac
LEGACY_ASSET="xops-$PLATFORM_SUFFIX"
ARCHIVE_ASSET="${LEGACY_ASSET}.tar.gz"

cleanup() {
    [[ -z "$TEMP_BIN" ]] || rm -f -- "$TEMP_BIN"
    [[ -z "$TEMP_RECEIPT" ]] || rm -f -- "$TEMP_RECEIPT"
    [[ -z "$TEMP_DIR" ]] || rm -rf -- "$TEMP_DIR"
    return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'fail "$STAGE failed. Check file permissions and available disk space."' ERR
TEMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/xops-install.XXXXXXXX")

fetch() {
    local url=$1 output=$2 accept=$3 authenticated=$4 status
    local options=(-q --silent --show-error --location --tlsv1.2 --proto "$CURL_PROTO" --proto-redir "$CURL_PROTO"
        --connect-timeout 15 --max-time 300 --output "$output" --write-out '%{http_code}'
        --header 'User-Agent: xops-installer' --header "Accept: $accept")
    if [[ "$authenticated" == 1 && -n "$TOKEN" ]]; then
        if ! status=$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
            curl "${options[@]}" --config - "$url" 2>/dev/null); then
            fail "$STAGE failed: network, TLS or timeout error. Check connectivity and proxy settings."
        fi
    else
        if ! status=$(curl "${options[@]}" "$url" 2>/dev/null); then
            fail "$STAGE failed: network, TLS or timeout error. Check connectivity and proxy settings."
        fi
    fi
    case "$status" in
        200) ;;
        401) fail "$STAGE failed (HTTP 401): check GITHUB_TOKEN / GH_TOKEN." ;;
        403|429) fail "$STAGE failed (HTTP $status): check token permissions or wait for the rate limit to reset." ;;
        404) fail "$STAGE failed (HTTP 404): check repo $REPO, version $VERSION and private repository access." ;;
        *) fail "$STAGE failed (HTTP $status). Retry later or check $DOWNLOAD_BASE_URL/$REPO/releases." ;;
    esac
}

resolve_release_asset() {
    local binary_name=$1 archive_asset=$2 legacy_asset=$3
    local meta_file="$TEMP_DIR/asset-$binary_name"
    local asset download_url digest asset_id release_tag
    local digest_re='^sha256:[a-fA-F0-9]{64}$'
    local id_re='^[0-9]+$'

    STAGE="Resolving $binary_name asset metadata"
    if [[ "$JSON_TOOL" == jq ]]; then
        if ! jq -er --arg archive "$archive_asset" --arg legacy "$legacy_asset" '
            . as $release |
            ([.assets[] | select(.name == $archive)]) as $a |
            ([.assets[] | select(.name == $legacy)]) as $l |
            (if ($a | length) > 0 then $a else $l end) |
            if length != 1 then error("missing or duplicate asset") else .[0] end |
            [.name, .browser_download_url, .digest, (.id | tostring), $release.tag_name] |
            .[] | if type == "string" and (test("[\r\n]") | not) then . else error("invalid field") end
        ' "$TEMP_DIR/release.json" > "$meta_file" 2>/dev/null; then
            fail "Release metadata is invalid, or lacks a unique $archive_asset (or legacy $legacy_asset) with a SHA256 digest. Check $DOWNLOAD_BASE_URL/$REPO/releases."
        fi
    else
        if ! python3 - "$TEMP_DIR/release.json" "$archive_asset" "$legacy_asset" > "$meta_file" 2>/dev/null <<'PYTHON'
import json, sys
with open(sys.argv[1], encoding='utf-8') as stream:
    release = json.load(stream)
assets = [a for a in release['assets'] if a['name'] == sys.argv[2]]
if not assets:
    assets = [a for a in release['assets'] if a['name'] == sys.argv[3]]
if len(assets) != 1:
    raise ValueError('missing or duplicate asset')
a = assets[0]
for value in [a['name'], a['browser_download_url'], a['digest'], str(a['id']), release['tag_name']]:
    if not isinstance(value, str) or '\n' in value or '\r' in value:
        raise ValueError('invalid field')
    print(value)
PYTHON
        then
            fail "Release metadata is invalid, or lacks a unique $archive_asset (or legacy $legacy_asset) with a SHA256 digest. Check $DOWNLOAD_BASE_URL/$REPO/releases."
        fi
    fi

    {
        IFS= read -r asset
        IFS= read -r download_url
        IFS= read -r digest
        IFS= read -r asset_id
        IFS= read -r release_tag
    } < "$meta_file"

    [[ "$asset" == "$archive_asset" || "$asset" == "$legacy_asset" ]] || fail "Unexpected asset selected: $asset."
    [[ "$digest" =~ $digest_re ]] || fail "$asset has no valid GitHub SHA256 digest. Choose a release that provides one."
    [[ "$download_url" == "$DOWNLOAD_BASE_URL/"* ]] || fail "Asset download URL must start with $DOWNLOAD_BASE_URL/."
    if [[ -n "$TOKEN" ]]; then
        [[ "$asset_id" =~ $id_re ]] || fail 'Release asset has no valid GitHub asset ID.'
        download_url="$API_BASE_URL/repos/$REPO/releases/assets/$asset_id"
    fi
    RELEASE_TAG=$release_tag
    printf '%s\n%s\n%s\n' "$asset" "$download_url" "$digest" > "$meta_file.resolved"
}

stage_release_binary() {
    local binary_name=$1
    local meta_file="$TEMP_DIR/asset-$binary_name.resolved"
    local download_file="$TEMP_DIR/download-$binary_name"
    local extract_dir="$TEMP_DIR/extract-$binary_name"
    local asset download_url digest actual_hash expected_hash archive_entries entry_count stage_file

    {
        IFS= read -r asset
        IFS= read -r download_url
        IFS= read -r digest
    } < "$meta_file"

    STAGE="Downloading $asset ($RELEASE_TAG)"
    printf '%s...\n' "$STAGE"
    fetch "$download_url" "$download_file" application/octet-stream 1
    [[ -s "$download_file" ]] || fail 'Downloaded file is empty; existing installation was not replaced.'

    STAGE="Verifying SHA256 for $asset"
    case "$HASH_TOOL" in
        sha256sum) actual_hash=$(sha256sum "$download_file") ;;
        shasum) actual_hash=$(shasum -a 256 "$download_file") ;;
        sha256) actual_hash=$(sha256 -q "$download_file") ;;
    esac
    actual_hash=${actual_hash%% *}
    # GNU sha256sum prefixes a backslash when the filename needs escaping.
    actual_hash=${actual_hash#\\}
    expected_hash=${digest#sha256:}
    actual_hash=$(printf '%s' "$actual_hash" | tr '[:upper:]' '[:lower:]')
    expected_hash=$(printf '%s' "$expected_hash" | tr '[:upper:]' '[:lower:]')
    [[ "$actual_hash" == "$expected_hash" ]] || fail "SHA256 mismatch for $asset. Expected $expected_hash; received $actual_hash. Existing installation was not replaced."
    printf 'SHA256 verified: %s\n' "$actual_hash"

    if [[ "$asset" == *.tar.gz ]]; then
        STAGE="Extracting $asset"
        command -v tar >/dev/null 2>&1 || fail 'Extracting .tar.gz release archives requires tar.'
        if ! archive_entries=$(tar -tzf "$download_file" 2>/dev/null); then
            fail "Archive $asset is invalid or corrupted; existing installation was not replaced."
        fi
        entry_count=$(tar -tzf "$download_file" 2>/dev/null | wc -l | tr -d '[:space:]')
        [[ "$entry_count" == '1' && "$archive_entries" == "$binary_name" ]] ||
            fail "Archive $asset contains unexpected entries; existing installation was not replaced."
        mkdir -p -- "$extract_dir"
        tar -xzf "$download_file" -C "$extract_dir" "$binary_name"
        [[ -f "$extract_dir/$binary_name" && ! -L "$extract_dir/$binary_name" && -s "$extract_dir/$binary_name" ]] ||
            fail "Extracted binary from $asset is invalid; existing installation was not replaced."
        stage_file=$(mktemp "$INSTALL_DIR/.${binary_name}-install.XXXXXXXX")
        TEMP_BIN=$stage_file
        cp -- "$extract_dir/$binary_name" "$stage_file"
    else
        stage_file=$(mktemp "$INSTALL_DIR/.${binary_name}-install.XXXXXXXX")
        TEMP_BIN=$stage_file
        cp -- "$download_file" "$stage_file"
    fi
    chmod -- 755 "$stage_file"
}

write_receipt() {
    local xops_home=$1 installed_at receipt_tmp
    STAGE="Preparing XOps home directory $xops_home"
    installed_at=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    if [[ ! -d "$xops_home" ]]; then
        (umask 077 && mkdir -p -- "$xops_home")
    fi
    xops_home=$(CDPATH='' cd -- "$xops_home" && pwd -P)
    case "$xops_home" in *$'\n'*|*$'\r'*) fail 'Resolved XOPS_HOME cannot contain a newline.' ;; esac
    STAGE="Writing installation receipt to $xops_home/install-receipt.json"
    chmod -- 700 "$xops_home"
    receipt_tmp=$(umask 077 && mktemp "$xops_home/.install-receipt.XXXXXXXX")
    TEMP_RECEIPT=$receipt_tmp
    if [[ "$JSON_TOOL" == jq ]]; then
        (umask 077 && jq -n \
            --arg repo "$REPO" \
            --arg install_dir "$INSTALL_DIR" \
            --arg binary_path "$INSTALL_DIR/xops" \
            --arg installed_version "$RELEASE_TAG" \
            --arg installed_at "$installed_at" \
            '{
                schema_version: 1,
                install_method: "script",
                repo: $repo,
                install_dir: $install_dir,
                binary_path: $binary_path,
                installed_version: $installed_version,
                installed_at: $installed_at
            }' > "$receipt_tmp")
    else
        (umask 077 && python3 - "$REPO" "$INSTALL_DIR" "$INSTALL_DIR/xops" "$RELEASE_TAG" "$installed_at" > "$receipt_tmp" <<'PYTHON'
import json, sys
receipt = {
    "schema_version": 1,
    "install_method": "script",
    "repo": sys.argv[1],
    "install_dir": sys.argv[2],
    "binary_path": sys.argv[3],
    "installed_version": sys.argv[4],
    "installed_at": sys.argv[5],
}
print(json.dumps(receipt, indent=2))
PYTHON
        )
    fi
    chmod -- 600 "$receipt_tmp"
    mv -f -- "$receipt_tmp" "$xops_home/install-receipt.json"
    TEMP_RECEIPT=''
}

API_URL="$API_BASE_URL/repos/$REPO/releases/latest"
if [[ "$VERSION" != latest ]]; then
    TAG=$VERSION
    [[ "$TAG" == v* ]] || TAG="v$TAG"
    TAG=${TAG//+/%2B}
    API_URL="$API_BASE_URL/repos/$REPO/releases/tags/$TAG"
fi
STAGE="Fetching release $VERSION from $REPO"
printf '%s...\n' "$STAGE"
fetch "$API_URL" "$TEMP_DIR/release.json" application/vnd.github+json 1

resolve_release_asset xops "$ARCHIVE_ASSET" "$LEGACY_ASSET"

STAGE="Creating installation directory $INSTALL_DIR"
mkdir -p -- "$INSTALL_DIR"
INSTALL_DIR=$(CDPATH='' cd -- "$INSTALL_DIR" && pwd -P)
case "$INSTALL_DIR" in *:*|*$'\n'*|*$'\r'*) fail 'Resolved installation directory cannot contain a colon or newline.' ;; esac

stage_release_binary xops

STAGE="Installing $INSTALL_DIR/xops"
[[ ! -d "$INSTALL_DIR/xops" ]] || fail "$INSTALL_DIR/xops is a directory; choose another installation directory."
mv -f -- "$TEMP_BIN" "$INSTALL_DIR/xops"
TEMP_BIN=''
printf 'Installed XOps CLI %s to %s/xops\n' "$RELEASE_TAG" "$INSTALL_DIR"

write_receipt "$XOPS_HOME_DIR"

if [[ "$NO_PATH" == 0 && ":${PATH:-}:" != *":$INSTALL_DIR:"* ]]; then
    # Quote INSTALL_DIR as literal POSIX data; store quotes in vars so Bash 3.2 (macOS) and 5.x expand identically.
    Q="'"
    SQ="'\\''"
    QUOTED_DIR="'${INSTALL_DIR//$Q/$SQ}'"
    PATH_LINE="export PATH=$QUOTED_DIR:\"\$PATH\""
    LOGIN_SHELL=${SHELL:-}
    case "${LOGIN_SHELL##*/}" in
        zsh) PROFILE="${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash)
            if [[ "$OS" == Darwin ]]; then PROFILE="$HOME/.bash_profile"; else PROFILE="$HOME/.bashrc"; fi ;;
        fish)
            printf 'Add %s to PATH with fish_add_path, then run xops --help.\n' "$INSTALL_DIR"
            exit 0 ;;
        csh|tcsh)
            printf 'Add %s to PATH in ~/.cshrc (e.g. setenv PATH %s:"$PATH"), then run xops --help.\n' "$INSTALL_DIR" "$QUOTED_DIR"
            exit 0 ;;
        *) PROFILE="$HOME/.profile" ;;
    esac
    STAGE="Updating $PROFILE (binary installed; use --no-path to skip profile updates)"
    if ! grep -Fqx -- "$PATH_LINE" "$PROFILE" 2>/dev/null; then
        printf '\n# xops cli\n%s\n' "$PATH_LINE" >> "$PROFILE"
    fi
    printf 'PATH configured in %s. Restart the terminal or source this file.\n' "$PROFILE"
fi
printf 'Run %s/xops --help to get started.\n' "$INSTALL_DIR"
