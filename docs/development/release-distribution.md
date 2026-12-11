# XOps CLI 多平台发布与分发维护手册

本手册面向项目维护者，完整说明 `wentf9/xops-cli` 的自动化多平台发布架构、3 个配套 GitHub 仓库初始化、必需 GitHub Secrets 配置、GPG / Alpine RSA 签名密钥生成与轮换、AUR 首次上架要点、稳定版/预发布版 Tag 规则，以及单渠道 `workflow_dispatch` 重试与 Dry-Run 演练流程。

> 本文档位于 `docs/development/`，已被 `docs/.vitepress/config.mts` 的 `srcExclude` 排除在用户文档站点之外，但仍受 `npm run docs:check` 链接与简体中文规范检查。

---

## 1. 架构总览

整条发布流水线以现有的 `scripts/release/package.go`（与 `Makefile` 强同步校验）作为唯一的二进制交叉编译与归档事实源，配合零外部依赖的纯 Go 清单生成器 `scripts/release/distgen.go` 与 Linux 仓库索引构建脚本 `scripts/release/build-linux-repos.sh`，在 `.github/workflows/release.yml` 中编排为 7 个受控作业：

```mermaid
flowchart TD
    Tag["git tag vX.Y.Z / workflow_dispatch"] --> Build["Job 1: build-release\npackage.go 构建 16 归档 + checksums.txt"]
    Build --> DistGen["distgen.go 确定性渲染 xops 单二进制清单与 nFPM 配置"]
    DistGen --> NFPM["Job 2: build-linux-packages\nnFPM 生成 6 个仅含 xops 的 .deb/.rpm/.apk\n+ Debian/Rocky/Alpine 容器冒烟验证"]
    NFPM --> GHRel["Job 3: github-release\n合并 22 产物 + 统一 checksums.txt\n上传 GitHub Release + SLSA Build Provenance"]

    GHRel -->|"仅稳定 SemVer vX.Y.Z"| Brew["Job 4: publish-homebrew\nwentf9/homebrew-tap (Formula/xops.rb)"]
    GHRel -->|"仅稳定 SemVer vX.Y.Z"| Scoop["Job 5: publish-scoop\nwentf9/scoop-bucket (bucket/xops.json)"]
    GHRel -->|"仅稳定 SemVer vX.Y.Z"| AUR["Job 6: publish-aur\narchlinux 容器 makepkg/namcap 校验\n+ aur.archlinux.org/xops-bin.git"]
    GHRel -->|"仅稳定 SemVer vX.Y.Z"| LinuxRepo["Job 7: publish-linux-repos\nwentf9/xops-packages (gh-pages 单提交快照)\nAPT(GPG) + RPM(GPG) + APK(RSA)"]
```

### 核心设计不变量

1. **产物清单（22 产物 + 1 份统一校验和）**：
   - `scripts/release/package.go` 与 GitHub Releases 在迁移过渡期内继续产出 8 目标（`linux/darwin/windows/freebsd` × `amd64/arm64`）× 双二进制（`xops` 与 `xops-migrate`）共 **16 个压缩归档**（POSIX `.tar.gz`，Windows `.zip`，严格单条目、无 `xopsvet` 污染），确保需要从上一版配置（`v0.12.0` – `v0.16.0`）升级至 `v0.17.0+` 的用户仍可直接下载 `xops-migrate-*` 归档（或通过 `make build-migrate` 从源码构建；该工具计划在两个版本后即 `v0.19.0` 移除），同时不给系统包仓库与日常自升级增加额外负担。
   - `build-linux-packages` 通过 nFPM 产出 **6 个仅安装 `/usr/bin/xops` 的 Linux 原生包**（`amd64` / `arm64` × `.deb` / `.rpm` / `.apk`），并在 `debian:bookworm-slim`、`rockylinux:9`、`alpine:3.21` 容器内执行真实安装冒烟测试（校验 `xops version --json` 并确认系统包未安装 `xops-migrate`）。
   - `distgen.go merge-checksums` 将 16 个核心归档与 6 个 Linux 原生包合并为按文件名排序的 22 行 `checksums.txt`，连同全部 22 个产物一起上传至 GitHub Release，并通过 `actions/attest@v4`（Node 24 运行时；其余工作流节点同步锁定 `actions/checkout@v7`、`actions/setup-go@v7`、`actions/upload-artifact@v7`、`actions/download-artifact@v8` 与 `softprops/action-gh-release@v3`）签发 SLSA Build Provenance 证明。
2. **`xops` 单二进制分发与包管理器护栏标记**：
   - 所有官方系统包（Homebrew、Scoop、APT、RPM、APK、AUR）、一键安装脚本（`install.sh` / `install.ps1`）与自升级命令（`xops upgrade`）均**仅分发与管理主程序 `xops`**（Windows 官方渠道为 Scoop Bucket、PowerShell `install.ps1` 与 `xops upgrade`）；`xops-migrate` 仅作为 `v0.12.0` – `v0.16.0` -> `v0.17.0+` 一次性迁移工具在 GitHub Releases 与 `make build-migrate` 中提供（计划在两个版本后即 `v0.19.0` 移除），不随系统包或自升级打包。
   - Linux 原生包（`.deb`/`.rpm`/`.apk`）与 AUR（`xops-bin`）统一仅写入 `/usr/bin/xops`（`0755`，不含 `/usr/bin/xops-migrate`）、许可文件（`0644`：`.deb` 安装至 `/usr/share/doc/xops/copyright` 满足 Debian Policy §12.5，`.rpm` 安装至 `/usr/share/licenses/xops/LICENSE` 并标记 `%license`，`.apk` 安装至 `/usr/share/licenses/xops/LICENSE` 且通过独立配置显式声明顶层 `release: "0"` 生成 `-r0` 版本，AUR 安装至 `/usr/share/licenses/${pkgname}/LICENSE`）以及只读来源标记文件 `/usr/share/xops/install-channel`（内容分别为 `apt`、`rpm`、`apk`、`aur`），供 `xops upgrade` 在运行时精确识别包管理器来源并拒绝原地覆盖。
   - 一键脚本 `install.sh` / `install.ps1` 仅安装主程序 `xops`，并原子写入权限为 `0600` 的 `~/.xops/install-receipt.json`（遵循 `XOPS_HOME`，固定 7 字段：`schema_version`、`install_method`、`repo`、`install_dir`、`binary_path`、`installed_version`、`installed_at`）。
3. **零外部 SaaS 成本与站点隔离**：
   - APT / RPM / APK 签名仓库托管在独立公开仓库 `wentf9/xops-packages` 的 GitHub Pages（`https://wentf9.github.io/xops-packages/`），与主仓库 `wentf9/xops-cli` 的 VitePress 文档 Pages 完全隔离，并采用单一 orphan 提交快照策略控制 Git 仓库体积。

---

## 2. 配套仓库初始化

分发体系依赖 `wentf9` 账户下的 **3 个公开配套仓库**（主仓库仍为 `wentf9/xops-cli`）：

| 仓库 | 分支与路径 | 用途 |
| --- | --- | --- |
| `wentf9/homebrew-tap` | `main` -> `Formula/xops.rb` | Homebrew Tap（macOS/Linux × arm64/amd64；仅主 URL 安装 `xops`，无 `resource "xops-migrate"`；`test do` 仅校验 `xops version --json`） |
| `wentf9/scoop-bucket` | `main` -> `bucket/xops.json` | Scoop Bucket（Windows `64bit` + `arm64`；每个架构均为单字符串 `url`/`hash`，仅拉取 `xops-windows-*.zip`，`"bin": "xops.exe"`） |
| `wentf9/xops-packages` | `main`（说明与协议）+ `gh-pages`（GitHub Pages 根目录 `/`） | 自托管签名 Linux 软件源（仅打包 `/usr/bin/xops`），对外地址 `https://wentf9.github.io/xops-packages/` |

### `wentf9/xops-packages`（`gh-pages` 分支）目录结构

```text
gh-pages/
├── .nojekyll
├── index.html                  # distgen.go 生成的静态引导页（含 APT/RPM/APK 安装命令）
├── gpg.key                     # ASCII-armored 发布 GPG 公钥（供 APT/RPM 导入）
├── xops-release.rsa.pub        # Alpine RSA 公钥（与 abuild-sign 密钥名 xops-release.rsa 匹配）
├── apt/
│   ├── dists/stable/
│   │   ├── InRelease           # GPG clearsign 签名索引
│   │   ├── Release
│   │   ├── Release.gpg         # GPG detached 签名
│   │   └── main/
│   │       ├── binary-amd64/Packages{,.gz}
│   │       └── binary-arm64/Packages{,.gz}
│   └── pool/main/x/xops/       # 保留最近 5 个 SemVer 版本的 .deb
├── rpm/
│   ├── xops.repo               # distgen.go 生成的 DNF/YUM 源配置
│   ├── x86_64/                 # .rpm + repodata/repomd.xml.asc（GPG 签名）
│   └── aarch64/                # .rpm + repodata/repomd.xml.asc（GPG 签名）
└── apk/
    ├── x86_64/                 # .apk + RSA 签名的 APKINDEX.tar.gz
    └── aarch64/                # .apk + RSA 签名的 APKINDEX.tar.gz
```

> **版本保留、密钥验签清理与单提交 Orphan 快照策略**：`scripts/release/build-linux-repos.sh` 每次更新时按 SemVer 在工作区保留**最新 5 个版本**的 `.deb` / `.rpm` / `.apk` 并清理更旧包；在重建 RPM / APK 索引前，脚本还会对照当前生效的 `gpg.key` 与 `xops-release.rsa.pub` 校验已留存的历史 `.rpm` / `.apk` 包签名，自动清理无法通过当前公钥验签的旧包（如密钥轮换后的旧签名包；若当前新构建版本验签失败则直接失败关闭）。同时 `.github/workflows/release.yml` 在顶层配置 `concurrency` 单写者串行保护（`group: release-pipeline`、`cancel-in-progress: false`），`publish-linux-repos` 在检测到内容相对当前 `gh-pages` 确有变更后，会在纯产物仓库 `wentf9/xops-packages` 上创建**单一 orphan 提交**并强制更新 `gh-pages`（无变更时跳过推送）。该策略避免并发发布竞态或旧版二进制对象在 Git 历史中无限累积而突破 GitHub Pages **1 GB** 仓库容量上限；全部历史版本仍永久保留在 GitHub Releases。
>
> **GitHub Pages 带宽限额与扩容回退**：GitHub Pages 对公开站点设有 **100 GB/月软带宽上限**（且不可用于商业文件托管）。中小型开源项目配合 `--retain=5` 与单提交快照可稳定运行；若未来下载流量持续增长并接近该阈值，可将 `.deb`/`.rpm`/`.apk` 二进制包迁移至 GitHub Releases 或对象存储（如 Cloudflare R2 / AWS S3）提供分发，或仅在 GitHub Pages 保留索引元数据与引导页。

### 使用 `gh` CLI 检查与初始化配套仓库

```bash
# 1. 确认已登录 wentf9 账号
gh auth status

# 2. 若仓库尚未存在，创建 3 个公开仓库
gh repo view wentf9/homebrew-tap >/dev/null 2>&1 || gh repo create wentf9/homebrew-tap --public --description "Homebrew tap for XOps CLI"
gh repo view wentf9/scoop-bucket >/dev/null 2>&1 || gh repo create wentf9/scoop-bucket --public --description "Scoop bucket for XOps CLI"
gh repo view wentf9/xops-packages >/dev/null 2>&1 || gh repo create wentf9/xops-packages --public --description "Signed APT, RPM, and APK repositories for XOps CLI"

# 3. 为 wentf9/xops-packages 启用 GitHub Pages（指向 gh-pages 分支根目录 /）
gh api --method POST repos/wentf9/xops-packages/pages \
  -f build_type=legacy \
  -f 'source[branch]=gh-pages' \
  -f 'source[path]=/'

# 4. 校验 Pages 状态（返回 html_url 应为 https://wentf9.github.io/xops-packages/）
gh api repos/wentf9/xops-packages/pages
```

---

## 3. 必需 GitHub Secrets 清单

以下 **6 个 Secret** 全部配置在主仓库 **`wentf9/xops-cli`** 的 *Settings -> Secrets and variables -> Actions* 中（可通过 `gh secret list -R wentf9/xops-cli` 查看已配置项）；其中 4 个为本地生成的 Linux 签名密钥/口令，仅需外部账号手工配置的 Secret 剩余 **2 个**（`DIST_REPO_TOKEN` 与 `AUR_SSH_PRIVATE_KEY`）：

| Secret 名称 | 消费作业 | 权限范围 / 内容说明 | 缺失时的行为（Tag 触发） |
| --- | --- | --- | --- |
| `DIST_REPO_TOKEN` | `publish-homebrew`、`publish-scoop`、`publish-linux-repos` | Fine-grained PAT（手工配置），仅授予 `wentf9/homebrew-tap`、`wentf9/scoop-bucket`、`wentf9/xops-packages` 三个仓库的 `Contents: Read and write` 权限 | 输出清晰提示并安全跳过对应渠道推送 |
| `GPG_PRIVATE_KEY` | `build-linux-packages`、`publish-linux-repos` | ASCII-armored GPG 发布签名私钥（推荐 RSA 4096） | RPM 不加 GPG 签名；`publish-linux-repos` 安全跳过 |
| `GPG_PASSPHRASE` | `build-linux-packages`、`publish-linux-repos` | 解锁受口令保护的 `GPG_PRIVATE_KEY` 的高强度随机口令 | 若 `GPG_PRIVATE_KEY` 已加密，缺失或口令不匹配会导致 GPG 解密/签名失败（不会静默跳过）；仅当私钥本身无口令保护时可留空 |
| `APK_SIGNING_PRIVATE_KEY` | `build-linux-packages`、`publish-linux-repos` | Alpine RSA 私钥（PEM，4096-bit，对应文件名 `xops-release.rsa`） | APK 不加 RSA 签名；`publish-linux-repos` 安全跳过 |
| `APK_SIGNING_PUBLIC_KEY` | `build-linux-packages`、`publish-linux-repos` | 与 `APK_SIGNING_PRIVATE_KEY` 对应的 PEM 公钥（发布为 `xops-release.rsa.pub`；`build-linux-packages` 同时用于 Alpine 容器验签冒烟） | `build-linux-packages` 退回从私钥派生公钥完成冒烟验证；`publish-linux-repos` 安全跳过 |
| `AUR_SSH_PRIVATE_KEY` | `publish-aur` | 绑定到 AUR 维护者账号的 Ed25519 SSH 私钥（手工配置） | 输出提示并安全跳过 AUR 推送 |

### 安全约定

- **安全跳过不阻断主发布**：推送稳定版 Tag 时，若某个外部渠道的 Secret 尚未配置，该渠道作业会在日志中打印明确提示并安全跳过，绝不阻断 GitHub Release 或其他已配置渠道的发布。当通过 `workflow_dispatch` 显式指定单个渠道且 `dry_run=false` 时，缺失必需 Secret 会明确报错以防静默漏发。
- **零日志泄漏**：在工作流中始终通过步骤级 `env:` 传递 Secret，切勿在 Shell 中 `echo`、开启 `set -x` 或将私钥/口令写入构建产物。
- **最小化权限**：`DIST_REPO_TOKEN` 切勿使用全账号 Classic PAT，应使用仅限上述 3 个配套仓库且仅含 `Contents: Read and write` 的 Fine-grained PAT。

---

## 4. 签名密钥生成与轮换步骤

> **操作要求**：所有私钥生成必须在隔离的临时目录（`mktemp -d`，权限 `0700`）中执行，上传至 GitHub Secrets 并通过 `gh secret list -R wentf9/xops-cli` 确认后，立即 `rm -rf` 彻底销毁临时目录（如需离线冷备，应存入独立的离线加密密码管理器，严禁提交到任何 Git 仓库）。

### 4.1 生成 GPG 发布签名密钥（APT & RPM）

选择 **RSA 4096** 并指定 RFC 4880 S2K 参数（AES256/SHA256，避免新版 GnuPG 默认 OCB/AEAD 导致旧版 `rpm` / `apt` / 容器内 GnuPG 导入失败），确保跨发行版最大兼容性：

> 当前生产发布 GPG 公钥指纹（公开信息，可用于用户与维护者核验 `https://wentf9.github.io/xops-packages/gpg.key`）：
> - UID：`XOps Release Signing Key <30180188+wentf9@users.noreply.github.com>`
> - Fingerprint：`DAA13390BFE7A7585C8C7E668CE24E4E777D57DB`（Key ID：`8CE24E4E777D57DB`）

```bash
WORK_DIR=$(mktemp -d)
chmod 700 "$WORK_DIR"
export GNUPGHOME="$WORK_DIR/gnupg"
mkdir -p "$GNUPGHOME" && chmod 700 "$GNUPGHOME"

# 生成高强度随机口令
PASSPHRASE=$(openssl rand -hex 24)

# 生成 4096-bit RSA 签名密钥（将邮箱替换为维护者发布邮箱或 GitHub noreply 邮箱）
cat > "$WORK_DIR/gpg-batch.txt" <<EOF
%echo Generating XOps Release Signing Key
Key-Type: RSA
Key-Length: 4096
Key-Usage: sign
Name-Real: XOps Release Signing Key
Name-Email: 30180188+wentf9@users.noreply.github.com
Expire-Date: 0
Passphrase: ${PASSPHRASE}
%commit
EOF

gpg --batch --s2k-cipher-algo AES256 --s2k-digest-algo SHA256 --s2k-mode 3 \
  --gen-key "$WORK_DIR/gpg-batch.txt"

# 记录公钥指纹（仅公开指纹，可用于发布公告核验）
FPR=$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')
echo "GPG Fingerprint: $FPR"

# 导出 ASCII-armored 私钥与公钥
gpg --batch --yes --pinentry-mode loopback --passphrase "$PASSPHRASE" \
  --armor --export-secret-keys "$FPR" > "$WORK_DIR/private.asc"
gpg --armor --export "$FPR" > "$WORK_DIR/gpg.key"

# 上传至 wentf9/xops-cli Secrets
gh secret set GPG_PRIVATE_KEY -R wentf9/xops-cli < "$WORK_DIR/private.asc"
printf '%s' "$PASSPHRASE" | gh secret set GPG_PASSPHRASE -R wentf9/xops-cli

# 公钥 gpg.key 提交至 wentf9/xops-packages 的 gh-pages 分支根目录
# （完成后务必清理临时目录：rm -rf "$WORK_DIR"）
```

### 4.2 生成 Alpine APK RSA 签名密钥

Alpine `apk` 通过 `/etc/apk/keys/<keyname>.pub` 匹配 `abuild-sign` 签发名，私钥文件名须严格命名为 **`xops-release.rsa`**，公钥为 **`xops-release.rsa.pub`**（PKCS#1 / PEM 4096-bit RSA）：

> 当前生产发布 Alpine RSA 公钥校验和（公开信息，用于核验 `https://wentf9.github.io/xops-packages/xops-release.rsa.pub`）：
> - Public Key DER SHA-256：`1906b2934faffa1ccb7953501ff709f0981c459db6fecbde1af89aefb222d991`

```bash
WORK_DIR=$(mktemp -d)
chmod 700 "$WORK_DIR"

openssl genrsa -out "$WORK_DIR/xops-release.rsa" 4096
openssl rsa -in "$WORK_DIR/xops-release.rsa" -pubout -out "$WORK_DIR/xops-release.rsa.pub"

# 上传至 wentf9/xops-cli Secrets
gh secret set APK_SIGNING_PRIVATE_KEY -R wentf9/xops-cli < "$WORK_DIR/xops-release.rsa"
gh secret set APK_SIGNING_PUBLIC_KEY -R wentf9/xops-cli < "$WORK_DIR/xops-release.rsa.pub"

# 将 xops-release.rsa.pub 提交至 wentf9/xops-packages 的 gh-pages 分支根目录
# 校验后彻底清理临时私钥：
gh secret list -R wentf9/xops-cli
rm -rf "$WORK_DIR"
```

### 4.3 密钥与令牌轮换流程

1. **无用户侧影响的凭据轮换**（`DIST_REPO_TOKEN`、`AUR_SSH_PRIVATE_KEY`）：
   - 在对应平台签发新令牌或添加新 SSH 公钥；
   - 使用 `gh secret set <NAME> -R wentf9/xops-cli` 覆盖更新 Secret；
   - 撤销旧令牌或删除旧公钥；
   - 通过 `workflow_dispatch`（`dry_run=true`）验证无报错。
2. **GPG 密钥轮换（影响 APT / RPM 用户）**：
   - 在 Release Notes 与仓库公告中提前披露新公钥指纹；
   - 按 4.1 生成新密钥对并更新 `GPG_PRIVATE_KEY` 与 `GPG_PASSPHRASE`；
   - 对当前最新稳定 Tag 手动触发 `workflow_dispatch`（`channels=linux-repos`、`dry_run=false`），由 CI 使用新密钥重新生成 `gpg.key`、`InRelease`、`Release.gpg` 与 `repomd.xml.asc`；在重建 RPM `repodata` 前，`scripts/release/build-linux-repos.sh` 会仅导入当前新 `gpg.key` 并对历史留存 `.rpm` 执行 `rpm --checksig` 验签，自动清理旧密钥签发且无法通过当前公钥校验的留存 `.rpm`（当前新构建版本验签失败则直接阻断发布），避免客户端 `gpgcheck=1` 失败；
   - 指引既有 APT 用户使用 `gpg --yes --dearmor` 重新导入 `/etc/apt/keyrings/xops-archive-keyring.gpg`（确保权限 `0644`），RPM 用户刷新 `dnf makecache --refresh` 确认新公钥指纹。
3. **Alpine APK RSA 密钥轮换（影响 Alpine 用户）**：
   - 按 4.2 生成新 RSA 密钥对并更新 `APK_SIGNING_PRIVATE_KEY` 与 `APK_SIGNING_PUBLIC_KEY`；
   - 对当前最新稳定 Tag 手动触发 `workflow_dispatch`（`channels=linux-repos`、`dry_run=false`），重签 `APKINDEX.tar.gz` 并更新 `xops-release.rsa.pub`；在容器内执行 `apk index` 前，`scripts/release/build-linux-repos.sh` 会对照当前 `/etc/apk/keys/xops-release.rsa.pub` 校验所有历史留存 `.apk` 签名并自动清理旧密钥签发的不可验签旧包（当前新构建版本验签失败则失败关闭），避免历史旧签名阻断轮换；
   - 指引既有 Alpine 用户以 root（或按需前置 `doas`/`sudo`）重新下载 `/etc/apk/keys/xops-release.rsa.pub` 后执行 `apk update`。

---

## 5. AUR（`xops-bin`）首次注册与配置

Arch User Repository（AUR）采用 `pkgname=xops-bin`（预编译二进制包标准命名约定）。

### 5.1 账号与 SSH 密钥准备

1. 在 `https://aur.archlinux.org/register` 注册维护者账号。
2. 在本地临时目录生成专用 Ed25519 SSH 密钥（无口令，仅用于自动化推送 AUR）：
   ```bash
   WORK_DIR=$(mktemp -d)
   chmod 700 "$WORK_DIR"
   ssh-keygen -t ed25519 -N "" -C "xops-aur-release" -f "$WORK_DIR/aur_ed25519"
   cat "$WORK_DIR/aur_ed25519.pub"
   ```
3. 登录 AUR 账户设置页（*My Account*），将 `aur_ed25519.pub` 公钥粘贴到 *SSH Public Key* 并保存。
4. 将私钥上传至 GitHub Secret 后销毁临时目录：
   ```bash
   gh secret set AUR_SSH_PRIVATE_KEY -R wentf9/xops-cli < "$WORK_DIR/aur_ed25519"
   rm -rf "$WORK_DIR"
   ```

### 5.2 首次创建与规范要点

- **首次初始化**：AUR 在首次通过认证 SSH 克隆或推送 `ssh://aur@aur.archlinux.org/xops-bin.git` 时会自动创建空的 `xops-bin` 仓库，无需在网页端手动建库（首次推送需由账号拥有者向 `master` 分支提交包含合法 `PKGBUILD` 与 `.SRCINFO` 的提交）。
- **主机指纹锁定**：`publish-aur` 作业锁定 `aur.archlinux.org` 的官方 SSH 主机指纹（不使用 `StrictHostKeyChecking=no` 盲信）。
- **推送前 `archlinux` 容器合规门禁**：为防止自动推送损坏包触发 AUR 移除策略，`publish-aur` 在推送前会在 `archlinux:latest` 容器中以非 root 用户运行 `diff -u .SRCINFO <(makepkg --printsrcinfo)` 校验 `.SRCINFO` 逐行一致性，并执行 `namcap PKGBUILD` 静态审计；任一校验失败或出现 `namcap` 错误（`E:`）即失败关闭并阻断推送。
- **包元数据不变量**（由 `scripts/release/distgen.go` 确定性生成并自检）：
  - `# Maintainer: wuyue <wentf9@gmail.com>`（可联系维护者邮箱）
  - `pkgname=xops-bin`、`pkgdesc` 复用 <= 80 字符摘要（无末尾句号、不重复包名）
  - `provides=('xops')`、`conflicts=('xops')`（遵循 AUR `-bin` 惯例，不枚举兄弟变体 `'xops-git'`）
  - `options=('!strip' '!debug')`（适配 `pacman >= 6.1` 默认开启 `debug`，并在 `.SRCINFO` 同步输出 `options = !strip` 与 `options = !debug`）
  - `arch=('x86_64' 'aarch64')`
  - 每个架构仅拉取单个 `xops` 归档，并采用版本前缀重命名（如 `xops-${pkgver}-amd64.tar.gz::https://github.com/wentf9/xops-cli/releases/download/v${pkgver}/xops-linux-amd64.tar.gz` 与 `xops-${pkgver}-aarch64.tar.gz::.../xops-linux-aarch64.tar.gz`，对应单条目 `sha256sums_*`），彻底避免 `yay` / `paru` 在跨版本升级时因同名归档命中旧本地缓存导致 SHA-256 校验失败。
  - 仅安装 `/usr/bin/xops`、`/usr/share/licenses/${pkgname}/LICENSE` 与 `/usr/share/xops/install-channel`（内容为 `aur`）。

---

## 6. 稳定版与预发布版 Tag 规则

所有发布 Tag 必须符合带 `v` 前缀的严格 SemVer 格式，由 `release.yml` 与 `distgen.go` 共同校验：

| Tag 类型 | 示例 | `github-release` 行为 | 外部包管理仓库（Homebrew / Scoop / AUR / APT-RPM-APK） |
| --- | --- | --- | --- |
| **稳定版（不含 `-`）** | `v0.17.0`、`v0.17.1` | 创建正式 GitHub Release（`prerelease: false`），上传 22 产物 + `checksums.txt` + SLSA Build Provenance | **自动全渠道发布**（未配置 Secret 的渠道安全跳过） |
| **预发布版（含 `-`）** | `v0.17.0-rc.1`、`v0.18.0-beta.1` | 创建预发布 GitHub Release（`prerelease: true`），上传 22 产物 + `checksums.txt` + SLSA Build Provenance | **默认全部跳过**，严防 RC / Beta 版本流入生产稳定通道 |

- 测试人员与早期试用者仍可通过以下方式显式安装或升级到预发布版本：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/wentf9/xops-cli/master/install.sh | bash -s -- --version v0.17.0-rc.1
  xops upgrade --version v0.17.0-rc.1
  ```

---

## 7. 单渠道 `workflow_dispatch` 重试、Dry-Run 演练与发布校验

`.github/workflows/release.yml` 支持手动 `workflow_dispatch`，提供以下 3 个输入参数：

| 输入参数 | 说明 | 示例值 |
| --- | --- | --- |
| `tag` | 目标已存在 Git Tag（须为合法 SemVer `vX.Y.Z`） | `v0.17.0` |
| `channels` | 指定执行渠道：`all` 或逗号分隔子集（`github`、`homebrew`、`scoop`、`aur`、`linux-repos`） | `all`、`aur`、`scoop`、`linux-repos`、`homebrew,scoop` |
| `dry_run` | 是否演练模式（`true`：执行完整构建、清单生成、Linux 容器安装冒烟测试、`archlinux` 容器 `makepkg`/`namcap` 校验及本地仓库验签，**不推送**至任何外部仓库或包管理器；`false`：正式推送） | `true` / `false` |

### 7.1 首次发版前全链路 Dry-Run 演练

建议在首次正式对外分发前，对已打好的 Tag 执行一次完整 Dry-Run，确认 7 个作业全绿：

```bash
gh workflow run release.yml -R wentf9/xops-cli \
  -f tag=v0.17.0 \
  -f channels=all \
  -f dry_run=true
```

观察工作流执行日志（`gh run watch -R wentf9/xops-cli`），重点核验：
- `build-release`：`package.go self-test`、`distgen.go self-test` 与 16 归档严格验收通过；
- `build-linux-packages`：`debian:bookworm-slim`、`rockylinux:9`、`alpine:3.21` 容器内安装包并运行 `xops version --json` 通过，同时确认系统包未安装 `xops-migrate`；
- `publish-aur`：`archlinux:latest` 容器内 `makepkg --printsrcinfo` 一致性校验与 `namcap PKGBUILD` 静态审计通过；
- `publish-linux-repos`：本地构建 APT/RPM/APK 索引并在容器内完成验签解析。

### 7.2 单渠道故障重试 / 补发

当某个渠道因临时网络波动、令牌过期或清单修订需要单独重试时，无需重新打 Tag，直接定向补发：

- **可复现构建元数据固定**：`build-release` 从目标 Tag 对应提交固定 `DATE`（提交 ISO-8601 时间戳）与 `COMMIT`（短提交哈希）并传入 `make clean release`，不再嵌入运行期系统墙钟时间，确保相同 Tag 的编译元数据一致。
- **单渠道补发复用已发布权威 `checksums.txt`**：当 `workflow_dispatch` 跳过 `github-release` 且 `dry_run=false`（如 `channels=homebrew|scoop|aur|linux-repos`）时，流水线会直接从该 Tag 已发布的 GitHub Release 下载并校验权威 `checksums.txt`：
  - `publish-homebrew`、`publish-scoop`、`publish-aur` 直接基于已发布 GitHub Release 的权威 `checksums.txt` 生成渠道清单，避免因重编或 Runner 上 Go 补丁版本变化引发用户侧 SHA-256 校验失败；
  - `channels=linux-repos` 补发时，`build-linux-packages` 直接下载已发布 GitHub Release 的 `xops-linux-amd64.tar.gz` 与 `xops-linux-aarch64.tar.gz` 并按权威 `checksums.txt` 校验后再封装 `.deb`/`.rpm`/`.apk`，保证 Linux 签名仓库与 GitHub Release 中的二进制逐字节一致。
- **单写者并发保护（`concurrency`）**：`.github/workflows/release.yml` 在顶层启用 `concurrency: { group: release-pipeline, cancel-in-progress: false }`，将并发的 Tag 发布或手动补发串行排队，防止多个作业同时向配套仓库 `git push` 或对 `wentf9/xops-packages` 的 `gh-pages` 执行强推时产生竞态覆盖。

```bash
# 示例 1：单独重试 AUR 推送
gh workflow run release.yml -R wentf9/xops-cli \
  -f tag=v0.17.0 \
  -f channels=aur \
  -f dry_run=false

# 示例 2：单独重试 Homebrew Tap 与 Scoop Bucket 推送
gh workflow run release.yml -R wentf9/xops-cli \
  -f tag=v0.17.0 \
  -f channels=homebrew,scoop \
  -f dry_run=false

# 示例 3：密钥轮换后重新签发并刷新 GitHub Pages Linux 仓库（APT/RPM/APK）
gh workflow run release.yml -R wentf9/xops-cli \
  -f tag=v0.17.0 \
  -f channels=linux-repos \
  -f dry_run=false
```

### 7.3 发版前本地门禁检查

推送 Tag 前，在仓库根目录确认全量验证通过：

```bash
go run ./scripts/release/package.go self-test
go run ./scripts/release/distgen.go self-test
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
python3 -m unittest discover -s scripts -p test_ci_changes.py -v
python3 -m unittest discover -s scripts -p test_install_sh.py -v
npm run docs:check
```

### 7.4 发版后端到端验收清单

正式发版完成后，按以下清单抽检各目标平台：

1. **GitHub Release**：确认 22 个归档/包文件（含 `xops-*`、供旧版迁移使用的 `xops-migrate-*` 归档与 6 个 Linux 原生包）、`checksums.txt` 与 SLSA Build Provenance 证明齐全，且无 `xopsvet` 残留。
2. **Homebrew（macOS / Linux）**：`brew install wentf9/tap/xops` -> `xops version --json` -> 执行 `xops upgrade` 确认拒绝原地覆盖并提示 `brew upgrade wentf9/tap/xops`。
3. **Windows（Scoop / 脚本）**：先添加 Bucket 再安装并验证 `xops` 与自升级护栏：
   ```powershell
   scoop bucket add wentf9 https://github.com/wentf9/scoop-bucket
   scoop install xops
   ```
   确认 `xops version --json` 正常且 `xops upgrade` 拒绝覆盖并提示 `scoop update xops`；另外验证 `install.ps1` 安装后 `xops upgrade --check` 与 `xops upgrade` 正常闭环。
4. **Linux 签名仓库（`https://wentf9.github.io/xops-packages/`）**：在 Debian/Ubuntu、Rocky/Fedora、Alpine 环境中分别按以下命令配置仓库并安装 `xops`，验证 GPG/RSA 验签通过、`xops version --json` 正常，且 `xops upgrade` 精准提示对应包管理器升级命令：
   - **Debian / Ubuntu（APT）**：
     ```bash
     sudo install -d -m 0755 /etc/apt/keyrings
     curl -fsSL https://wentf9.github.io/xops-packages/gpg.key | sudo gpg --yes --dearmor -o /etc/apt/keyrings/xops-archive-keyring.gpg
     sudo chmod 0644 /etc/apt/keyrings/xops-archive-keyring.gpg
     echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/xops-archive-keyring.gpg] https://wentf9.github.io/xops-packages/apt stable main" | sudo tee /etc/apt/sources.list.d/xops.list >/dev/null
     sudo apt-get update && sudo apt-get install -y xops
     ```
   - **Fedora / RHEL / Rocky / Alma / CentOS（DNF / YUM）**：
     ```bash
     sudo curl -fsSL https://wentf9.github.io/xops-packages/rpm/xops.repo -o /etc/yum.repos.d/xops.repo
     sudo dnf install -y xops
     ```
   - **Alpine Linux（APK）**：
     ```sh
     # 以 root（或按需前置 doas/sudo）执行
     wget -qO /etc/apk/keys/xops-release.rsa.pub https://wentf9.github.io/xops-packages/xops-release.rsa.pub
     grep -qxF 'https://wentf9.github.io/xops-packages/apk' /etc/apk/repositories || echo 'https://wentf9.github.io/xops-packages/apk' >> /etc/apk/repositories
     apk update && apk add xops
     ```
5. **Arch Linux（AUR）**：`yay -S xops-bin` -> 验证 `xops version --json` 正常、`xops upgrade` 拒绝覆盖并提示 `yay -S xops-bin`。
6. **一键脚本自升级闭环**：使用 `install.sh --version <旧版本>` 安装 -> 检查 `~/.xops/install-receipt.json` 权限为 `0600` -> `xops upgrade --check --json` -> `xops upgrade` -> 验证升级至最新稳定版且回执同步更新。
