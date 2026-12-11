# `internal/migrate/testdata/` 旧版基线脱敏静态测试样本集

> **安全声明**：本目录下全部配置、密钥文件、离线加密库容器、私钥与口令均为 **100% 离线合成测试向量**，不包含任何真实生产主机、用户身份或真实机密。

## 样本目录清单

1. **`schema_v1_reject/`**
   - 省略 `schema_version` 的旧版 Schema v1 `xops_config.yaml` + 合成 `secret.key` + 合成 `xops_passwords.json`；
   - 用于验证 `xops-migrate plan/apply` 的 Fail-Closed 拒载与中英双语升级引导（`ErrLegacySchemaV1Unsupported`）。

2. **`offline_vault_dual/`**
   - `keyfile_case/`：真实 `feat/openssh-compatibility` 冻结 v1 二进制离线库（`CURRENT` `XOPSCURR` + `revisions/1/vault.meta` `XOPSMETA` `WrapKeyFile=2` + `commit/{state,target-*.manifest}` `XOPSMANF` + `items/<sha256(itemID)>.enc` `XOPSITEM`）+ 合成 32 字节 `credentials.key` + `known_hosts` + `xops_config.yaml`，包含有效条目与已过期（`2020-01-01T00:00:00Z`）条目；
   - `prompt_case/`：真实 `WrapPassword=1`（Argon2id 64 MiB / t=3 / p=1 + AES-256-GCM）旧离线库 + `xops_config.yaml`，固定合成测试口令为 `xops-test-legacy-passphrase`，同样包含有效条目与已过期条目。

3. **`complex_schema_v2/`**
   - 全边界旧 Schema v2 `xops_config.yaml` + 合成 Ed25519 密钥对（`keys/id_with_pub` + `.pub`）+ 无 `.pub` 加密 Ed25519 私钥（`keys/id_enc_nopub`，测试口令 `xops-test-key-passphrase` 存于内置离线库）+ 配套离线库；
   - 覆盖 `Host.alias` 多值、无 `login_password_ref` 的 `password` 身份、缺 `key_fingerprint` 的 `passphrase_ref` 三分支（`.pub` 补算 / 加密私钥补算 / 缺失阻断）、`auth_type: auto`/`otp`/`keyboard-interactive`、全 6 态 `sudo_mode` + 顶层/节点 `password_prompt_pattern`、全 57 项 `ssh_options`（52 支持 + 5 `canonicalize_*`）、Glob `blocked_patterns`、`guardrail.disabled: true`、`no_elicit_fallback: allow`、`type: pass`、`type: helper` v1、`mcp:`、`cache_ttl` 与非合规旧标识符。

4. **`legacy_playbooks/`**
   - `deploy_with_vars.yaml`：含 `targets.hosts`、`settings.{concurrency, sudo, on_error: stop, timeout, execution}`、`step.{ignore_error, retries, retry_delay}` 及非 `template` 步骤 `{{ .Var }}` 模板语法；
   - `sudo_copy_blocked.yaml`：含 `settings.{sudo: true, on_error: abort_all}` 与 `copy`/`template` 提权阻断样本；
   - `clean_v1.yaml`：合法旧 `version: 1` Playbook（`on_error: abort_all`、`fish` 方言、`retries`/`retry_delay`/`ignore_error`），零阻断直转 v2 并通过 `playbook` AST 校验。
