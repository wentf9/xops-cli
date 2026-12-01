// Package apply 实现 XOps v2 独立迁移工具的两阶段原子落盘执行器与同源引擎级 Dry-Load 自检（ADR-018 / LayerMigrate）：
//   - 阶段 0（写盘前预检）：校验迁移规划零阻断项、校验旧资产与目标路径物理隔离（零修改旧资产）、
//     预检 MCP TransferRoot/ArtifactRoot 与目标 vault.key / mcp.auth.token_file 沙箱互斥、
//     在内存中以同源解码器预检即将落盘的 config.yaml（全图拓扑、ProxyJump DAG、Guardrail Glob、ValidateSecretStores 与已有私钥权限），
//     并在默认 Overwrite=false 时经 ScopedRootFS Lstat 拦截已存在的 config.yaml / vault/ / vault.key；
//   - 阶段 1（凭据仓初始化与迁移）：Overwrite=true 时先对既有独立离线 vault/ 与 vault.key 执行零明文入内存的同目录原子 Rename 暂存，
//     随后为目标 offline_aead 仓完成初始化（key_file 模式独立生成 32B 随机 vault.key 且 0o700 目录 + 0o600 独占落盘并立即 clear 局部缓冲，
//     绝不复用旧 credentials.key；passphrase 模式即便空仓亦强制 Init），逐条迁移旧离线库（无锁只读快照）、三平台旧钥匙串
//     （macOS 同槽位只读核验零覆盖、跨槽位复制保留旧条目，两路径均精确识别 -25293/-25308 CDHash ACL 拒绝并输出诊断指引）
//     及显式授权的旧 pass/helper v1（Rehome），全部经目标 v2 SecretVault.PutAndVerify 完成常量时间回读校验；
//     任一失败立即中止、清零已打开 Vault 并回滚新建产物与暂存备份，绝不进入阶段 2；
//   - 阶段 2（原子提交与可选只读拷贝）：若 CopyKnownHosts=true 先校验源与目标 known_hosts（Lstat 拒绝符号链接），
//     在 Overwrite=true 时快照覆盖前 config.yaml 与 known_hosts，随后以 0o600 原子写出 config.yaml 与 known_hosts；
//   - 阶段 3（同源引擎级 Dry-Load 自检与失败回滚）：从磁盘回读刚写出的 config.yaml，复用 internal/host/store 同源解码器校验
//     全图拓扑、DAG 无环、别名唯一、57 项 OptionLayer、Guardrail Glob、MCP 沙箱互斥、私钥路径安全自检与 ValidateSecretStores，
//     并逐条在目标 v2 Vault 中核验凭据可读性（对 --keep-helpers-as-v2 保留的 external_helper 仅校配置与引用合法性，
//     跳过 v2 运行期探活并输出结构化升级诊断告警）；全部校验与句柄关闭均通过后清理暂存备份；
//     任一失败自动恢复覆盖前 config.yaml、known_hosts 与暂存的独立离线 vault/、vault.key（系统钥匙串写入或与 TargetDir 同路径的离线库不可自动回滚），
//     回滚故障经 KeyMigrateApplyRollbackFailed + errors.Join 如实暴露；
//   - 另提供 ApplyPlaybook 实现转换后 v2 Playbook 的防覆盖原子写出与 core/domain/playbook 判别式复验。
//
// 安全与架构边界：
//   - 严守 LayerMigrate 静态铁律：100% 0 SecretBox.Use、0 os/exec、0 裸 OS 文件 I/O、0 告警抑制指令、0 time.Sleep。
package apply

import (
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	// TargetConfigFileName 为 XOps v2 目标主配置文件名。
	TargetConfigFileName = "config.yaml"
	// KnownHostsFileName 为可选只读拷贝的 SSH 主机公钥信任文件名。
	KnownHostsFileName = "known_hosts"
	// DefaultVaultDirName 为目标 v2 offline_aead 离线库默认子目录名。
	DefaultVaultDirName = "vault"
	// DefaultVaultKeyFileName 为目标 v2 offline_aead(unlock: key_file) 默认 32B 密钥文件名。
	DefaultVaultKeyFileName = "vault.key"
	// DefaultLegacyVaultDirName 为旧版 encrypted-file 离线库省略 path 时的默认目录名。
	DefaultLegacyVaultDirName = "credentials"
	// VaultKeyBytes 为目标 v2 vault.key 的精确字节长度（32 字节 / 256 位）。
	VaultKeyBytes = offline.KeyFileBytes

	// DiagCodeExternalHelperProbeSkipped 标识 Dry-Load 对保留的 external_helper 凭据存储跳过运行期 v2 协议探活的结构化诊断码。
	DiagCodeExternalHelperProbeSkipped = "migrate.apply.external_helper_probe_skipped"
	// DiagCodePrivateKeyMissing 标识 Dry-Load 检测到非模板具体私钥文件路径在本地暂不存在的结构化告警诊断码。
	DiagCodePrivateKeyMissing = "migrate.apply.private_key_missing"

	// MaxConfigReadBytes 为 Dry-Load 回读 config.yaml 的有界读取字节上限（16 MiB）。
	MaxConfigReadBytes int64 = 16 << 20
	// MaxKnownHostsReadBytes 为只读拷贝 known_hosts 的有界读取字节上限（16 MiB）。
	MaxKnownHostsReadBytes int64 = 16 << 20
	// MaxPlaybookReadBytes 为复验写出 Playbook YAML 的有界读取字节上限（16 MiB）。
	MaxPlaybookReadBytes int64 = 16 << 20
)

// 本包导出的不可变错误哨兵，全部绑定根模块既有 internal/i18n KeyMigrateApply* 键（零 CoreKeys 变更）。
var (
	// ErrApplyFailed 表示迁移落盘因入参非法、路径隔离冲突或前置条件不满足而失败。
	ErrApplyFailed = i18n.Sentinel(i18n.KeyMigrateApplyFailed)
	// ErrTargetExists 表示目标路径已存在且未显式开启 Overwrite，拒绝覆写既有 v2 状态。
	ErrTargetExists = i18n.Sentinel(i18n.KeyMigrateApplyTargetExists)
	// ErrPhase1Failed 表示阶段 1 凭据仓初始化或凭据迁移失败，目标 config.yaml 未被写出。
	ErrPhase1Failed = i18n.Sentinel(i18n.KeyMigrateApplyPhase1Failed)
	// ErrVerifyMismatch 表示向目标 v2 凭据仓写入凭据后的常量时间回读校验不一致。
	ErrVerifyMismatch = i18n.Sentinel(i18n.KeyMigrateApplyVerifyMismatch)
	// ErrPhase2Failed 表示阶段 2 原子写出 config.yaml 或只读拷贝 known_hosts 失败。
	ErrPhase2Failed = i18n.Sentinel(i18n.KeyMigrateApplyPhase2Failed)
	// ErrDryLoadFailed 表示落盘后同源引擎级 Dry-Load 自检或 Playbook 领域复验失败。
	ErrDryLoadFailed = i18n.Sentinel(i18n.KeyMigrateApplyDryLoadFailed)
)
