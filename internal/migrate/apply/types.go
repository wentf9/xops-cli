package apply

import (
	"context"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

// PassphraseUseFunc 定义借用口令 *secret.SecretBox 的同步消费闭包类型（严禁逃逸或缓存句柄）。
//
//xops:syncclosure
//xops:borrowed
type PassphraseUseFunc func(box *secret.SecretBox) error

// PassphraseProvider 定义惰性借出旧离线库或目标离线库主口令的同步作用域回调类型：
// 仅在旧库 WrapPassword 或目标库 unlock: passphrase 真实需要解锁/初始化时触发，零常驻明文。
//
//xops:syncclosure
type PassphraseProvider func(ctx context.Context, storeName string, use PassphraseUseFunc) error

// TargetVaultOpenRequest 描述打开目标 v2 凭据后端所需的显式依赖与上下文。
type TargetVaultOpenRequest struct {
	StoreName string
	Store     yamlcodec.VaultStoreDTO
	TargetDir pathalg.LocalDir
	HomeDir   pathalg.LocalDir
	ScopedFS  ports.ScopedRootFS
	Entropy   ports.Entropy
	Clock     ports.Clock
	Env       ports.EnvPort
	Process   ports.ProcessPort
	// ForWrite 为 true 表示阶段 1 建库与写入迁移路径（忽略 DTO 中的 ReadOnly 以完成初次迁入）；
	// 为 false 表示阶段 3 Dry-Load 只读自检路径。
	ForWrite bool
}

// TargetVaultHandle 封装已打开的目标 v2 凭据后端句柄及可选生命周期控制与清理回调。
type TargetVaultHandle struct {
	Vault   ports.SecretVault
	Control ports.VaultControlPort
	Close   func() error
}

// TargetVaultOpener 按目标 v2 VaultStoreDTO 打开对应后端适配器（offline_aead / os_keychain / external_helper / none）；
// 为 nil 时由 Apply 自动使用生产默认装配器（真实 offline.Vault / 平台 OS Keychain / helper.HelperVault）。
type TargetVaultOpener func(ctx context.Context, req TargetVaultOpenRequest) (TargetVaultHandle, error)

// ApplyDiagnostic 记录两阶段原子迁移与 Dry-Load 自检期间产出的结构化非敏感诊断条目（零明文）。
type ApplyDiagnostic struct {
	Phase    string          `json:"phase"`
	Code     string          `json:"code"`
	Store    string          `json:"store,omitzero"`
	Item     string          `json:"item,omitzero"`
	OSStatus int32           `json:"os_status,omitzero"`
	Message  domi18n.Message `json:"message"`
}

// ApplyRequest 封装两阶段原子迁移与落盘后 Dry-Load 自检的显式入参。
// 严格遵守 secretbox/typeban 约束：结构体内绝不持有 *secret.SecretBox，所有口令均经同步作用域回调惰性借出。
type ApplyRequest struct {
	// Plan 为经 transform.TransformConfig 生成的配置迁移规划（入口强校验 !Plan.Report.HasBlocking()）。
	Plan transform.ConfigMigrationPlan
	// LegacyConfig 为旧版 xops_config.yaml 只读解码快照（用于定位旧离线库目录/密钥文件及 pass/helper 参数）。
	LegacyConfig legacyschema.LegacyConfig
	// SourceDir 为旧版配置文件所在目录（全程 100% 只读，零写入、零 .lock）。
	SourceDir pathalg.LocalDir
	// TargetDir 为目标 XOps v2 状态目录（如 ~/.xops）。
	TargetDir pathalg.LocalDir
	// HomeDir 可选：用于展开旧配置或目标配置中的 "~/" 路径；为空时在 Env 非 nil 情况下自动查询本机主目录。
	HomeDir pathalg.LocalDir
	// ScopedFS 为必填沙箱文件系统端口（全部文件读写经 ScopedRootFS / core/osfs 完成）。
	ScopedFS ports.ScopedRootFS
	// Entropy 可选密码学熵源（用于生成全新 32B vault.key 与目标离线库加密）；为空时回退 sys.NewCryptoEntropy()。
	Entropy ports.Entropy
	// Clock 可选确定性时钟端口（用于旧离线库/helper 过期判定与目标库 idle TTL）；为空时回退 sys.NewSystemClock()。
	Clock ports.Clock
	// Env 可选只读环境变量端口（用于 Linux secretservice D-Bus 探测与主目录解析）。
	Env ports.EnvPort
	// Process 可选子进程执行端口（仅在显式授权 Rehome 旧 pass/helper v1 时使用；保留 external_helper 时 Dry-Load 仅校配置不触发运行期探活）。
	Process ports.ProcessPort
	// Overwrite 控制是否允许覆盖目标目录已存在的 config.yaml、vault/ 与 vault.key；默认 false（遇已存在即返 ErrTargetExists）。
	Overwrite bool
	// IncludeExpired 透传至 legacyvault.ReadOfflineSnapshot 与 ReadLegacyHelperV1Secret，控制是否迁移已过期条目。
	IncludeExpired bool
	// CopyKnownHosts 为 true 时，若 SourceDir 存在常规文件 known_hosts（Lstat 拒软链），只读拷贝并 0o600 原子写入 TargetDir。
	CopyKnownHosts bool

	// LegacyKeychainReader 可选旧系统钥匙串只读适配器；为 nil 时按运行平台构造原生适配器。
	LegacyKeychainReader legacyvault.LegacyKeychainReader
	// MacOSProber 可选 macOS 同槽位只读探针；非 nil 时强制触发 macOS 同槽位只读核验分支（便于跨平台单测仿真 -25293/-25308）。
	MacOSProber legacyvault.MacOSLegacySlotProber
	// TargetVaultOpener 可选目标 v2 凭据仓打开钩子；为 nil 时默认装配真实 v2 适配器。
	TargetVaultOpener TargetVaultOpener
	// LegacyPassphraseProvider 惰性借出旧离线库 WrapPassword 模式主口令的同步作用域回调。
	LegacyPassphraseProvider PassphraseProvider
	// TargetPassphraseProvider 惰性借出目标 v2 offline_aead(unlock: passphrase) 主口令的同步作用域回调。
	TargetPassphraseProvider PassphraseProvider
	// OnProgress 可选阶段进度回调（phase 取值 "phase1" / "phase2" / "dry_load"），供 wizard 渲染。
	OnProgress func(phase string, detail string)
}

// ApplyResult 汇总两阶段原子迁移与同源引擎级 Dry-Load 自检的结构化结果（支持确定性 JSON/v2 编码）。
type ApplyResult struct {
	ConfigPath              string                          `json:"config_path"`
	VaultKeyPath            string                          `json:"vault_key_path,omitzero"`
	VaultKeyPaths           []string                        `json:"vault_key_paths,omitzero"`
	KnownHostsCopied        bool                            `json:"known_hosts_copied"`
	MigratedSecrets         int                             `json:"migrated_secrets"`
	VerifiedSameSlotSecrets int                             `json:"verified_same_slot_secrets"`
	SkippedExpired          []legacyvault.LegacySkippedItem `json:"skipped_expired,omitzero"`
	Diagnostics             []ApplyDiagnostic               `json:"diagnostics,omitzero"`
	DryLoadPassed           bool                            `json:"dry_load_passed"`
	DryLoadNodes            int                             `json:"dry_load_nodes"`
	DryLoadSecretsChecked   int                             `json:"dry_load_secrets_checked"`
}

// PlaybookApplyRequest 封装转换后 v2 Playbook 原子写盘与领域 AST 复验的显式入参。
type PlaybookApplyRequest struct {
	Plan       transform.PlaybookMigrationPlan
	OutputDir  pathalg.LocalDir
	OutputFile pathalg.LocalRootedDest
	ScopedFS   ports.ScopedRootFS
	Overwrite  bool
}

// PlaybookApplyResult 汇总 v2 Playbook 原子写出与 core/domain/playbook 解码复验结果。
type PlaybookApplyResult struct {
	OutputPath string `json:"output_path"`
	PlaybookID string `json:"playbook_id"`
	StepCount  int    `json:"step_count"`
	Verified   bool   `json:"verified"`
}

func notifyProgress(fn func(phase string, detail string), phase, detail string) {
	if fn != nil {
		fn(phase, detail)
	}
}

func isOfflineStoreKind(kind string) bool {
	return strings.EqualFold(strings.TrimSpace(kind), "offline_aead")
}

func isKeyFileUnlock(unlock string) bool {
	return strings.EqualFold(strings.TrimSpace(unlock), "key_file")
}

func optionalDurationStd(d *algebraic.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return d.Std()
}

func phase1StoreErr(storeName, itemName string, cause error) error {
	return i18n.WrapS(ErrPhase1Failed, cause, i18n.KeyMigrateApplyPhase1Failed, i18n.BoundStr("store", storeName), i18n.BoundStr("item", itemName))
}

func phase1KeyFileErr(storeName, keyPath string, cause error) error {
	return phase1StoreErr(storeName, DefaultVaultKeyFileName, i18n.Wrap(cause, i18n.KeyMigrateApplyKeyFileGenFailed, i18n.BoundStr("path", keyPath)))
}
