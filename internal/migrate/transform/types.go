package transform

import (
	"context"
	"encoding"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

var (
	_ encoding.TextAppender    = IncompatCategoryInvalid
	_ encoding.TextMarshaler   = IncompatCategoryInvalid
	_ encoding.TextUnmarshaler = (*IncompatCategory)(nil)
	_ encoding.TextAppender    = SeverityInvalid
	_ encoding.TextMarshaler   = SeverityInvalid
	_ encoding.TextUnmarshaler = (*Severity)(nil)
	_ encoding.TextAppender    = RemapKindInvalid
	_ encoding.TextMarshaler   = RemapKindInvalid
	_ encoding.TextUnmarshaler = (*RemapKind)(nil)
	_ encoding.TextAppender    = SecretPurposeInvalid
	_ encoding.TextMarshaler   = SecretPurposeInvalid
	_ encoding.TextUnmarshaler = (*SecretPurpose)(nil)
)

// IncompatCategory 标识迁移转换过程中识别到的残余不兼容项与诊断分类（覆盖 ADR-018 §5.3 全 7 类不兼容项）；
// 零值 IncompatCategoryInvalid 严格失败关闭。
//
//xops:failclosed
type IncompatCategory string

const (
	// IncompatCategoryInvalid 表示未初始化或非法的诊断分类（失败关闭零值）。
	IncompatCategoryInvalid IncompatCategory = ""
	// IncompatGuardrailDisabled 表示旧配置声明 guardrail.disabled: true，v2 将强制收紧为启用。
	IncompatGuardrailDisabled IncompatCategory = "guardrail_disabled"
	// IncompatGuardrailFallback 表示旧配置声明 no_elicit_fallback: allow|downgrade，v2 将强制收紧为 fail-closed。
	IncompatGuardrailFallback IncompatCategory = "guardrail_fallback"
	// IncompatCanonicalizeOption 表示旧配置使用 v2 暂不支持的 5 项 canonicalize_* OpenSSH 选项。
	IncompatCanonicalizeOption IncompatCategory = "canonicalize_option"
	// IncompatLegacyStore 表示旧配置使用 type: pass 或 type: helper (v1) 外部凭据存储。
	IncompatLegacyStore IncompatCategory = "legacy_store"
	// IncompatMissingFingerprint 表示私钥身份含 passphrase_ref 但缺有效 key_fingerprint 且本地无法补算。
	IncompatMissingFingerprint IncompatCategory = "missing_fingerprint"
	// IncompatIdentifierRemap 表示旧资产 ID、别名、标签、存储名或凭据条目名不符合 v2 ASCII 规范需重映射。
	IncompatIdentifierRemap IncompatCategory = "identifier_remap"
	// IncompatPlaybookTemplate 表示旧 Playbook 非 StepTemplate 源内容字段包含 "{{" 模板语法。
	IncompatPlaybookTemplate IncompatCategory = "playbook_template"
	// IncompatPlaybookSudoCopy 表示旧 Playbook 的 copy/template 步骤显式或继承启用了 sudo: true。
	IncompatPlaybookSudoCopy IncompatCategory = "playbook_sudo_copy"
	// IncompatPlaybookHostsTarget 表示旧 Playbook targets.hosts 缺少配置上下文或未匹配任何托管节点。
	IncompatPlaybookHostsTarget IncompatCategory = "playbook_hosts_target"
	// IncompatIgnoredField 表示非阻断忽略项（cache_ttl、旧 mcp 细粒度内部超时、未知字段或不支持的 prompt_pattern）。
	IncompatIgnoredField IncompatCategory = "ignored_field"
	// IncompatInvalidReference 表示旧实体引用了未定义资产/存储，或字段取值无法无损表达为合法 v2 实体。
	IncompatInvalidReference IncompatCategory = "invalid_reference"
	// IncompatFingerprintDerived 表示成功通过手工指定、.pub 公钥或委派解密本地补算了私钥公钥指纹。
	IncompatFingerprintDerived IncompatCategory = "fingerprint_derived"
)

// IsValid 报告分类是否为已登记有效值（零值返回 false）。
func (c IncompatCategory) IsValid() bool {
	switch c {
	case IncompatGuardrailDisabled, IncompatGuardrailFallback, IncompatCanonicalizeOption,
		IncompatLegacyStore, IncompatMissingFingerprint, IncompatIdentifierRemap,
		IncompatPlaybookTemplate, IncompatPlaybookSudoCopy, IncompatPlaybookHostsTarget,
		IncompatIgnoredField, IncompatInvalidReference, IncompatFingerprintDerived:
		return true
	default:
		return false
	}
}

// IsZero 报告分类是否为无效零值。
func (c IncompatCategory) IsZero() bool { return !c.IsValid() }

// String 返回分类的规范小写文本，无效值返回 "invalid"。
func (c IncompatCategory) String() string { return xformutil.EnumString(c) }

// AppendText 实现 encoding.TextAppender，非法零值失败关闭。
func (c IncompatCategory) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, c, "incompat_category")
}

// MarshalText 实现 encoding.TextMarshaler，非法零值失败关闭。
func (c IncompatCategory) MarshalText() ([]byte, error) { return c.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler，非法值重置为零值并报错。
func (c *IncompatCategory) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(c, t, "incompat_category")
}

// Severity 标识单条迁移诊断条目的严重等级；零值 SeverityInvalid 失败关闭。
//
//xops:failclosed
type Severity string

const (
	SeverityInvalid  Severity = ""         // 未初始化的无效严重等级（失败关闭零值）
	SeverityBlocking Severity = "blocking" // 阻断迁移落盘的未决不兼容项（须经向导确认、显式参数放行或人工修复）
	SeverityWarning  Severity = "warning"  // 非阻断告警（已忽略字段或已同意的收紧/重映射）
	SeverityInfo     Severity = "info"     // 纯信息提示（本地补算指纹或显式覆盖重映射）
)

// IsValid 报告严重等级是否有效（零值返回 false）。
func (s Severity) IsValid() bool {
	return s == SeverityBlocking || s == SeverityWarning || s == SeverityInfo
}

// IsZero 报告严重等级是否为无效零值。
func (s Severity) IsZero() bool { return !s.IsValid() }

// String 返回严重等级规范小写文本，无效值返回 "invalid"。
func (s Severity) String() string { return xformutil.EnumString(s) }

// AppendText 实现 encoding.TextAppender，非法零值失败关闭。
func (s Severity) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, s, "severity")
}

// MarshalText 实现 encoding.TextMarshaler，非法零值失败关闭。
func (s Severity) MarshalText() ([]byte, error) { return s.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler，非法值重置为零值并报错。
func (s *Severity) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(s, t, "severity")
}

// RemapKind 标识被确定性重映射的旧标识符所属实体类别；零值 RemapKindInvalid 失败关闭。
//
//xops:failclosed
type RemapKind string

const (
	RemapKindInvalid    RemapKind = ""            // 未初始化的重映射实体类别（失败关闭零值）
	RemapKindHost       RemapKind = "host"        // 主机 ID 重映射
	RemapKindHostAlias  RemapKind = "host_alias"  // 主机别名重映射
	RemapKindIdentity   RemapKind = "identity"    // 认证身份 ID 重映射
	RemapKindNode       RemapKind = "node"        // 托管节点 ID 重映射
	RemapKindNodeAlias  RemapKind = "node_alias"  // 托管节点别名重映射
	RemapKindTag        RemapKind = "tag"         // 节点标签重映射
	RemapKindStore      RemapKind = "store"       // 凭据库存储名重映射
	RemapKindSecretItem RemapKind = "secret_item" // 凭据库条目名重映射
	RemapKindRuleName   RemapKind = "rule_name"   // keyboard-interactive 质询规则名重映射
)

// IsValid 报告重映射实体类别是否有效。
func (k RemapKind) IsValid() bool {
	switch k {
	case RemapKindHost, RemapKindHostAlias, RemapKindIdentity, RemapKindNode, RemapKindNodeAlias,
		RemapKindTag, RemapKindStore, RemapKindSecretItem, RemapKindRuleName:
		return true
	default:
		return false
	}
}

// IsZero 报告重映射实体类别是否为无效零值。
func (k RemapKind) IsZero() bool { return !k.IsValid() }

// String 返回重映射实体类别规范小写文本，无效值返回 "invalid"。
func (k RemapKind) String() string { return xformutil.EnumString(k) }

// AppendText 实现 encoding.TextAppender，非法零值失败关闭。
func (k RemapKind) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, k, "remap_kind")
}

// MarshalText 实现 encoding.TextMarshaler，非法零值失败关闭。
func (k RemapKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler，非法值重置为零值并报错。
func (k *RemapKind) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(k, t, "remap_kind")
}

// SecretPurpose 标识待迁移凭据在 XOps 配置中的语义用途；零值 SecretPurposeInvalid 失败关闭。
//
//xops:failclosed
type SecretPurpose string

const (
	SecretPurposeInvalid         SecretPurpose = ""                   // 未初始化的凭据用途（失败关闭零值）
	SecretPurposeLoginPassword   SecretPurpose = "login_password"     // SSH 登录密码凭据
	SecretPurposeKeyPassphrase   SecretPurpose = "key_passphrase"     // SSH 私钥解密口令凭据
	SecretPurposeTOTP            SecretPurpose = "totp_secret"        // TOTP 二次验证种子凭据
	SecretPurposeChallengeSecret SecretPurpose = "challenge_secret"   // keyboard-interactive 静态质询应答凭据
	SecretPurposeNodePrivilege   SecretPurpose = "privilege_password" // 节点 sudo/su 提权密码凭据
	SecretPurposeMCPToken        SecretPurpose = "mcp_token"          // MCP Bearer 认证令牌凭据
)

// IsValid 报告凭据用途是否有效。
func (p SecretPurpose) IsValid() bool {
	switch p {
	case SecretPurposeLoginPassword, SecretPurposeKeyPassphrase, SecretPurposeTOTP,
		SecretPurposeChallengeSecret, SecretPurposeNodePrivilege, SecretPurposeMCPToken:
		return true
	default:
		return false
	}
}

// IsZero 报告凭据用途是否为无效零值。
func (p SecretPurpose) IsZero() bool { return !p.IsValid() }

// String 返回凭据用途规范小写文本，无效值返回 "invalid"。
func (p SecretPurpose) String() string { return xformutil.EnumString(p) }

// AppendText 实现 encoding.TextAppender，非法零值失败关闭。
func (p SecretPurpose) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, p, "secret_purpose")
}

// MarshalText 实现 encoding.TextMarshaler，非法零值失败关闭。
func (p SecretPurpose) MarshalText() ([]byte, error) { return p.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler，非法值重置为零值并报错。
func (p *SecretPurpose) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(p, t, "secret_purpose")
}

// ConfigTransformOptions 控制旧版 xops_config.yaml 纯函数转换的目标路径、放行策略、分项同意与只读回调。
type ConfigTransformOptions struct {
	// TargetDir 指定目标 v2 状态目录（如 <targetDir>），用于将相对 mcp.transfer_root 等目录规范化，消除相对 CWD 歧义。
	TargetDir string
	// TargetVaultKeyPath 指定 v2 offline_aead (unlock: key_file) 的新目标密钥文件路径（如 <targetDir>/vault.key），
	// 严禁复用旧版 credentials.key。
	TargetVaultKeyPath string
	// TargetOfflineVaultDir 指定 v2 offline_aead 离线库目标目录（如 <targetDir>/vault）。
	TargetOfflineVaultDir string
	// AllowLossy 为非交互/CI 放行开关：放行安全收紧、canonicalize_* 忽略、标识符重映射与无法补算指纹时剥离 passphrase_ref。
	// 注意：不放行 pass/helper v1 存储（须显式指定 RehomeLegacyStoresTarget 或 KeepHelpersAsV2）。
	AllowLossy bool
	// AcceptGuardrailTighten 分项同意将 guardrail.disabled/no_elicit_fallback 收紧为 fail-closed。
	AcceptGuardrailTighten bool
	// IgnoreCanonicalize 分项同意忽略 v2 暂不支持的 5 项 canonicalize_* OpenSSH 选项。
	IgnoreCanonicalize bool
	// AcceptIDRemap 分项同意将非法或冲突的旧标识符确定性重映射为合规 ASCII 标识。
	AcceptIDRemap bool
	// StripUnresolvedPassphraseRef 分项同意在无法补算 key_fingerprint 时剥离 passphrase_ref 并保留 key_path。
	StripUnresolvedPassphraseRef bool
	// RehomeLegacyStoresTarget 指定旧 pass/helper 存储凭据重入库的目标 v2 存储名；可与 KeepHelpersAsV2 组合使用（pass 重入库，helper 保留为 v2）。
	RehomeLegacyStoresTarget string
	// KeepHelpersAsV2 将旧 helper v1 存储转换为 v2 external_helper 声明；可与 RehomeLegacyStoresTarget 组合使用。
	KeepHelpersAsV2 bool
	// IDOverrides 允许显式覆盖特定旧标识符的目标 v2 名称。
	// 优先匹配 "<kind>:<owner>/<old>" 或 "<kind>:<old>"（如 "host:旧主机"、"host_alias:h2/shared"、"secret_item:my/store/item"），其次回退匹配 "<old>"。
	IDOverrides map[string]string
	// ManualFingerprints 允许按旧或新 IdentityID 手工指定缺失的 SSH 公钥指纹（满足 INV-F1）。
	ManualFingerprints map[string]inventory.KeyFingerprint
	// SourcePathResolver 为可选纯只读路径锚定回调（零写副作用），将相对旧配置目录（SourceDir）的非模板
	// Identity.key_path 与 mcp.token_file 锚定为规范绝对路径，确保跨目录迁移后 xops doctor/mcp 可直接定位。
	SourcePathResolver func(rawPath string) (string, error)
	// PubKeyReader 为可选只读回调（零写副作用），按 key_path 读取对应 "<key_path>.pub" 公钥内容。
	PubKeyReader func(ctx context.Context, keyPath string) ([]byte, error)
	// EncryptedKeyFingerprintResolver 为可选只读回调（零写副作用），由调用方结合
	// legacyvault.DeriveEncryptedPrivateKeyFingerprint 在内存解密私钥推导公钥指纹。
	EncryptedKeyFingerprintResolver func(ctx context.Context, identityID, keyPath string, passphraseRef legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error)
}

// PlaybookTransformOptions 控制旧版 Playbook 纯函数转换的配置上下文、ID 联动映射与静态变量展开开关。
type PlaybookTransformOptions struct {
	// SourceName 为旧 Playbook 文件路径或名称，在 legacy.Name 为空时用于派生确定性 PlaybookID 与名称。
	SourceName string
	// HostToNodeIDs 为旧 Host 名称/别名/地址 -> 新 v2 NodeID 列表映射表（源自 ConfigMigrationPlan.HostToNodeIDs）；
	// nil 表示未提供配置上下文（--config 未指定）。
	HostToNodeIDs map[string][]string
	// NodeIDRemaps 为可选旧 NodeID/别名 -> 新 v2 NodeID 映射表，用于联动更新 targets.nodes。
	NodeIDRemaps map[string]string
	// TagRemaps 为可选旧 Tag -> 新 v2 Tag 映射表，用于联动更新 targets.tags。
	TagRemaps map[string]string
	// ExpandPlaybookVars 显式允许将非 StepTemplate 字段中纯静态的 "{{ .VarName }}" 替换为 legacy.Vars 对应值；
	// 默认 false（fail-closed）；任何无法静态求值的表达式（函数/管道/未定义变量）即使设为 true 仍保持 Blocking。
	ExpandPlaybookVars bool
}

// IDRemapRecord 记录单条从旧标识符到 v2 规范 ASCII 标识符的确定性重映射条目。
type IDRemapRecord struct {
	Kind     RemapKind `json:"kind"`
	OldValue string    `json:"old_value"`
	NewValue string    `json:"new_value"`
}

// SecretMigrationTask 描述 apply 阶段 1 需要迁移或核验的单条凭据条目（去重有序）。
type SecretMigrationTask struct {
	LegacyStore     string                       `json:"legacy_store"`
	LegacyItem      string                       `json:"legacy_item"`
	LegacyStoreType legacyschema.LegacyStoreType `json:"legacy_store_type"`
	TargetStore     string                       `json:"target_store"`
	TargetItem      string                       `json:"target_item"`
	TargetStoreKind string                       `json:"target_store_kind"`
	Purpose         SecretPurpose                `json:"purpose"`
	OwnerPath       string                       `json:"owner_path"`
}

// ConfigMigrationPlan 封装旧版配置转换产出的 v2 文档、凭据迁移清单、重映射表、主机-节点索引与结构化报告。
type ConfigMigrationPlan struct {
	Document         yamlcodec.ConfigDocument `json:"-"`
	SecretMigrations []SecretMigrationTask    `json:"secret_migrations,omitzero"`
	Remaps           []IDRemapRecord          `json:"remaps,omitzero"`
	HostToNodeIDs    map[string][]string      `json:"host_to_node_ids,omitzero"`
	NodeIDRemaps     map[string]string        `json:"node_id_remaps,omitzero"`
	TagRemaps        map[string]string        `json:"tag_remaps,omitzero"`
	Report           MigrationReport          `json:"report"`
}

// EncodeConfigYAML 将规划中的 v2 ConfigDocument 编码为规范 2 空格缩进 YAML（经 yamlcodec 全量顶层校验）。
func (p ConfigMigrationPlan) EncodeConfigYAML() ([]byte, error) {
	return yamlcodec.EncodeConfigDocumentYAML(p.Document)
}

// PlaybookMigrationPlan 封装旧版 Playbook 转换产出的 v2 Playbook AST、重映射记录与静态防损扫描报告。
type PlaybookMigrationPlan struct {
	Playbook algebraic.Option[playbook.Playbook] `json:"-"`
	Remaps   []IDRemapRecord                     `json:"remaps,omitzero"`
	Report   MigrationReport                     `json:"report"`
	yamlDoc  xformutil.PlaybookV2YAML
	hasDoc   bool
}

// EncodePlaybookYAML 将已转换且无阻断错误的 v2 Playbook 编码为严格兼容 cmdops.DecodePlaybookDocument 的 YAML 字节流。
func (p PlaybookMigrationPlan) EncodePlaybookYAML() ([]byte, error) {
	if pb, ok := p.Playbook.Get(); ok {
		return xformutil.EncodePlaybookV2YAML(xformutil.BuildPlaybookV2YAMLFromAST(pb))
	}
	if p.Report.HasBlocking() {
		return nil, p.Report.BlockingError()
	}
	if !p.hasDoc {
		return nil, i18n.E(i18n.KeyMigrateTransformFailed)
	}
	return xformutil.EncodePlaybookV2YAML(p.yamlDoc)
}
