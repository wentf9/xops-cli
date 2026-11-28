package legacyschema

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

// LegacyStoreType 表示旧版 Schema v2 支持的 5 种凭据存储后端类型
// （核验自 feat/openssh-compatibility:pkg/config/schema_v2.go）。
//
//xops:failclosed
type LegacyStoreType string

const (
	// StoreTypeInvalid 表示未设置或非法的旧版存储类型（失败关闭零值）。
	StoreTypeInvalid LegacyStoreType = ""
	// StoreTypeEncryptedFile 表示旧版多文件版本化离线加密库（encrypted-file）。
	StoreTypeEncryptedFile LegacyStoreType = "encrypted-file"
	// StoreTypeSystem 表示旧版操作系统钥匙串后端（system）。
	StoreTypeSystem LegacyStoreType = "system"
	// StoreTypePass 表示旧版 password-store 后端（pass）。
	StoreTypePass LegacyStoreType = "pass"
	// StoreTypeHelper 表示旧版协议 v1 外部凭据助手后端（helper）。
	StoreTypeHelper LegacyStoreType = "helper"
	// StoreTypeNone 表示旧版禁用持久化存储后端（none）。
	StoreTypeNone LegacyStoreType = "none"
)

// IsValid 报告旧版存储类型是否为 5 种受支持枚举值之一（零值空串返回 false）。
func (t LegacyStoreType) IsValid() bool {
	switch t {
	case StoreTypeEncryptedFile, StoreTypeSystem, StoreTypePass, StoreTypeHelper, StoreTypeNone:
		return true
	default:
		return false
	}
}

// LegacyUnlockMode 表示旧版 encrypted-file 离线库的解锁模式（prompt 或 key-file）。
//
//xops:failclosed
type LegacyUnlockMode string

const (
	// UnlockModeInvalid 表示未设置或非法的旧版解锁模式（失败关闭零值）。
	UnlockModeInvalid LegacyUnlockMode = ""
	// UnlockModePrompt 表示主口令交互解锁（Argon2id）。
	UnlockModePrompt LegacyUnlockMode = "prompt"
	// UnlockModeKeyFile 表示外部密钥文件无头解锁（HKDF-SHA256）。
	UnlockModeKeyFile LegacyUnlockMode = "key-file"
)

// IsValid 报告旧版离线库解锁模式是否有效（零值空串返回 false）。
func (m LegacyUnlockMode) IsValid() bool {
	return m == UnlockModePrompt || m == UnlockModeKeyFile
}

// LegacyAuthType 表示旧版 Identity 的 6 种认证类型
// （核验自 feat/openssh-compatibility:pkg/models/types.go）。
//
//xops:failclosed
type LegacyAuthType string

const (
	// AuthTypeInvalid 表示未设置或非法的旧版认证类型（失败关闭零值）。
	AuthTypeInvalid LegacyAuthType = ""
	// AuthTypeKey 表示 SSH 私钥认证（key）。
	AuthTypeKey LegacyAuthType = "key"
	// AuthTypePassword 表示口令认证（password，允许省略 login_password_ref）。
	AuthTypePassword LegacyAuthType = "password"
	// AuthTypeAgent 表示 SSH Agent 代理认证（agent）。
	AuthTypeAgent LegacyAuthType = "agent"
	// AuthTypeAuto 表示旧版自动多方式组合认证（auto）。
	AuthTypeAuto LegacyAuthType = "auto"
	// AuthTypeOTP 表示旧版独立 OTP 认证（otp）。
	AuthTypeOTP LegacyAuthType = "otp"
	// AuthTypeKeyboardInteractive 表示旧版自定义挑战-应答认证（keyboard-interactive）。
	AuthTypeKeyboardInteractive LegacyAuthType = "keyboard-interactive"
)

// IsValid 报告旧版认证类型是否有效（零值空串返回 false）。
func (a LegacyAuthType) IsValid() bool {
	switch a {
	case AuthTypeKey, AuthTypePassword, AuthTypeAgent, AuthTypeAuto, AuthTypeOTP, AuthTypeKeyboardInteractive:
		return true
	default:
		return false
	}
}

// LegacyChallengeSource 表示旧版 keyboard-interactive 规则的应答来源。
//
//xops:failclosed
type LegacyChallengeSource string

const (
	// ChallengeSourceInvalid 表示未设置或非法的旧版挑战应答来源（失败关闭零值）。
	ChallengeSourceInvalid LegacyChallengeSource = ""
	// ChallengeSourceOTP 使用身份配置的 OTP 来源应答。
	ChallengeSourceOTP LegacyChallengeSource = "otp"
	// ChallengeSourceLoginPassword 使用登录密码应答。
	ChallengeSourceLoginPassword LegacyChallengeSource = "login_password"
	// ChallengeSourceSecret 使用 secret_ref 指向的静态凭据应答。
	ChallengeSourceSecret LegacyChallengeSource = "secret"
	// ChallengeSourceCommand 执行外部命令获取应答。
	ChallengeSourceCommand LegacyChallengeSource = "command"
)

// IsValid 报告旧版挑战应答来源是否有效（零值空串返回 false）。
func (s LegacyChallengeSource) IsValid() bool {
	switch s {
	case ChallengeSourceOTP, ChallengeSourceLoginPassword, ChallengeSourceSecret, ChallengeSourceCommand:
		return true
	default:
		return false
	}
}

// LegacySudoMode 表示旧版 Node 的 6 态提权模式
// （核验自 feat/openssh-compatibility:pkg/models/types.go）。
//
//xops:failclosed
type LegacySudoMode string

const (
	// SudoModeInvalid 表示未设置或非法的旧版提权模式（失败关闭零值）。
	SudoModeInvalid LegacySudoMode = ""
	// SudoModeNone 表示不提权。
	SudoModeNone LegacySudoMode = "none"
	// SudoModeSudo 表示交互/密码 sudo 提权。
	SudoModeSudo LegacySudoMode = "sudo"
	// SudoModeSudoer 表示免密非交互 sudoer 提权。
	SudoModeSudoer LegacySudoMode = "sudoer"
	// SudoModeSu 表示 su 切换提权。
	SudoModeSu LegacySudoMode = "su"
	// SudoModeRoot 表示已为 root 身份，无需额外提权。
	SudoModeRoot LegacySudoMode = "root"
	// SudoModeAuto 表示运行期自动探测提权方式。
	SudoModeAuto LegacySudoMode = "auto"
)

// IsValid 报告旧版提权模式是否为 6 态之一（零值空串返回 false）。
func (m LegacySudoMode) IsValid() bool {
	switch m {
	case SudoModeNone, SudoModeSudo, SudoModeSudoer, SudoModeSu, SudoModeRoot, SudoModeAuto:
		return true
	default:
		return false
	}
}

// UnknownField 记录解码旧版 YAML 时遇到的非明文未知字段，防止迁移阶段静默丢弃数据。
type UnknownField struct {
	Section string
	Field   string
	Line    int
}

// LegacySecretRef 表示旧版 Schema v2 凭据引用（store_id / item_id），保留原始未规范化标识。
type LegacySecretRef struct {
	StoreID string
	ItemID  string
}

// IsEmpty 报告引用两端是否均为空。
func (r LegacySecretRef) IsEmpty() bool {
	return r.StoreID == "" && r.ItemID == ""
}

// IsComplete 报告引用两端是否均非空。
func (r LegacySecretRef) IsComplete() bool {
	return r.StoreID != "" && r.ItemID != ""
}

// String 返回可读非敏感引用标识（store_id/item_id）；空引用返回空串。
func (r LegacySecretRef) String() string {
	if r.IsEmpty() {
		return ""
	}
	return r.StoreID + "/" + r.ItemID
}

// LegacyStoreConfig 表示旧版 Schema v2 单个凭据存储后端的只读配置快照。
// 所有时长字段统一使用 algebraic.Option[algebraic.Duration]（零裸 time.Duration）。
type LegacyStoreConfig struct {
	Type           LegacyStoreType
	Path           string
	Unlock         LegacyUnlockMode
	KeyFile        string
	UnlockIdleTTL  algebraic.Option[algebraic.Duration]
	PromptTimeout  algebraic.Option[algebraic.Duration]
	UnlockTimeout  algebraic.Option[algebraic.Duration]
	Timeout        algebraic.Option[algebraic.Duration]
	CacheTTL       algebraic.Option[algebraic.Duration]
	Prefix         string
	Command        string
	Args           []string
	NonInteractive bool
	ReadOnly       bool
}

// LegacyCredentialConfig 表示旧版顶层 credential 配置段。
type LegacyCredentialConfig struct {
	DefaultStore     string
	RememberPrompted string
	Stores           map[string]LegacyStoreConfig
}

// LegacyOTPConfig 表示旧版身份的显式 OTP 自动应答配置。
type LegacyOTPConfig struct {
	TOTPSecretRef *LegacySecretRef
	Command       string
	Args          []string
	Timeout       algebraic.Option[algebraic.Duration]
	PromptPattern string
}

// LegacyChallengeRule 表示旧版 keyboard-interactive 单条规则。
type LegacyChallengeRule struct {
	Name               string
	PromptPattern      string
	InstructionPattern string
	Source             LegacyChallengeSource
	SecretRef          *LegacySecretRef
	Command            string
	Args               []string
	Timeout            algebraic.Option[algebraic.Duration]
}

// LegacyKeyboardInteractiveConfig 表示旧版 keyboard-interactive 规则集。
type LegacyKeyboardInteractiveConfig struct {
	Rules []LegacyChallengeRule
}

// LegacyIdentity 表示旧版 Schema v2 认证身份条目，保留原始缺失的 login_password_ref 与 key_fingerprint。
type LegacyIdentity struct {
	User                string
	AuthType            LegacyAuthType
	KeyPath             string
	KeyFingerprint      string
	LoginPasswordRef    *LegacySecretRef
	PassphraseRef       *LegacySecretRef
	OTP                 *LegacyOTPConfig
	KeyboardInteractive *LegacyKeyboardInteractiveConfig
}

// LegacyHost 表示旧版主机条目，兼容单字符串或字符串数组形式的 alias。
type LegacyHost struct {
	Alias   []string
	Address string
	Port    uint16
	HasPort bool
}

// LegacyExecutionConfig 表示旧版命令执行环境配置（全局、节点、Playbook settings 或步骤级）。
type LegacyExecutionConfig struct {
	Interpreter   string
	LaunchDialect string
	Login         *bool
}

// LegacyNode 表示旧版节点条目，完整保留 6 态 sudo_mode、提示符正则、执行配置与 ssh_options。
type LegacyNode struct {
	Alias                 []string
	Tags                  []string
	HostRef               string
	IdentityRef           string
	ProxyJump             string
	SudoMode              LegacySudoMode
	PrivilegePasswordRef  *LegacySecretRef
	PasswordPromptPattern string
	Execution             *LegacyExecutionConfig
	SSHOptions            *LegacySSHOptions
}

// LegacyGuardrailNodeConfig 表示旧版护栏按节点通配符覆写项。
type LegacyGuardrailNodeConfig struct {
	ApprovalThreshold string
}

// LegacyGuardrailConfig 表示旧版 MCP 安全护栏配置段
// （核验自 feat/openssh-compatibility:core/mcp/policy/config.go）。
type LegacyGuardrailConfig struct {
	Disabled          bool
	AuditLog          string
	ApprovalThreshold string
	BlockedPatterns   []string
	ProtectedPaths    []string
	NodeOverrides     map[string]LegacyGuardrailNodeConfig
	NoElicitFallback  string
}

// LegacyMCPConfig 表示旧版顶层 mcp 配置段全部 25 项字段
// （核验自 feat/openssh-compatibility:pkg/config/mcp.go）。
type LegacyMCPConfig struct {
	Transport             string
	Listen                string
	PublicURL             string
	TokenFile             string
	TokenEnv              string
	StateDir              string
	AllowedHosts          []string
	AllowedOrigins        []string
	HeaderTimeout         string
	BodyTimeout           string
	StreamIdleTimeout     string
	ToolTimeout           string
	SessionTimeout        string
	ShutdownTimeout       string
	TransferStartWindow   string
	TransferRetention     string
	TransferTimeout       string
	CommitTimeout         string
	MaxSessions           *int
	MaxRequests           *int
	MaxFileBytes          *int64
	MaxActiveTransfers    *int
	MaxTransfersPerTarget *int
	MaxReadyTransfers     *int
	MaxTransferRecords    *int
}

// LegacySSHOptionValue 表示旧版 ssh_options 映射中单条已识别选项的规范键与原始取值。
type LegacySSHOptionValue struct {
	RawKey          string
	CanonicalKey    string
	Values          []string
	WasList         bool
	SupportedInV2   bool
	Canonicalize    bool
	TargetDirective bool
}

// LegacySSHOptions 表示旧版 ssh_options 映射的只读解码快照，按规范 snake_case 键索引。
type LegacySSHOptions struct {
	Entries map[string]LegacySSHOptionValue
}

// IsEmpty 报告当前 ssh_options 块是否为空。
func (o *LegacySSHOptions) IsEmpty() bool {
	return o == nil || len(o.Entries) == 0
}

// Get 按任意大小写/OpenSSH 名称/别名/snake_case 键检索已解码的选项值。
func (o *LegacySSHOptions) Get(key string) (LegacySSHOptionValue, bool) {
	if o == nil || len(o.Entries) == 0 {
		return LegacySSHOptionValue{}, false
	}
	spec, ok := LookupLegacySSHOption(key)
	if !ok {
		return LegacySSHOptionValue{}, false
	}
	val, found := o.Entries[spec.CanonicalKey]
	return val, found
}

// Keys 按字典序返回当前块中所有已配置的规范 snake_case 键。
func (o *LegacySSHOptions) Keys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(o.Entries))
	for k := range o.Entries {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// SupportedKeys 按字典序返回当前块中 v2 原生支持（52 项内）的规范键。
func (o *LegacySSHOptions) SupportedKeys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	var out []string
	for k, v := range o.Entries {
		if v.SupportedInV2 {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// CanonicalizeKeys 按字典序返回当前块中 v2 暂不支持的 canonicalize_* 规范键。
func (o *LegacySSHOptions) CanonicalizeKeys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	var out []string
	for k, v := range o.Entries {
		if v.Canonicalize {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// TargetDirectiveKeys 按字典序返回当前块中出现于 ssh_options 内的目标级指令键（port/user/hostname/proxy_jump）。
func (o *LegacySSHOptions) TargetDirectiveKeys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	var out []string
	for k, v := range o.Entries {
		if v.TargetDirective {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// LegacyConfig 表示旧版 Schema v2（xops_config.yaml）的完整只读解码结果。
type LegacyConfig struct {
	SchemaVersion         int
	Credential            LegacyCredentialConfig
	Identities            map[string]LegacyIdentity
	Hosts                 map[string]LegacyHost
	Nodes                 map[string]LegacyNode
	Guardrail             *LegacyGuardrailConfig
	MCP                   *LegacyMCPConfig
	PasswordPromptPattern string
	Execution             *LegacyExecutionConfig
	SSHOptions            *LegacySSHOptions
	UnknownFields         []UnknownField
}

// HasUnknownFields 报告解码过程中是否捕获到任何未识别的非明文字段。
func (c LegacyConfig) HasUnknownFields() bool {
	return len(c.UnknownFields) > 0
}
