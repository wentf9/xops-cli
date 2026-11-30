package creddoctor

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// DoctorSeverity 表示凭据诊断告警严重级别；零值 DoctorSeverityInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type DoctorSeverity uint8

const (
	DoctorSeverityInvalid DoctorSeverity = iota // 无效级别（零值失败关闭）
	DoctorSeverityInfo                          // 提示信息
	DoctorSeverityWarn                          // 告警（如凭据库锁定）
	DoctorSeverityError                         // 严重错误（如凭据缺失/损坏/未知存储）
)

// IsValid 报告诊断级别是否有效。
func (s DoctorSeverity) IsValid() bool { return s >= DoctorSeverityInfo && s <= DoctorSeverityError }

// IsZero 报告诊断级别是否处于零值无效态。
func (s DoctorSeverity) IsZero() bool { return s == DoctorSeverityInvalid }

// String 返回诊断级别规范名称。
func (s DoctorSeverity) String() string {
	switch s {
	case DoctorSeverityInfo:
		return "info"
	case DoctorSeverityWarn:
		return "warn"
	case DoctorSeverityError:
		return "error"
	default:
		return "invalid"
	}
}

// AppendText 实现 encoding.TextAppender（值接收者），零值失败关闭。
func (s DoctorSeverity) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DoctorSeverity"), domi18n.Uint64("value", uint64(s)))
	}
	return append(b, s.String()...), nil
}

// ParseDoctorSeverity 严格解析规范小写诊断严重级别（"info"、"warn"、"error"），非法输入失败关闭返回 DoctorSeverityInvalid。
func ParseDoctorSeverity(raw string) (DoctorSeverity, error) {
	switch strings.TrimSpace(raw) {
	case "info":
		return DoctorSeverityInfo, nil
	case "warn":
		return DoctorSeverityWarn, nil
	case "error":
		return DoctorSeverityError, nil
	default:
		return DoctorSeverityInvalid, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DoctorSeverity"), domi18n.BoundStr("value", raw))
	}
}

// MarshalText 实现 encoding.TextMarshaler（值接收者）。
func (s DoctorSeverity) MarshalText() ([]byte, error) { return s.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler；非法文本时失败关闭将接收者归零为 DoctorSeverityInvalid。
func (s *DoctorSeverity) UnmarshalText(text []byte) error {
	if s == nil {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "DoctorSeverity"))
	}
	parsed, err := ParseDoctorSeverity(string(text))
	if err != nil {
		*s = DoctorSeverityInvalid
		return err
	}
	*s = parsed
	return nil
}

// DoctorFinding 描述单条凭据健康诊断发现（仅含脱敏元数据，严禁包含任何明文）。
// Message 恒为面向 JSON/MCP 契约的规范英文文本；Localized 与 Cause 物理屏蔽于 JSON 之外，
// 供 CLI/TUI 展示层延迟本地化主句并递归渲染下层结构化根因错误。
type DoctorFinding struct {
	Severity  DoctorSeverity                    `json:"severity"`
	Code      string                            `json:"code"`
	Subject   string                            `json:"subject,omitzero"`
	Message   string                            `json:"message"`
	Localized algebraic.Option[domi18n.Message] `json:"-"` // 人类视图结构化主句（JSON/MCP 物理屏蔽）
	Cause     error                             `json:"-"` // 可选下层结构化根因错误，供 CLI 递归本地化
}

// NewLocalizedDoctorFinding 构造双轨只读诊断发现：自动由结构化 msg 与可选 cause 派生脱敏规范英文 Message，
// 并保留 json:"-" 的 Localized 与 Cause 供展示层按语种延迟渲染，保证单源零漂移。
func NewLocalizedDoctorFinding(sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) DoctorFinding {
	var locOpt algebraic.Option[domi18n.Message]
	if msg.IsValid() {
		locOpt = algebraic.Some(msg)
	}
	return DoctorFinding{
		Severity:  sev,
		Code:      code,
		Subject:   subject,
		Message:   security.SanitizePromptText(canonicalFindingText(msg, cause)),
		Localized: locOpt,
		Cause:     cause,
	}
}

func canonicalFindingText(msg domi18n.Message, cause error) string {
	head := msg.Canonical()
	if cause == nil {
		return head
	}
	tail := cause.Error()
	if head == "" {
		return tail
	}
	if tail == "" {
		return head
	}
	return head + ": " + tail
}

// VaultSecretCheckSpec 定义共享只读 Vault 状态、存储注册表与凭据探活检查的入参规格（供 credential 与 inventory 复用）。
type VaultSecretCheckSpec struct {
	Vault               ports.SecretVault
	VaultControl        ports.VaultControlPort
	VaultControlRouter  ports.VaultControlRouter
	AllRefs             []inventory.SecretReference
	GraphKnownStores    []string
	ExtraKnownStores    []string
	HasExtraKnownStores bool
	ProbeSecrets        bool
}

// VaultSecretCheckResult 封装共享只读 Vault 与凭据诊断结果（零明文、零副作用）。
type VaultSecretCheckResult struct {
	VaultStatus   algebraic.Option[ports.VaultStatus]
	StoreStatuses map[string]ports.VaultStatus
	Findings      []DoctorFinding
}
