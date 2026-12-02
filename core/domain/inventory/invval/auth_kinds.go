package invval

import "github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"

// ChallengeRuleKind 标识 keyboard-interactive 质询应答规则类别；零值 ChallengeRuleKindInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type ChallengeRuleKind uint8

const (
	ChallengeRuleKindInvalid       ChallengeRuleKind = iota // 无效规则类别（零值失败关闭）
	ChallengeRuleKindTOTP                                   // 托管 TOTP 种子引用规则
	ChallengeRuleKindSecretRef                              // 静态机密凭据引用规则
	ChallengeRuleKindCommand                                // 外部可执行命令提供者规则
	ChallengeRuleKindLoginPassword                          // 复用身份登录密码规则
)

// ParseChallengeRuleKind 严格解析质询规则类别文本（totp/secret_ref/command/login_password）。
func ParseChallengeRuleKind(raw string) (ChallengeRuleKind, error) {
	return invgraph.ParseEnumByName(raw, ChallengeRuleKindTOTP, ChallengeRuleKindLoginPassword, ChallengeRuleKindInvalid, ChallengeRuleKind.String, ErrInvalidChallengeRule)
}
func (k ChallengeRuleKind) IsValid() bool {
	return k >= ChallengeRuleKindTOTP && k <= ChallengeRuleKindLoginPassword
}
func (k ChallengeRuleKind) IsZero() bool { return k == ChallengeRuleKindInvalid }
func (k ChallengeRuleKind) String() string {
	return invgraph.EnumName(uint8(k), "invalid", "invalid", "totp", "secret_ref", "command", "login_password")
}
func (k ChallengeRuleKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidChallengeRule)
}
func (k ChallengeRuleKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *ChallengeRuleKind) UnmarshalText(b []byte) error {
	return unmarshalText(k, b, ParseChallengeRuleKind)
}

// AuthMethodKind 标识 SSH 认证方式判别类别；零值 AuthMethodKindInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type AuthMethodKind uint8

const (
	AuthMethodKindInvalid             AuthMethodKind = iota // 无效认证方式（零值失败关闭）
	AuthMethodKindPassword                                  // 密码凭据引用认证
	AuthMethodKindPrivateKey                                // 私钥与可选证书/绑定口令认证
	AuthMethodKindAgent                                     // SSH Agent 认证
	AuthMethodKindKeyboardInteractive                       // RFC 4256 质询应答认证
	AuthMethodKindComposite                                 // 多因素或有序组合认证
)

// ParseAuthMethodKind 严格解析认证方式类别文本。
func ParseAuthMethodKind(raw string) (AuthMethodKind, error) {
	return invgraph.ParseEnumByName(raw, AuthMethodKindPassword, AuthMethodKindComposite, AuthMethodKindInvalid, AuthMethodKind.String, ErrInvalidAuthMethod)
}
func (k AuthMethodKind) IsValid() bool {
	return k >= AuthMethodKindPassword && k <= AuthMethodKindComposite
}
func (k AuthMethodKind) IsZero() bool { return k == AuthMethodKindInvalid }
func (k AuthMethodKind) String() string {
	return invgraph.EnumName(uint8(k), "invalid", "invalid", "password", "private_key", "agent", "keyboard_interactive", "composite")
}
func (k AuthMethodKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidAuthMethod)
}
func (k AuthMethodKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *AuthMethodKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParseAuthMethodKind)
}
