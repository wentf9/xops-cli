package ports

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

//xops:opaque
//xops:failclosed
type VaultUnlockMode uint8

const (
	VaultUnlockModeInvalid VaultUnlockMode = iota
	VaultUnlockModePassphrase
	VaultUnlockModeKeyFile
)

func ParseVaultUnlockMode(s string) (VaultUnlockMode, error) { return ep[VaultUnlockMode](s) }
func (m VaultUnlockMode) IsValid() bool {
	return inEnumRange(m, VaultUnlockModePassphrase, VaultUnlockModeKeyFile)
}
func (m VaultUnlockMode) IsZero() bool                        { return m == VaultUnlockModeInvalid }
func (m VaultUnlockMode) String() string                      { return vaultUnlockModeName(m) }
func (m VaultUnlockMode) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m VaultUnlockMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *VaultUnlockMode) UnmarshalText(t []byte) error       { return eu(m, t) }

//xops:opaque
//xops:failclosed
type PrivilegeMethod uint8

const (
	PrivilegeMethodInvalid PrivilegeMethod = iota
	PrivilegeMethodSudo
	PrivilegeMethodSu
	PrivilegeMethodDoas
)

func ParsePrivilegeMethod(s string) (PrivilegeMethod, error) { return ep[PrivilegeMethod](s) }
func (m PrivilegeMethod) IsValid() bool {
	return inEnumRange(m, PrivilegeMethodSudo, PrivilegeMethodDoas)
}
func (m PrivilegeMethod) IsZero() bool                        { return m == PrivilegeMethodInvalid }
func (m PrivilegeMethod) String() string                      { return privilegeMethodName(m) }
func (m PrivilegeMethod) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m PrivilegeMethod) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *PrivilegeMethod) UnmarshalText(t []byte) error       { return eu(m, t) }

//xops:opaque
//xops:failclosed
type PrivilegeStreamMode uint8

const (
	PrivilegeStreamModeInvalid PrivilegeStreamMode = iota
	PrivilegeStreamModeInteractiveShell
	PrivilegeStreamModeSFTPServer
	PrivilegeStreamModeCommand
)

func ParsePrivilegeStreamMode(s string) (PrivilegeStreamMode, error) {
	return ep[PrivilegeStreamMode](s)
}
func (m PrivilegeStreamMode) IsValid() bool {
	return inEnumRange(m, PrivilegeStreamModeInteractiveShell, PrivilegeStreamModeCommand)
}
func (m PrivilegeStreamMode) IsZero() bool   { return m == PrivilegeStreamModeInvalid }
func (m PrivilegeStreamMode) String() string { return privilegeStreamModeName(m) }
func (m PrivilegeStreamMode) AppendText(b []byte) ([]byte, error) {
	return ea(b, m)
}
func (m PrivilegeStreamMode) MarshalText() ([]byte, error)  { return m.AppendText(nil) }
func (m *PrivilegeStreamMode) UnmarshalText(t []byte) error { return eu(m, t) }

// 零值 PrivilegePromptUnset 在编解码边界失败关闭，运行期经 Effective() 归一为 PrivilegePromptOnDemand。
//
//xops:opaque
//xops:failclosed
type PrivilegePromptMode uint8

const (
	PrivilegePromptUnset PrivilegePromptMode = iota
	PrivilegePromptOnDemand
	PrivilegePromptForce // 强制交互提示，优先于节点 privilege_password_ref（"force"）
	PrivilegePromptDeny  // 禁弹窗，仍允许静态/登录密码复用与免密（"deny"）
)

func ParsePrivilegePromptMode(s string) (PrivilegePromptMode, error) {
	return ep[PrivilegePromptMode](s)
}
func (m PrivilegePromptMode) IsValid() bool {
	return inEnumRange(m, PrivilegePromptOnDemand, PrivilegePromptDeny)
}
func (m PrivilegePromptMode) IsZero() bool { return m == PrivilegePromptUnset }

func (m PrivilegePromptMode) Effective() PrivilegePromptMode {
	switch m {
	case PrivilegePromptUnset, PrivilegePromptOnDemand:
		return PrivilegePromptOnDemand
	case PrivilegePromptForce:
		return PrivilegePromptForce
	case PrivilegePromptDeny:
		return PrivilegePromptDeny
	default:
		return PrivilegePromptDeny
	}
}

func (m PrivilegePromptMode) BindingString() string               { return m.Effective().String() }
func (m PrivilegePromptMode) String() string                      { return privilegePromptModeName(m) }
func (m PrivilegePromptMode) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m PrivilegePromptMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *PrivilegePromptMode) UnmarshalText(t []byte) error       { return eu(m, t) }

// 全仓唯一优先序：RequestRef > PromptMode==Force > NodeRef（登录密码回退由下游 privpass 在 sudo/doas 下惰性求解）。
func ResolveEffectivePrivilegePasswordRef(
	reqRef algebraic.Option[secret.Ref],
	promptMode PrivilegePromptMode,
	nodeRef algebraic.Option[secret.Ref],
) algebraic.Option[secret.Ref] {
	if reqRef.IsSome() {
		return reqRef
	}
	if promptMode == PrivilegePromptForce {
		return algebraic.None[secret.Ref]()
	}
	return nodeRef
}

type PrivilegeStreamRequestSpec struct {
	Method         PrivilegeMethod                         `json:"method"`
	Mode           PrivilegeStreamMode                     `json:"mode"`
	TargetUser     algebraic.Option[option.Username]       `json:"target_user,omitzero"`
	NonInteractive bool                                    `json:"non_interactive,omitzero"`
	Timeout        algebraic.Option[algebraic.Duration]    `json:"timeout,omitzero"`
	PromptPattern  algebraic.Option[string]                `json:"prompt_pattern,omitzero"`
	SFTPServerPath algebraic.Option[pathalg.RemotePath]    `json:"sftp_server_path,omitzero"`
	Command        algebraic.Option[execution.CommandPlan] `json:"command,omitzero"`
	OuterDialect   execution.LaunchDialect                 `json:"outer_dialect,omitzero"`
}

//xops:opaque
//xops:failclosed
type PrivilegeStreamRequest struct {
	s     PrivilegeStreamRequestSpec
	valid bool
}

func NewPrivilegeStreamRequest(spec PrivilegeStreamRequestSpec) (PrivilegeStreamRequest, error) {
	err := validatePrivilegeStreamRequestFields(
		spec.Method, spec.Mode,
		spec.TargetUser, spec.Timeout, spec.PromptPattern, spec.SFTPServerPath, spec.Command,
		spec.OuterDialect,
	)
	if err != nil {
		return PrivilegeStreamRequest{}, err
	}
	return PrivilegeStreamRequest{s: spec, valid: true}, nil
}

func (r PrivilegeStreamRequest) IsValid() bool {
	return isValidPrivilegeStreamFields(
		r.valid,
		r.s.Method, r.s.Mode,
		r.s.TargetUser, r.s.Timeout, r.s.PromptPattern, r.s.SFTPServerPath, r.s.Command, r.s.OuterDialect,
	)
}
func (r PrivilegeStreamRequest) IsZero() bool { return !r.IsValid() }
func (r PrivilegeStreamRequest) Method() PrivilegeMethod {
	return algebraic.OrZero(r.IsValid(), r.s.Method)
}
func (r PrivilegeStreamRequest) Mode() PrivilegeStreamMode {
	return algebraic.OrZero(r.IsValid(), r.s.Mode)
}
func (r PrivilegeStreamRequest) TargetUser() algebraic.Option[option.Username] {
	return algebraic.OrZero(r.IsValid(), r.s.TargetUser)
}
func (r PrivilegeStreamRequest) NonInteractive() bool { return r.IsValid() && r.s.NonInteractive }
func (r PrivilegeStreamRequest) Timeout() algebraic.Option[algebraic.Duration] {
	return algebraic.OrZero(r.IsValid(), r.s.Timeout)
}
func (r PrivilegeStreamRequest) PromptPattern() algebraic.Option[string] {
	return algebraic.OrZero(r.IsValid(), r.s.PromptPattern)
}
func (r PrivilegeStreamRequest) SFTPServerPath() algebraic.Option[pathalg.RemotePath] {
	return algebraic.OrZero(r.IsValid(), r.s.SFTPServerPath)
}
func (r PrivilegeStreamRequest) Command() algebraic.Option[execution.CommandPlan] {
	return algebraic.OrZero(r.IsValid(), r.s.Command)
}
func (r PrivilegeStreamRequest) OuterDialect() execution.LaunchDialect {
	return algebraic.OrZero(r.IsValid(), r.s.OuterDialect)
}
func (r PrivilegeStreamRequest) Equal(o PrivilegeStreamRequest) bool {
	return r.IsValid() && o.IsValid() &&
		r.s.Method == o.s.Method &&
		r.s.Mode == o.s.Mode &&
		optEqualFunc(r.s.TargetUser, o.s.TargetUser, option.Username.Equal) &&
		r.s.NonInteractive == o.s.NonInteractive &&
		optEqualFunc(r.s.Timeout, o.s.Timeout, algebraic.Duration.Equal) &&
		optEqualFunc(r.s.PromptPattern, o.s.PromptPattern, func(a, b string) bool { return a == b }) &&
		optEqualFunc(r.s.SFTPServerPath, o.s.SFTPServerPath, pathalg.RemotePath.Equal) &&
		optEqualFunc(r.s.Command, o.s.Command, execution.CommandPlan.Equal) &&
		r.s.OuterDialect == o.s.OuterDialect
}
func (r PrivilegeStreamRequest) MarshalJSONTo(e jEnc) error { return enc(e, r.IsValid(), r.s) }
func (r *PrivilegeStreamRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewPrivilegeStreamRequest)
}
