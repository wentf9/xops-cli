package portval

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// PrivilegeStreamRequestSpec 是构造不可变 PrivilegeStreamRequest 的显式入参规格（ADR-020，严禁携带 SecretBox）。
// 其中 Command 仅在 PrivilegeStreamModeCommand 模式下生效：该模式以交互式 Raw-TTY 提权流执行单条命令，
// 与 RunRawTerminalSession 语义对齐，不会施加 CommandPlan.MaxOutputBytes() 输出上限截断。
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

// PrivilegeStreamRequest 描述面向 PrivilegedStreamPort / PrivilegedRemoteFSPort 的不可变提权流请求；
// 零值恒无效（fail-closed），仅在 PrivilegeStreamModeCommand 模式下携带经校验的非脚本 CommandPlan
// （以交互式 Raw-TTY 提权流运行，与 RunRawTerminalSession 对齐，不施加 CommandPlan.MaxOutputBytes() 输出上限截断）。
//
//xops:opaque
//xops:failclosed
type PrivilegeStreamRequest struct {
	s     PrivilegeStreamRequestSpec
	valid bool
}

// NewPrivilegeStreamRequest 校验提权协议、流模式、可选目标用户、正超时、su/doas 提示正则、
// 仅限 SFTPServer 模式且不含空白/Shell 元字符的绝对 sftp-server 路径、仅限 Command 模式的非脚本 CommandPlan
// 及可选外层方言，并构造不可变请求。
func NewPrivilegeStreamRequest(spec PrivilegeStreamRequestSpec) (PrivilegeStreamRequest, error) {
	err := pc.ValidatePrivilegeStreamRequestFields(
		uint8(spec.Method), spec.Method.IsValid(),
		uint8(spec.Mode), spec.Mode.IsValid(),
		spec.TargetUser, spec.Timeout, spec.PromptPattern, spec.SFTPServerPath, spec.Command,
		spec.OuterDialect, ErrInvalidArgument,
	)
	if err != nil {
		return PrivilegeStreamRequest{}, err
	}
	return PrivilegeStreamRequest{s: spec, valid: true}, nil
}

func (r PrivilegeStreamRequest) IsValid() bool {
	return pc.IsValidPrivilegeStreamFields(
		r.valid,
		uint8(r.s.Method), r.s.Method.IsValid(),
		uint8(r.s.Mode), r.s.Mode.IsValid(),
		r.s.TargetUser, r.s.Timeout, r.s.PromptPattern, r.s.SFTPServerPath, r.s.Command, r.s.OuterDialect,
	)
}
func (r PrivilegeStreamRequest) IsZero() bool            { return !r.IsValid() }
func (r PrivilegeStreamRequest) Method() PrivilegeMethod { return pc.OrZero(r.IsValid(), r.s.Method) }
func (r PrivilegeStreamRequest) Mode() PrivilegeStreamMode {
	return pc.OrZero(r.IsValid(), r.s.Mode)
}
func (r PrivilegeStreamRequest) TargetUser() algebraic.Option[option.Username] {
	return pc.OrZero(r.IsValid(), r.s.TargetUser)
}
func (r PrivilegeStreamRequest) NonInteractive() bool { return r.IsValid() && r.s.NonInteractive }
func (r PrivilegeStreamRequest) Timeout() algebraic.Option[algebraic.Duration] {
	return pc.OrZero(r.IsValid(), r.s.Timeout)
}
func (r PrivilegeStreamRequest) PromptPattern() algebraic.Option[string] {
	return pc.OrZero(r.IsValid(), r.s.PromptPattern)
}
func (r PrivilegeStreamRequest) SFTPServerPath() algebraic.Option[pathalg.RemotePath] {
	return pc.OrZero(r.IsValid(), r.s.SFTPServerPath)
}
func (r PrivilegeStreamRequest) Command() algebraic.Option[execution.CommandPlan] {
	return pc.OrZero(r.IsValid(), r.s.Command)
}
func (r PrivilegeStreamRequest) OuterDialect() execution.LaunchDialect {
	return pc.OrZero(r.IsValid(), r.s.OuterDialect)
}
func (r PrivilegeStreamRequest) Equal(o PrivilegeStreamRequest) bool {
	return r.IsValid() && o.IsValid() &&
		r.s.Method == o.s.Method &&
		r.s.Mode == o.s.Mode &&
		pc.OptEqualFunc(r.s.TargetUser, o.s.TargetUser, option.Username.Equal) &&
		r.s.NonInteractive == o.s.NonInteractive &&
		pc.OptEqualFunc(r.s.Timeout, o.s.Timeout, algebraic.Duration.Equal) &&
		pc.OptEqualFunc(r.s.PromptPattern, o.s.PromptPattern, func(a, b string) bool { return a == b }) &&
		pc.OptEqualFunc(r.s.SFTPServerPath, o.s.SFTPServerPath, pathalg.RemotePath.Equal) &&
		pc.OptEqualFunc(r.s.Command, o.s.Command, execution.CommandPlan.Equal) &&
		r.s.OuterDialect == o.s.OuterDialect
}
func (r PrivilegeStreamRequest) MarshalJSONTo(e jEnc) error { return enc(e, r.IsValid(), r.s) }
func (r *PrivilegeStreamRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewPrivilegeStreamRequest)
}
