package portval

import (
	"bytes"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// LocalIdentityInfoSpec 是构造不可变 LocalIdentityInfo 的显式入参规格。
type LocalIdentityInfoSpec struct {
	LocalHost string `json:"local_host"`
	LocalUser string `json:"local_user"`
	LocalUID  string `json:"local_uid,omitzero"`
	HomeDir   string `json:"home_dir"`
}

// LocalIdentityInfo 表示用于填充 OpenSSH option.TokenContext 的本机非敏感主机/用户元信息快照；零值恒无效。
//
//xops:opaque
//xops:failclosed
type LocalIdentityInfo struct {
	s     LocalIdentityInfoSpec
	valid bool
}

// NewLocalIdentityInfo 校验本机主机名、用户名、可选数值 UID 与主目录并构造不可变 LocalIdentityInfo。
func NewLocalIdentityInfo(spec LocalIdentityInfoSpec) (LocalIdentityInfo, error) {
	host, user, uid, home, err := pc.ValidateLocalIdentityFields(spec.LocalHost, spec.LocalUser, spec.LocalUID, spec.HomeDir, ErrInvalidArgument)
	return pc.PickIf(err == nil, LocalIdentityInfo{LocalIdentityInfoSpec{host, user, uid, home}, true}, LocalIdentityInfo{}), err
}
func (i LocalIdentityInfo) IsValid() bool {
	return i.valid && i.s.LocalHost != "" && i.s.LocalUser != "" && i.s.HomeDir != ""
}
func (i LocalIdentityInfo) IsZero() bool      { return !i.IsValid() }
func (i LocalIdentityInfo) LocalHost() string { return i.s.LocalHost }
func (i LocalIdentityInfo) LocalUser() string { return i.s.LocalUser }
func (i LocalIdentityInfo) LocalUID() string  { return i.s.LocalUID }
func (i LocalIdentityInfo) HomeDir() string   { return i.s.HomeDir }
func (i LocalIdentityInfo) Equal(o LocalIdentityInfo) bool {
	return i.IsValid() && o.IsValid() && i.s == o.s
}

// ApplyToTokenContext 将本机主机/用户/UID/主目录写入基础 TokenContext 副本并返回（零值时原样返回）。
func (i LocalIdentityInfo) ApplyToTokenContext(base option.TokenContext) option.TokenContext {
	if i.IsValid() {
		base.LocalHost, base.LocalUser, base.LocalUID, base.HomeDir = i.s.LocalHost, i.s.LocalUser, i.s.LocalUID, i.s.HomeDir
	}
	return base
}
func (i LocalIdentityInfo) MarshalJSONTo(e jEnc) error      { return enc(e, i.IsValid(), i.s) }
func (i *LocalIdentityInfo) UnmarshalJSONFrom(c jDec) error { return dec(i, c, NewLocalIdentityInfo) }

// ProcessSpecInput 是构造不可变 ProcessSpec 的显式入参规格（超时统一使用 algebraic.Duration）。
type ProcessSpecInput struct {
	Command        string                               `json:"command"`
	Args           []string                             `json:"args,omitzero"`
	WorkDir        algebraic.Option[pathalg.LocalDir]   `json:"work_dir,omitzero"`
	Env            map[string]string                    `json:"env,omitzero"`
	Timeout        algebraic.Option[algebraic.Duration] `json:"timeout,omitzero"`
	MaxOutputBytes algebraic.Option[uint64]             `json:"max_output_bytes"`
}

// ProcessSpec 描述面向 ProcessPort 的本机受控子进程执行规格；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ProcessSpec struct {
	command        string
	args           []string
	workDir        algebraic.Option[pathalg.LocalDir]
	env            []pc.ProcessEnvEntry
	timeout        algebraic.Option[algebraic.Duration]
	maxOutputBytes uint64
	valid          bool
}

// NewProcessSpec 校验命令路径、参数向量、工作目录、环境变量、超时与输出上限并构造 ProcessSpec。
func NewProcessSpec(in ProcessSpecInput) (ProcessSpec, error) {
	cmd, e1 := pc.SanitizeBoundedText(in.Command, maxPortDetailBytes, false, ErrInvalidArgument)
	args, e2 := pc.ValidateProcessArgs(in.Args, ErrInvalidArgument)
	maxOut, e3 := pc.ValidateProcessOpts(in.WorkDir, in.Timeout, in.MaxOutputBytes, ErrInvalidArgument)
	env, e4 := pc.CanonicalizeProcessEnv(in.Env, ErrInvalidArgument)
	if err := pc.FirstErr(e1, e2, e3, e4); err != nil {
		return ProcessSpec{}, err
	}
	return ProcessSpec{command: cmd, args: args, workDir: in.WorkDir, env: env, timeout: in.Timeout, maxOutputBytes: maxOut, valid: true}, nil
}
func (p ProcessSpec) IsValid() bool                                 { return p.valid && p.command != "" && p.maxOutputBytes > 0 }
func (p ProcessSpec) IsZero() bool                                  { return !p.IsValid() }
func (p ProcessSpec) Command() string                               { return p.command }
func (p ProcessSpec) Args() []string                                { return slices.Clone(p.args) }
func (p ProcessSpec) WorkDir() algebraic.Option[pathalg.LocalDir]   { return p.workDir }
func (p ProcessSpec) Timeout() algebraic.Option[algebraic.Duration] { return p.timeout }
func (p ProcessSpec) MaxOutputBytes() uint64                        { return pc.PickIf(p.IsValid(), p.maxOutputBytes, 0) }
func (p ProcessSpec) Env() map[string]string {
	if !p.IsValid() {
		return nil
	}
	return pc.EnvEntriesToMap(p.env)
}
func (p ProcessSpec) Equal(o ProcessSpec) bool {
	return p.IsValid() && o.IsValid() && p.command == o.command && slices.Equal(p.args, o.args) && pc.OptEqualFunc(p.workDir, o.workDir, pathalg.LocalDir.Equal) && slices.Equal(p.env, o.env) && pc.OptEqualFunc(p.timeout, o.timeout, algebraic.Duration.Equal) && p.maxOutputBytes == o.maxOutputBytes
}
func (p ProcessSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, p.IsValid(), ProcessSpecInput{p.command, p.args, p.workDir, p.Env(), p.timeout, pc.SomeOpt(p.maxOutputBytes)})
}
func (p *ProcessSpec) UnmarshalJSONFrom(c jDec) error {
	return decReq(p, c, ErrInvalidArgument, "max_output_bytes", func(w ProcessSpecInput) bool { return w.MaxOutputBytes.IsSome() }, NewProcessSpec)
}

// ProcessResultSpec 是构造不可变 ProcessResult 的显式入参规格。
type ProcessResultSpec struct {
	ExitStatus     execution.ExitStatus
	Stdout, Stderr []byte
	Truncated      bool
}

// ProcessResult 描述本机子进程一次性执行的不可变结果；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ProcessResult struct {
	s     ProcessResultSpec
	valid bool
}

// NewProcessResult 校验 ExitStatus 非空有效并构造不可变 ProcessResult。
func NewProcessResult(spec ProcessResultSpec) (ProcessResult, error) {
	if spec.ExitStatus == nil || !spec.ExitStatus.IsValid() {
		return ProcessResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "exit_status"))
	}
	spec.Stdout, spec.Stderr = pc.CloneSliceNilIfEmpty(spec.Stdout), pc.CloneSliceNilIfEmpty(spec.Stderr)
	return ProcessResult{s: spec, valid: true}, nil
}
func (r ProcessResult) IsValid() bool {
	return r.valid && r.s.ExitStatus != nil && r.s.ExitStatus.IsValid()
}
func (r ProcessResult) IsZero() bool { return !r.IsValid() }
func (r ProcessResult) ExitStatus() execution.ExitStatus {
	return pc.OrZero(r.IsValid(), r.s.ExitStatus)
}
func (r ProcessResult) Succeeded() bool { return r.IsValid() && r.s.ExitStatus.IsSuccess() }
func (r ProcessResult) Stdout() []byte  { return bytes.Clone(r.s.Stdout) }
func (r ProcessResult) Stderr() []byte  { return bytes.Clone(r.s.Stderr) }
func (r ProcessResult) Truncated() bool { return r.IsValid() && r.s.Truncated }
func (r ProcessResult) Equal(o ProcessResult) bool {
	return r.IsValid() && o.IsValid() && execution.EqualExitStatus(r.s.ExitStatus, o.s.ExitStatus) && bytes.Equal(r.s.Stdout, o.s.Stdout) && bytes.Equal(r.s.Stderr, o.s.Stderr) && r.s.Truncated == o.s.Truncated
}

// TerminalSize 表示本机或远端终端窗口尺寸（列数与行数均须 >= 1）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type TerminalSize struct {
	cols, rows uint16
	valid      bool
}

// NewTerminalSize 校验列数与行数均为正整数并构造不可变 TerminalSize。
func NewTerminalSize(cols, rows uint16) (TerminalSize, error) {
	if cols == 0 || rows == 0 {
		return TerminalSize{}, domi18n.EF(ErrInvalidTTYSize, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "cols/rows"))
	}
	return TerminalSize{cols: cols, rows: rows, valid: true}, nil
}
func (s TerminalSize) IsValid() bool { return s.valid && s.cols > 0 && s.rows > 0 }
func (s TerminalSize) IsZero() bool  { return !s.IsValid() }
func (s TerminalSize) Cols() uint16  { return pc.OrZero(s.IsValid(), s.cols) }
func (s TerminalSize) Rows() uint16  { return pc.OrZero(s.IsValid(), s.rows) }
func (s TerminalSize) Equal(o TerminalSize) bool {
	return s.IsValid() && o.IsValid() && s.cols == o.cols && s.rows == o.rows
}
func (s TerminalSize) MarshalJSONTo(e jEnc) error {
	return encE(e, s.IsValid(), ErrInvalidTTYSize, pc.TermSizeWire{Cols: s.cols, Rows: s.rows})
}
func (s *TerminalSize) UnmarshalJSONFrom(c jDec) error {
	return decE(s, c, ErrInvalidTTYSize, func(w pc.TermSizeWire) (TerminalSize, error) { return NewTerminalSize(w.Cols, w.Rows) })
}
