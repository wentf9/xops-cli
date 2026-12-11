package ports

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"net"
	"os"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	DiagnosticLevelMin uint8 = 1
	DiagnosticLevelMax uint8 = 3
)

type LocalIdentityInfoSpec struct {
	LocalHost string `json:"local_host"`
	LocalUser string `json:"local_user"`
	LocalUID  string `json:"local_uid,omitzero"`
	HomeDir   string `json:"home_dir"`
}

//xops:opaque
//xops:failclosed
type LocalIdentityInfo struct {
	s     LocalIdentityInfoSpec
	valid bool
}

func NewLocalIdentityInfo(spec LocalIdentityInfoSpec) (LocalIdentityInfo, error) {
	host, user, uid, home, err := validateLocalIdentityFields(spec.LocalHost, spec.LocalUser, spec.LocalUID, spec.HomeDir)
	if err != nil {
		return LocalIdentityInfo{}, err
	}
	return LocalIdentityInfo{LocalIdentityInfoSpec{host, user, uid, home}, true}, nil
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

func (i LocalIdentityInfo) ApplyToTokenContext(base option.TokenContext) option.TokenContext {
	if i.IsValid() {
		base.LocalHost, base.LocalUser, base.LocalUID, base.HomeDir = i.s.LocalHost, i.s.LocalUser, i.s.LocalUID, i.s.HomeDir
	}
	return base
}
func (i LocalIdentityInfo) MarshalJSONTo(e jEnc) error      { return enc(e, i.IsValid(), i.s) }
func (i *LocalIdentityInfo) UnmarshalJSONFrom(c jDec) error { return dec(i, c, NewLocalIdentityInfo) }

type ProcessSpecInput struct {
	Command        string                               `json:"command"`
	Args           []string                             `json:"args,omitzero"`
	WorkDir        algebraic.Option[pathalg.LocalDir]   `json:"work_dir,omitzero"`
	Env            map[string]string                    `json:"env,omitzero"`
	Timeout        algebraic.Option[algebraic.Duration] `json:"timeout,omitzero"`
	MaxOutputBytes algebraic.Option[uint64]             `json:"max_output_bytes"`
}

//xops:opaque
//xops:failclosed
type ProcessSpec struct {
	command        string
	args           []string
	workDir        algebraic.Option[pathalg.LocalDir]
	env            []processEnvEntry
	timeout        algebraic.Option[algebraic.Duration]
	maxOutputBytes uint64
	valid          bool
}

func NewProcessSpec(in ProcessSpecInput) (ProcessSpec, error) {
	cmd, e1 := sanitizeBoundedText(in.Command, maxPortDetailBytes, false, ErrInvalidArgument)
	args, e2 := validateProcessArgs(in.Args)
	maxOut, e3 := validateProcessOpts(in.WorkDir, in.Timeout, in.MaxOutputBytes)
	env, e4 := canonicalizeProcessEnv(in.Env)
	if err := cmp.Or(e1, e2, e3, e4); err != nil {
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
func (p ProcessSpec) MaxOutputBytes() uint64                        { return algebraic.OrZero(p.IsValid(), p.maxOutputBytes) }
func (p ProcessSpec) Env() map[string]string {
	if !p.IsValid() {
		return nil
	}
	return envEntriesToMap(p.env)
}
func (p ProcessSpec) Equal(o ProcessSpec) bool {
	return p.IsValid() && o.IsValid() && p.command == o.command && slices.Equal(p.args, o.args) && optEqualFunc(
		p.workDir,
		o.workDir,
		pathalg.LocalDir.Equal,
	) && slices.Equal(p.env, o.env) && optEqualFunc(
		p.timeout,
		o.timeout,
		algebraic.Duration.Equal,
	) && p.maxOutputBytes == o.maxOutputBytes
}
func (p ProcessSpec) MarshalJSONTo(e jEnc) error {
	return enc(e, p.IsValid(), ProcessSpecInput{p.command, p.args, p.workDir, p.Env(), p.timeout, someOpt(p.maxOutputBytes)})
}
func (p *ProcessSpec) UnmarshalJSONFrom(c jDec) error {
	return decReq(p, c, ErrInvalidArgument, "max_output_bytes", func(w ProcessSpecInput) bool { return w.MaxOutputBytes.IsSome() }, NewProcessSpec)
}

type ProcessResultSpec struct {
	ExitStatus     execution.ExitStatus
	Stdout, Stderr []byte
	Truncated      bool
}

//xops:opaque
//xops:failclosed
type ProcessResult struct {
	s     ProcessResultSpec
	valid bool
}

func NewProcessResult(spec ProcessResultSpec) (ProcessResult, error) {
	if spec.ExitStatus == nil || !spec.ExitStatus.IsValid() {
		return ProcessResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "exit_status"))
	}
	spec.Stdout, spec.Stderr = cloneSliceNilIfEmpty(spec.Stdout), cloneSliceNilIfEmpty(spec.Stderr)
	return ProcessResult{s: spec, valid: true}, nil
}
func (r ProcessResult) IsValid() bool {
	return r.valid && r.s.ExitStatus != nil && r.s.ExitStatus.IsValid()
}
func (r ProcessResult) IsZero() bool { return !r.IsValid() }
func (r ProcessResult) ExitStatus() execution.ExitStatus {
	return algebraic.OrZero(r.IsValid(), r.s.ExitStatus)
}
func (r ProcessResult) Succeeded() bool { return r.IsValid() && r.s.ExitStatus.IsSuccess() }
func (r ProcessResult) Stdout() []byte  { return bytes.Clone(r.s.Stdout) }
func (r ProcessResult) Stderr() []byte  { return bytes.Clone(r.s.Stderr) }
func (r ProcessResult) Truncated() bool { return r.IsValid() && r.s.Truncated }
func (r ProcessResult) Equal(o ProcessResult) bool {
	return r.IsValid() && o.IsValid() && execution.EqualExitStatus(
		r.s.ExitStatus,
		o.s.ExitStatus,
	) && bytes.Equal(r.s.Stdout, o.s.Stdout) && bytes.Equal(r.s.Stderr, o.s.Stderr) && r.s.Truncated == o.s.Truncated
}

type InteractiveProcessIO struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

func (p InteractiveProcessIO) Normalized() InteractiveProcessIO {
	return p
}

//xops:opaque
//xops:failclosed
type TerminalSize struct {
	cols, rows uint16
	valid      bool
}

func NewTerminalSize(cols, rows uint16) (TerminalSize, error) {
	if cols == 0 || rows == 0 {
		return TerminalSize{}, domi18n.EF(ErrInvalidTTYSize, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "cols/rows"))
	}
	return TerminalSize{cols: cols, rows: rows, valid: true}, nil
}
func (s TerminalSize) IsValid() bool { return s.valid && s.cols > 0 && s.rows > 0 }
func (s TerminalSize) IsZero() bool  { return !s.IsValid() }
func (s TerminalSize) Cols() uint16  { return algebraic.OrZero(s.IsValid(), s.cols) }
func (s TerminalSize) Rows() uint16  { return algebraic.OrZero(s.IsValid(), s.rows) }
func (s TerminalSize) Equal(o TerminalSize) bool {
	return s.IsValid() && o.IsValid() && s.cols == o.cols && s.rows == o.rows
}
func (s TerminalSize) MarshalJSONTo(e jEnc) error {
	return encE(e, s.IsValid(), ErrInvalidTTYSize, termSizeWire{Cols: s.cols, Rows: s.rows})
}
func (s *TerminalSize) UnmarshalJSONFrom(c jDec) error {
	return decE(s, c, ErrInvalidTTYSize, func(w termSizeWire) (TerminalSize, error) { return NewTerminalSize(w.Cols, w.Rows) })
}

type DiagnosticRecordSpec struct {
	Level     uint8                              `json:"level"`
	Scope     string                             `json:"scope"`
	TraceID   algebraic.Option[security.TraceID] `json:"trace_id,omitzero"`
	HostLabel string                             `json:"host_label,omitzero"`
	Message   string                             `json:"message"`
}

//xops:opaque
//xops:failclosed
type DiagnosticRecord struct {
	s     DiagnosticRecordSpec
	valid bool
}

func NewDiagnosticRecord(spec DiagnosticRecordSpec) (DiagnosticRecord, error) {
	hostLabel, msg, err := validateDiagnosticRecordFields(spec.Level, spec.Scope, spec.TraceID, spec.HostLabel, spec.Message)
	if err != nil {
		return DiagnosticRecord{}, err
	}
	spec.HostLabel, spec.Message = hostLabel, msg
	return DiagnosticRecord{s: spec, valid: true}, nil
}

func (r DiagnosticRecord) IsValid() bool {
	tid, hasTID := r.s.TraceID.Get()
	return r.valid && r.s.Level >= DiagnosticLevelMin && r.s.Level <= DiagnosticLevelMax &&
		r.s.Scope != "" && r.s.Message != "" && (!hasTID || tid.IsValid())
}
func (r DiagnosticRecord) IsZero() bool    { return !r.IsValid() }
func (r DiagnosticRecord) Level() uint8    { return algebraic.OrZero(r.IsValid(), r.s.Level) }
func (r DiagnosticRecord) Scope() string   { return algebraic.OrZero(r.IsValid(), r.s.Scope) }
func (r DiagnosticRecord) Message() string { return algebraic.OrZero(r.IsValid(), r.s.Message) }
func (r DiagnosticRecord) HostLabel() string {
	return algebraic.OrZero(r.IsValid(), r.s.HostLabel)
}
func (r DiagnosticRecord) TraceID() algebraic.Option[security.TraceID] {
	return algebraic.OrZero(r.IsValid(), r.s.TraceID)
}
func (r DiagnosticRecord) Equal(o DiagnosticRecord) bool {
	return r.IsValid() && o.IsValid() && r.s.Level == o.s.Level && r.s.Scope == o.s.Scope &&
		optEqualFunc(r.s.TraceID, o.s.TraceID, security.TraceID.Equal) &&
		r.s.HostLabel == o.s.HostLabel && r.s.Message == o.s.Message
}
func (r DiagnosticRecord) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *DiagnosticRecord) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewDiagnosticRecord) }

type Timer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

type Clock interface {
	Now() time.Time
	Since(t time.Time) time.Duration
	NewTimer(d time.Duration) Timer
	Sleep(ctx context.Context, d time.Duration) error
}

type Entropy interface{ io.Reader }

type EnvPort interface {
	LookupEnv(key string) (string, bool)
	Environ() map[string]string
	LookupLocalIdentity() (LocalIdentityInfo, error)
}

type ProcessPort interface {
	Run(ctx context.Context, spec ProcessSpec, stdin io.Reader) (ProcessResult, error)
	// 直接绑定实时流或交互终端（不走内存缓冲截断）；非零退出返回有效 ExitStatus 与 nil error，仅启动失败或取消返回 error。
	RunInteractive(ctx context.Context, spec ProcessSpec, io InteractiveProcessIO) (execution.ExitStatus, error)
	DialStdio(ctx context.Context, spec ProcessSpec) (net.Conn, error)
}

type TerminalHandle interface {
	io.Reader
	io.Writer
	Size() (TerminalSize, error)
	ResizeEvents() <-chan TerminalSize
	//xops:syncclosure
	Relay(ctx context.Context, remoteIn io.Writer, remoteOut io.Reader, onResize func(ctx context.Context, size TerminalSize) error) error
}

type ContextReader interface {
	io.Reader
	ReadContext(ctx context.Context, p []byte) (int, error)
}

type TerminalPort interface {
	IsInteractive() bool
	Size() (TerminalSize, error)
	//xops:syncclosure
	//xops:borrowed
	WithRawTerminal(ctx context.Context, fn func(term TerminalHandle) error) error
	//xops:syncclosure
	WrapCancelableStdin(ctx context.Context, src io.Reader, fn func(stdin io.Reader) error) error
	CanSuspendProcessGroup() (security.Verdict, error)
}

type DiagnosticSink interface {
	Emit(ctx context.Context, rec DiagnosticRecord)
}

type SuspendableTerminalHandle interface {
	Suspend() error
}

type NativeTTYFile = os.File

type NativeTTYFDProvider interface {
	// stdin 与 stdout 恒非 nil；2 句柄终端或 stderr 重定向至非 TTY 时 stderr 可为 nil，调用方须回退至 stdout 或 OpenNullDevice；不支持须返回 ErrUnsupported。
	//xops:syncclosure
	//xops:borrowed
	WithNativeTTYFiles(ctx context.Context, fn func(stdin, stdout, stderr *NativeTTYFile) error) error
}
