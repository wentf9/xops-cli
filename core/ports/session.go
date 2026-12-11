package ports

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

const TUNUnitAny uint32 = 0x7fffffff

//xops:opaque
//xops:failclosed
type TUNMode uint8

const (
	TUNModeInvalid TUNMode = iota
	TUNModePointToPoint
	TUNModeEthernet
)

//xops:opaque
//xops:failclosed
type TUNSpec struct {
	mode                  TUNMode
	localUnit, remoteUnit uint32
	valid                 bool
}

func NewTUNSpec(mode TUNMode, localUnit, remoteUnit uint32) (TUNSpec, error) {
	if !mode.IsValid() || !isValidTUNUnit(localUnit) || !isValidTUNUnit(remoteUnit) {
		return TUNSpec{}, fieldErr(ErrInvalidArgument, "tun_spec")
	}
	return TUNSpec{mode: mode, localUnit: localUnit, remoteUnit: remoteUnit, valid: true}, nil
}
func (s TUNSpec) IsValid() bool {
	return s.valid && s.mode.IsValid() && isValidTUNUnit(s.localUnit) && isValidTUNUnit(s.remoteUnit)
}
func (s TUNSpec) IsZero() bool       { return !s.IsValid() }
func (s TUNSpec) Mode() TUNMode      { return algebraic.OrZero(s.IsValid(), s.mode) }
func (s TUNSpec) LocalUnit() uint32  { return algebraic.OrZero(s.IsValid(), s.localUnit) }
func (s TUNSpec) RemoteUnit() uint32 { return algebraic.OrZero(s.IsValid(), s.remoteUnit) }
func (s TUNSpec) Equal(o TUNSpec) bool {
	return s.IsValid() && o.IsValid() && s.mode == o.mode && s.localUnit == o.localUnit && s.remoteUnit == o.remoteUnit
}

type TUNDevicePort interface {
	OpenLocalTUN(ctx context.Context, spec TUNSpec) (dev io.ReadWriteCloser, ifaceName string, err error)
}

type ForwardHandle interface {
	IsValid() bool
	Spec() ForwardSpec
	BoundAddr() string
	Done() <-chan struct{}
	Err() error
	Close() error
}

// 遵循对称覆写幺半群：Unset/None 继承 Forwarder.Config 默认（GatewayPortsNo/unlink=false/mask=0177/af=any）；ConfineUnixRoot 约束本地 AF_UNIX 防软链逃逸。
type ForwardBindOptionsSpec struct {
	GatewayPorts          option.GatewayPortsMode                      `json:"gateway_ports,omitzero"`
	StreamLocalBindUnlink algebraic.Option[bool]                       `json:"stream_local_bind_unlink,omitzero"`
	StreamLocalBindMask   algebraic.Option[option.StreamLocalBindMask] `json:"stream_local_bind_mask,omitzero"`
	AddressFamily         option.AddressFamily                         `json:"address_family,omitzero"`
	ConfineUnixRoot       algebraic.Option[pathalg.LocalDir]           `json:"confine_unix_root,omitzero"`
}

//xops:opaque
//xops:failclosed
type ForwardBindOptions struct {
	s     ForwardBindOptionsSpec
	valid bool
}

func DefaultForwardBindOptions() ForwardBindOptions {
	return ForwardBindOptions{valid: true}
}

func NewForwardBindOptions(spec ForwardBindOptionsSpec) (ForwardBindOptions, error) {
	if err := validateForwardBindOptions(spec.GatewayPorts, spec.StreamLocalBindMask, spec.AddressFamily, spec.ConfineUnixRoot); err != nil {
		return ForwardBindOptions{}, err
	}
	return ForwardBindOptions{s: spec, valid: true}, nil
}
func (o ForwardBindOptions) IsValid() bool {
	return o.valid && isValidForwardBindGatewayPorts(o.s.GatewayPorts) &&
		isValidForwardBindMask(o.s.StreamLocalBindMask) &&
		isValidForwardBindAddressFamily(o.s.AddressFamily) &&
		isValidForwardBindConfineRoot(o.s.ConfineUnixRoot)
}
func (o ForwardBindOptions) IsZero() bool { return !o.IsValid() }
func (o ForwardBindOptions) GatewayPorts() option.GatewayPortsMode {
	return algebraic.OrZero(o.IsValid(), o.s.GatewayPorts)
}
func (o ForwardBindOptions) StreamLocalBindUnlink() algebraic.Option[bool] {
	return algebraic.OrZero(o.IsValid(), o.s.StreamLocalBindUnlink)
}
func (o ForwardBindOptions) StreamLocalBindMask() algebraic.Option[option.StreamLocalBindMask] {
	return algebraic.OrZero(o.IsValid(), o.s.StreamLocalBindMask)
}
func (o ForwardBindOptions) AddressFamily() option.AddressFamily {
	return algebraic.OrZero(o.IsValid(), o.s.AddressFamily)
}
func (o ForwardBindOptions) ConfineUnixRoot() algebraic.Option[pathalg.LocalDir] {
	return algebraic.OrZero(o.IsValid(), o.s.ConfineUnixRoot)
}
func (o ForwardBindOptions) Equal(other ForwardBindOptions) bool {
	return o.IsValid() && other.IsValid() && o.s.GatewayPorts == other.s.GatewayPorts &&
		o.s.AddressFamily == other.s.AddressFamily &&
		optEqualFunc(o.s.StreamLocalBindUnlink, other.s.StreamLocalBindUnlink, func(a, b bool) bool { return a == b }) &&
		optEqualFunc(o.s.StreamLocalBindMask, other.s.StreamLocalBindMask, option.StreamLocalBindMask.Equal) &&
		optEqualFunc(o.s.ConfineUnixRoot, other.s.ConfineUnixRoot, pathalg.LocalDir.Equal)
}

type ForwarderPort interface {
	StartForward(ctx context.Context, transport TunnelTransport, spec ForwardSpec, opts ForwardBindOptions) (ForwardHandle, error)
}

type PrivilegeRequestSpec struct {
	Method         PrivilegeMethod                      `json:"method"`
	Command        execution.CommandPlan                `json:"command"`
	TargetUser     algebraic.Option[option.Username]    `json:"target_user,omitzero"`
	NonInteractive bool                                 `json:"non_interactive,omitzero"`
	Timeout        algebraic.Option[algebraic.Duration] `json:"timeout,omitzero"`
	PromptPattern  algebraic.Option[string]             `json:"prompt_pattern,omitzero"`
}

//xops:opaque
//xops:failclosed
type PrivilegeRequest struct {
	s     PrivilegeRequestSpec
	valid bool
}

func NewPrivilegeRequest(spec PrivilegeRequestSpec) (PrivilegeRequest, error) {
	if err := validatePrivilegeRequestFields(spec.Method, spec.Command.IsValid(), spec.TargetUser, spec.Timeout, spec.PromptPattern); err != nil {
		return PrivilegeRequest{}, err
	}
	return PrivilegeRequest{s: spec, valid: true}, nil
}
func (r PrivilegeRequest) IsValid() bool {
	return r.valid && r.s.Method.IsValid() && r.s.Command.IsValid() && (!r.s.PromptPattern.IsSome() || r.s.Method != PrivilegeMethodSudo)
}
func (r PrivilegeRequest) IsZero() bool                                  { return !r.IsValid() }
func (r PrivilegeRequest) Method() PrivilegeMethod                       { return algebraic.OrZero(r.IsValid(), r.s.Method) }
func (r PrivilegeRequest) Command() execution.CommandPlan                { return r.s.Command }
func (r PrivilegeRequest) TargetUser() algebraic.Option[option.Username] { return r.s.TargetUser }
func (r PrivilegeRequest) NonInteractive() bool                          { return r.IsValid() && r.s.NonInteractive }
func (r PrivilegeRequest) Timeout() algebraic.Option[algebraic.Duration] { return r.s.Timeout }
func (r PrivilegeRequest) PromptPattern() algebraic.Option[string] {
	return algebraic.OrZero(r.IsValid(), r.s.PromptPattern)
}
func (r PrivilegeRequest) Equal(o PrivilegeRequest) bool {
	return r.IsValid() && o.IsValid() && r.s.Method == o.s.Method && r.s.Command.Equal(o.s.Command) &&
		optEqualFunc(r.s.TargetUser, o.s.TargetUser, option.Username.Equal) &&
		r.s.NonInteractive == o.s.NonInteractive &&
		optEqualFunc(r.s.Timeout, o.s.Timeout, algebraic.Duration.Equal) &&
		optEqualFunc(r.s.PromptPattern, o.s.PromptPattern, func(a, b string) bool { return a == b })
}

type PrivilegeEscalationPort interface {
	RunPrivileged(ctx context.Context, opener SessionOpener, req PrivilegeRequest, password *secret.SecretBox, streams ExecStreams) (execution.ExecutionOutcome, error)
}

type PrivilegedStreamHandle interface {
	Stdin() io.WriteCloser
	// Stdout 已剥离握手前导并拼接 READY 后的尾部残余字节。
	Stdout() io.Reader
	// PTY 模式下 Stderr 可为 nil。
	Stderr() io.Reader
	ResizePTY(ctx context.Context, size TerminalSize) error
	Signal(ctx context.Context, signal string) error
	Wait(ctx context.Context) (execution.ExecutionOutcome, error)
}

type OwnedPrivilegedStream interface {
	PrivilegedStreamHandle
	Close() error
}

type PrivilegedStreamPort interface {
	//xops:syncclosure
	WithPrivilegedStream(
		ctx context.Context,
		//xops:borrowed
		opener SessionOpener,
		req PrivilegeStreamRequest,
		//xops:borrowed
		password *secret.SecretBox,
		streams ExecStreams,
		fn func(ctx context.Context, stream PrivilegedStreamHandle) error,
	) (execution.ExecutionOutcome, error)
	OpenPrivilegedStream(
		ctx context.Context,
		//xops:borrowed
		opener SessionOpener,
		req PrivilegeStreamRequest,
		//xops:borrowed
		password *secret.SecretBox,
		streams ExecStreams,
	) (OwnedPrivilegedStream, error)
}

type ShellProbeResultSpec struct {
	Dialect     execution.LaunchDialect `json:"dialect"`
	Interpreter execution.Interpreter   `json:"interpreter"`
	OSFamily    string                  `json:"os_family,omitzero"`
	ProbeStage  uint8                   `json:"probe_stage"`
	RawBanner   string                  `json:"raw_banner,omitzero"`
}

//xops:opaque
//xops:failclosed
type ShellProbeResult struct {
	s       ShellProbeResultSpec
	profile execution.LaunchProfile
	valid   bool
}

func NewShellProbeResult(spec ShellProbeResultSpec) (ShellProbeResult, error) {
	profile, banner, err := validateShellProbeFields(spec.Dialect, spec.Interpreter, spec.OSFamily, spec.ProbeStage, spec.RawBanner)
	if err != nil {
		return ShellProbeResult{}, err
	}
	spec.RawBanner = banner
	return ShellProbeResult{s: spec, profile: profile, valid: true}, nil
}
func (r ShellProbeResult) IsValid() bool {
	return r.valid && r.profile.IsValid() && r.s.Dialect.IsValid()
}
func (r ShellProbeResult) IsZero() bool { return !r.IsValid() }
func (r ShellProbeResult) Dialect() execution.LaunchDialect {
	return algebraic.OrZero(r.IsValid(), r.s.Dialect)
}
func (r ShellProbeResult) Interpreter() execution.Interpreter {
	return algebraic.OrZero(r.IsValid(), r.s.Interpreter)
}
func (r ShellProbeResult) LaunchProfile() execution.LaunchProfile {
	return algebraic.OrZero(r.IsValid(), r.profile)
}
func (r ShellProbeResult) OSFamily() string  { return r.s.OSFamily }
func (r ShellProbeResult) ProbeStage() uint8 { return algebraic.OrZero(r.IsValid(), r.s.ProbeStage) }
func (r ShellProbeResult) RawBanner() string { return r.s.RawBanner }
func (r ShellProbeResult) Equal(o ShellProbeResult) bool {
	return r.IsValid() && o.IsValid() && r.profile.Equal(o.profile) && r.s == o.s
}

type ShellProbePort interface {
	ProbeShell(ctx context.Context, opener SessionOpener) (ShellProbeResult, error)
}

type DialectProbePort interface {
	ProbeDialect(ctx context.Context, opener SessionOpener) (ShellProbeResult, error)
}
