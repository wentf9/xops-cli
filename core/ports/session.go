package ports

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// TUNUnitAny 表示由对端动态分配 TUN/TAP 单元号（对应 OpenSSH -w any:any）。
const TUNUnitAny uint32 = pc.TUNUnitAny

// TUNMode 标识 OpenSSH tun@openssh.com 隧道工作模式（L3 点对点 / L2 以太网）；零值 TUNModeInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type TUNMode uint8

const (
	TUNModeInvalid      TUNMode = TUNMode(pc.TUNModeInvalidCode)      // 无效模式（零值失败关闭）
	TUNModePointToPoint TUNMode = TUNMode(pc.TUNModePointToPointCode) // L3 点对点 IP 隧道（tun）
	TUNModeEthernet     TUNMode = TUNMode(pc.TUNModeEthernetCode)     // L2 以太网帧隧道（tap）
)

// TUNSpec 描述 OpenSSH tun@openssh.com 通道规格（模式与本地/远端单元号）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type TUNSpec struct {
	mode                  TUNMode
	localUnit, remoteUnit uint32
	valid                 bool
}

// NewTUNSpec 校验 TUN 模式与合法单元号（0..4096 或 TUNUnitAny）并构造不可变 TUNSpec。
func NewTUNSpec(mode TUNMode, localUnit, remoteUnit uint32) (TUNSpec, error) {
	if !mode.IsValid() || !pc.IsValidTUNUnit(localUnit) || !pc.IsValidTUNUnit(remoteUnit) {
		return TUNSpec{}, pc.FieldErr(ErrInvalidArgument, "tun_spec")
	}
	return TUNSpec{mode: mode, localUnit: localUnit, remoteUnit: remoteUnit, valid: true}, nil
}
func (s TUNSpec) IsValid() bool {
	return s.valid && s.mode.IsValid() && pc.IsValidTUNUnit(s.localUnit) && pc.IsValidTUNUnit(s.remoteUnit)
}
func (s TUNSpec) IsZero() bool       { return !s.IsValid() }
func (s TUNSpec) Mode() TUNMode      { return pc.OrZero(s.IsValid(), s.mode) }
func (s TUNSpec) LocalUnit() uint32  { return pc.OrZero(s.IsValid(), s.localUnit) }
func (s TUNSpec) RemoteUnit() uint32 { return pc.OrZero(s.IsValid(), s.remoteUnit) }
func (s TUNSpec) Equal(o TUNSpec) bool {
	return s.IsValid() && o.IsValid() && s.mode == o.mode && s.localUnit == o.localUnit && s.remoteUnit == o.remoteUnit
}

// TUNDevicePort 定义本机 TUN/TAP 虚拟网卡打开出站端口（P4-T4 internal/host/sys <-> P4-T2 sshnet/forward），隔离平台系统调用。
type TUNDevicePort interface {
	// OpenLocalTUN 按 spec 打开本机 TUN/TAP 设备，返回双向帧流与操作系统实际分配的接口名（如 "tun0"/"utun3"）。
	OpenLocalTUN(ctx context.Context, spec TUNSpec) (dev io.ReadWriteCloser, ifaceName string, err error)
}

// ForwardHandle 表示受管长生命周期隧道转发实例（满足 pool.ManagedResource），经 pool.RegisterLeaseHandleWith 纳入世代撤销与跳板钉选。
type ForwardHandle interface {
	IsValid() bool
	Spec() ForwardSpec
	BoundAddr() string
	Done() <-chan struct{}
	Err() error
	Close() error
}

// ForwardBindOptionsSpec 是构造不可变 ForwardBindOptions 的显式入参规格。
// 五字段遵循对称覆写幺半群语义：GatewayPortsUnset、AddressFamilyUnset 与 Option.None 表示不覆写，
// 继承 Forwarder.Config 构造默认策略（其零值本身 fail-closed 为 GatewayPortsNo / unlink=false / mask=0177 / af=any）；
// ConfineUnixRoot 非空时强制本地 AF_UNIX 绑定受限于指定非根绝对目录（防软链逃逸，ADR-019 v2.2 S3-Q4b）。
type ForwardBindOptionsSpec struct {
	GatewayPorts          option.GatewayPortsMode                      `json:"gateway_ports,omitzero"`
	StreamLocalBindUnlink algebraic.Option[bool]                       `json:"stream_local_bind_unlink,omitzero"`
	StreamLocalBindMask   algebraic.Option[option.StreamLocalBindMask] `json:"stream_local_bind_mask,omitzero"`
	AddressFamily         option.AddressFamily                         `json:"address_family,omitzero"`
	ConfineUnixRoot       algebraic.Option[pathalg.LocalDir]           `json:"confine_unix_root,omitzero"`
}

// ForwardBindOptions 封装经校验的本地隧道转发绑定策略（GatewayPorts、StreamLocal 掩码/摘除、AddressFamily 与可选 Unix 沙箱根）；零值恒无效（fail-closed）。
// 合法实例允许携带 GatewayPortsUnset、AddressFamilyUnset 与 Option.None 表示继承适配器默认策略，显式设值时才覆写对应维度。
//
//xops:opaque
//xops:failclosed
type ForwardBindOptions struct {
	s     ForwardBindOptionsSpec
	valid bool
}

// DefaultForwardBindOptions 返回全维度不覆写的合法绑定策略（GatewayPortsUnset、Unlink=None、Mask=None、AddressFamilyUnset、ConfineUnixRoot=None），
// 继承 Forwarder.Config 默认策略（零值最严为 GatewayPortsNo / unlink=false / mask=0177 / af=any）。
func DefaultForwardBindOptions() ForwardBindOptions {
	return ForwardBindOptions{valid: true}
}

// NewForwardBindOptions 校验并构造不可变 ForwardBindOptions：保留 GatewayPortsUnset 与 AddressFamilyUnset（继承适配器默认）
// 及显式合法枚举值，拒绝未知枚举值、无效 StreamLocalBindMask、0777 掩码以及非绝对或根级 ConfineUnixRoot。
func NewForwardBindOptions(spec ForwardBindOptionsSpec) (ForwardBindOptions, error) {
	if err := pc.ValidateForwardBindOptions(spec.GatewayPorts, spec.StreamLocalBindMask, spec.AddressFamily, spec.ConfineUnixRoot, ErrInvalidArgument); err != nil {
		return ForwardBindOptions{}, err
	}
	return ForwardBindOptions{s: spec, valid: true}, nil
}
func (o ForwardBindOptions) IsValid() bool {
	return o.valid && pc.IsValidForwardBindGatewayPorts(o.s.GatewayPorts) &&
		pc.IsValidForwardBindMask(o.s.StreamLocalBindMask) &&
		pc.IsValidForwardBindAddressFamily(o.s.AddressFamily) &&
		pc.IsValidForwardBindConfineRoot(o.s.ConfineUnixRoot)
}
func (o ForwardBindOptions) IsZero() bool { return !o.IsValid() }
func (o ForwardBindOptions) GatewayPorts() option.GatewayPortsMode {
	return pc.OrZero(o.IsValid(), o.s.GatewayPorts)
}
func (o ForwardBindOptions) StreamLocalBindUnlink() algebraic.Option[bool] {
	return pc.OrZero(o.IsValid(), o.s.StreamLocalBindUnlink)
}
func (o ForwardBindOptions) StreamLocalBindMask() algebraic.Option[option.StreamLocalBindMask] {
	return pc.OrZero(o.IsValid(), o.s.StreamLocalBindMask)
}
func (o ForwardBindOptions) AddressFamily() option.AddressFamily {
	return pc.OrZero(o.IsValid(), o.s.AddressFamily)
}
func (o ForwardBindOptions) ConfineUnixRoot() algebraic.Option[pathalg.LocalDir] {
	return pc.OrZero(o.IsValid(), o.s.ConfineUnixRoot)
}
func (o ForwardBindOptions) Equal(other ForwardBindOptions) bool {
	return o.IsValid() && other.IsValid() && o.s.GatewayPorts == other.s.GatewayPorts &&
		o.s.AddressFamily == other.s.AddressFamily &&
		pc.OptEqualFunc(o.s.StreamLocalBindUnlink, other.s.StreamLocalBindUnlink, func(a, b bool) bool { return a == b }) &&
		pc.OptEqualFunc(o.s.StreamLocalBindMask, other.s.StreamLocalBindMask, option.StreamLocalBindMask.Equal) &&
		pc.OptEqualFunc(o.s.ConfineUnixRoot, other.s.ConfineUnixRoot, pathalg.LocalDir.Equal)
}

// ForwarderPort 定义 SSH 端口转发（-L/-R/-D）、StreamLocal 与 TUN 启动出站端口（P3-T2 <-> P4-T2 sshnet/forward）。
type ForwarderPort interface {
	// StartForward 按 opts 绑定策略启动受管隧道转发；transport 持留至 ForwardHandle.Close()（非 //xops:borrowed），
	// 须由 pool.RegisterLeaseHandleWith 传入池钉选视图；零值或无效 opts 须 fail-closed 返回 ErrInvalidArgument。
	StartForward(ctx context.Context, transport TunnelTransport, spec ForwardSpec, opts ForwardBindOptions) (ForwardHandle, error)
}

// PrivilegeRequestSpec 是构造不可变 PrivilegeRequest 的显式入参规格（严禁携带 SecretBox）。
type PrivilegeRequestSpec struct {
	Method         PrivilegeMethod                      `json:"method"`
	Command        execution.CommandPlan                `json:"command"`
	TargetUser     algebraic.Option[option.Username]    `json:"target_user,omitzero"`
	NonInteractive bool                                 `json:"non_interactive,omitzero"`
	Timeout        algebraic.Option[algebraic.Duration] `json:"timeout,omitzero"`
	PromptPattern  algebraic.Option[string]             `json:"prompt_pattern,omitzero"`
}

// PrivilegeRequest 描述不含明文凭据的不可变远端提权请求；零值恒无效。
// 提权口令须作为独立借用参数 *secret.SecretBox 经 PrivilegeEscalationPort.RunPrivileged 传入。
//
//xops:opaque
//xops:failclosed
type PrivilegeRequest struct {
	s     PrivilegeRequestSpec
	valid bool
}

// NewPrivilegeRequest 校验提权方式、命令计划、可选目标用户、可选正时长超时及仅限 su/doas 的可选 RE2 提示正则并构造不可变 PrivilegeRequest。
func NewPrivilegeRequest(spec PrivilegeRequestSpec) (PrivilegeRequest, error) {
	if err := pc.ValidatePrivilegeRequestFields(uint8(spec.Method), spec.Method.IsValid(), spec.Command.IsValid(), spec.TargetUser, spec.Timeout, spec.PromptPattern, ErrInvalidArgument); err != nil {
		return PrivilegeRequest{}, err
	}
	return PrivilegeRequest{s: spec, valid: true}, nil
}
func (r PrivilegeRequest) IsValid() bool {
	return r.valid && r.s.Method.IsValid() && r.s.Command.IsValid() && (!r.s.PromptPattern.IsSome() || r.s.Method != PrivilegeMethodSudo)
}
func (r PrivilegeRequest) IsZero() bool                                  { return !r.IsValid() }
func (r PrivilegeRequest) Method() PrivilegeMethod                       { return pc.OrZero(r.IsValid(), r.s.Method) }
func (r PrivilegeRequest) Command() execution.CommandPlan                { return r.s.Command }
func (r PrivilegeRequest) TargetUser() algebraic.Option[option.Username] { return r.s.TargetUser }
func (r PrivilegeRequest) NonInteractive() bool                          { return r.IsValid() && r.s.NonInteractive }
func (r PrivilegeRequest) Timeout() algebraic.Option[algebraic.Duration] { return r.s.Timeout }
func (r PrivilegeRequest) PromptPattern() algebraic.Option[string] {
	return pc.OrZero(r.IsValid(), r.s.PromptPattern)
}
func (r PrivilegeRequest) Equal(o PrivilegeRequest) bool {
	return r.IsValid() && o.IsValid() && r.s.Method == o.s.Method && r.s.Command.Equal(o.s.Command) &&
		pc.OptEqualFunc(r.s.TargetUser, o.s.TargetUser, option.Username.Equal) &&
		r.s.NonInteractive == o.s.NonInteractive &&
		pc.OptEqualFunc(r.s.Timeout, o.s.Timeout, algebraic.Duration.Equal) &&
		pc.OptEqualFunc(r.s.PromptPattern, o.s.PromptPattern, func(a, b string) bool { return a == b })
}

// PrivilegeEscalationPort 定义远端提权执行（sudo/su/doas）出站端口（P3-T2 <-> P4-T1 sshnet/priv）。
// 仅 sshnet/priv 与 sim 列入明文消费白名单；RunPrivileged 无回调参数，password 由 secretbox Rule 1
// 与具体实现上的参数级 //xops:borrowed 共同强制零逃逸（严禁跨调用留存 opener 或 password）。
// PlanKindScript 独占标准输入契约（ADR-022 R-B8）：当 req.Command().StdinPayload() 为真时，
// 提权器在就绪帧后唯一投递脚本载荷，调用方严禁传入非空 streams.Stdin，否则须在 OpenSession 前返回 ErrInvalidArgument。
type PrivilegeEscalationPort interface {
	// RunPrivileged 通过 opener 打开远端会话并按 req 执行提权命令，流向 streams 并返回封闭 ExecutionOutcome；
	// 对 PlanKindScript 携带非空 streams.Stdin 必须在打开会话前失败关闭返回 ErrInvalidArgument。
	RunPrivileged(ctx context.Context, opener SessionOpener, req PrivilegeRequest, password *secret.SecretBox, streams ExecStreams) (execution.ExecutionOutcome, error)
}

// PrivilegedStreamHandle 表示已完成提权认证握手、可直接交接数据面的远端提权会话流（ADR-020）；
// 退出 WithPrivilegedStream 回调后底层适配器通过 atomic.Bool 强制吊销后续读写与控制调用并返回 ErrHandleExpired。
type PrivilegedStreamHandle interface {
	// Stdin 返回已提权会话的标准输入写端（提权握手口令阶段已彻底结束）。
	Stdin() io.WriteCloser
	// Stdout 返回已剥离握手前导并拼接尾部残余字节的干净标准输出读端。
	Stdout() io.Reader
	// Stderr 返回标准错误读端（PTY 模式下可为 nil）。
	Stderr() io.Reader
	// ResizePTY 转发终端尺寸变更至底层提权 PTY 会话。
	ResizePTY(ctx context.Context, size TerminalSize) error
	// Signal 向底层提权会话发送远端信号（与 ports.RemoteSession.Signal 签名 100% 对齐）。
	Signal(ctx context.Context, signal string) error
	// Wait 等待底层已提权会话退出并返回确定性三态结果。
	Wait(ctx context.Context) (execution.ExecutionOutcome, error)
}

// PrivilegedStreamPort 为支持“同步提权握手 -> 作用域流交接”的提权器渐进可选扩展契约（ADR-020）。
// 仅标注方法级 //xops:syncclosure，严禁标注方法级 //xops:borrowed，仅在 opener 与 password 形参标注 //xops:borrowed。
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
}

// ShellProbeResultSpec 是构造不可变 ShellProbeResult 的显式入参规格。
type ShellProbeResultSpec struct {
	Dialect     execution.LaunchDialect `json:"dialect"`
	Interpreter execution.Interpreter   `json:"interpreter"`
	OSFamily    string                  `json:"os_family,omitzero"`
	ProbeStage  uint8                   `json:"probe_stage"`
	RawBanner   string                  `json:"raw_banner,omitzero"`
}

// ShellProbeResult 表示远端两阶段 Shell 探测产出的已校验启动方言与解释器快照；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ShellProbeResult struct {
	s       ShellProbeResultSpec
	profile execution.LaunchProfile
	valid   bool
}

// NewShellProbeResult 校验方言/解释器兼容性矩阵、探测阶段（1 或 2）与可选元信息并构造不可变结果。
func NewShellProbeResult(spec ShellProbeResultSpec) (ShellProbeResult, error) {
	profile, banner, err := pc.ValidateShellProbeFields(spec.Dialect, spec.Interpreter, spec.OSFamily, spec.ProbeStage, spec.RawBanner, ErrInvalidArgument)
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
	return pc.OrZero(r.IsValid(), r.s.Dialect)
}
func (r ShellProbeResult) Interpreter() execution.Interpreter {
	return pc.OrZero(r.IsValid(), r.s.Interpreter)
}
func (r ShellProbeResult) LaunchProfile() execution.LaunchProfile {
	return pc.OrZero(r.IsValid(), r.profile)
}
func (r ShellProbeResult) OSFamily() string  { return r.s.OSFamily }
func (r ShellProbeResult) ProbeStage() uint8 { return pc.OrZero(r.IsValid(), r.s.ProbeStage) }
func (r ShellProbeResult) RawBanner() string { return r.s.RawBanner }
func (r ShellProbeResult) Equal(o ShellProbeResult) bool {
	return r.IsValid() && o.IsValid() && r.profile.Equal(o.profile) && r.s == o.s
}

// ShellProbePort 定义远端默认启动方言与解释器两阶段探测出站端口（P3-T2 <-> P4-T1 sshnet/probe）。
type ShellProbePort interface {
	ProbeShell(ctx context.Context, opener SessionOpener) (ShellProbeResult, error)
}
