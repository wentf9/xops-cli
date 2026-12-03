package sessplan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// 会话 PTY 与流输出默认容量常量。
const (
	DefaultTTYTerm               = "xterm-256color"
	DefaultTTYCols        uint16 = 80
	DefaultTTYRows        uint16 = 24
	OutputChunkMaxSize           = 32 * 1024
	DefaultPTYBufferBytes        = 1 << 20  // 单个持久 PTY 默认输出缓冲上限 1 MiB
	MaxPTYBufferBytes            = 16 << 20 // 单个持久 PTY 最大输出缓冲上限 16 MiB
	DefaultPTYReadBytes          = 64 << 10 // 单次 ReadPTY 默认最大读取 64 KiB
)

// TTYMode 为内部规划函数使用的无状态伪终端策略枚举值，由父包 session.RequestTTYMode 单源派生。
type TTYMode uint8

const (
	TTYUnset TTYMode = iota
	TTYAuto
	TTYYes
	TTYNo
	TTYForce

	TTYMinValid = TTYAuto
	TTYMaxValid = TTYForce
)

// ParseTTYMode 严格解析 RequestTTY 文本（auto/yes/no/force）。
func ParseTTYMode(raw string) (TTYMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto":
		return TTYAuto, nil
	case "yes", "true":
		return TTYYes, nil
	case "no", "false":
		return TTYNo, nil
	case "force":
		return TTYForce, nil
	}
	return TTYUnset, domi18n.EF(ErrInvalidRequestTTY, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}

// TTYModeString 返回 TTYMode 的规范英文表示。
func TTYModeString(m TTYMode) string {
	names := [TTYMaxValid + 1]string{
		TTYUnset: "unset",
		TTYAuto:  "auto",
		TTYYes:   "yes",
		TTYNo:    "no",
		TTYForce: "force",
	}
	if int(m) < len(names) {
		return names[m]
	}
	return names[TTYUnset]
}

// TTYDecision 表示会话是否需要申请远端 PTY 以及是否接管本机原始终端中继的纯计算结果。
type TTYDecision struct {
	RequestPTY     bool
	UseRawTerminal bool
}

// ResolveTTYDecision 按 OpenSSH RequestTTY（auto/yes/no/force）与本机终端交互能力决定
// 是否分配远端 PTY 以及是否接管本机原始终端 Relay：
// TTYUnset 下若 CommandPlan.PTY()==true 则始终分配远端 PTY（本机非交互时走流式而非原始终端）。
func ResolveTTYDecision(mode TTYMode, isShell, cmdPTY, localInteractive bool) TTYDecision {
	switch mode {
	case TTYYes:
		return TTYDecision{RequestPTY: localInteractive, UseRawTerminal: localInteractive}
	case TTYForce:
		return TTYDecision{RequestPTY: true, UseRawTerminal: localInteractive}
	case TTYAuto:
		ok := (isShell || cmdPTY) && localInteractive
		return TTYDecision{RequestPTY: ok, UseRawTerminal: ok}
	case TTYUnset:
		return TTYDecision{RequestPTY: cmdPTY || (isShell && localInteractive), UseRawTerminal: (cmdPTY || isShell) && localInteractive}
	case TTYNo:
	}
	return TTYDecision{}
}

// ValidateScriptTTY 拒绝脚本流模式（PlanKindScript）与显式 PTY/RequestTTY（yes/force）组合。
func ValidateScriptTTY(cmd execution.CommandPlan, tty TTYMode) error {
	if cmd.Kind() == execution.PlanKindScript && (cmd.PTY() || tty == TTYYes || tty == TTYForce) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "PTY/RequestTTY"))
	}
	return nil
}

// ValidateScriptStdin 拒绝脚本流模式（PlanKindScript）携带额外非空标准输入（ADR-022 R-B8），
// 在门控与拨号前失败关闭返回 ErrInvalidRequest，杜绝未审计 stdin 被拼接为远端脚本代码。
func ValidateScriptStdin(cmd execution.CommandPlan, hasStdin bool) error {
	if cmd.Kind() == execution.PlanKindScript && hasStdin {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "Stdin"))
	}
	return nil
}

// ResolvePTYTerm 按显式参数 > 环境变量 TERM > 默认 xterm-256color 顺序确定终端类型。
func ResolvePTYTerm(explicit string, env ports.EnvPort) string {
	if explicit != "" {
		return explicit
	}
	if env != nil {
		if v, ok := env.LookupEnv("TERM"); ok && v != "" {
			return v
		}
	}
	return DefaultTTYTerm
}

// BuildPTYRequest 按终端名称与尺寸构造合法 PTYRequest（无效尺寸回退 80x24，非法 TERM 回退默认终端）。
func BuildPTYRequest(termName string, sz ports.TerminalSize) (ports.PTYRequest, error) {
	if !sz.IsValid() {
		var err error
		if sz, err = ports.NewTerminalSize(DefaultTTYCols, DefaultTTYRows); err != nil {
			return ZeroVal[ports.PTYRequest](), err
		}
	}
	if req, err := ports.NewPTYRequest(termName, sz); err == nil {
		return req, nil
	}
	return ports.NewPTYRequest(DefaultTTYTerm, sz)
}

// PrepareOptionalPTY 在需要 PTY 时构造可选 ports.PTYRequest，否则返回 None。
func PrepareOptionalPTY(wantPTY bool, termName string, sz ports.TerminalSize) (algebraic.Option[ports.PTYRequest], error) {
	if !wantPTY {
		return algebraic.None[ports.PTYRequest](), nil
	}
	req, err := BuildPTYRequest(termName, sz)
	if err != nil {
		return algebraic.None[ports.PTYRequest](), err
	}
	return algebraic.Some(req), nil
}

// FilterSendEnv 按末跳传输策略的 SendEnv 通配规则过滤本机环境变量。
func FilterSendEnv(targetHop plan.HopSpec, env ports.EnvPort) map[string]string {
	if filter := targetHop.Transport().SendEnv(); !filter.IsUnset() && env != nil {
		return filter.Filter(env.Environ())
	}
	return nil
}

// ResolvePlanTargetAndNode 提取密封连接计划的末跳规格并解析有效目标节点标识。
func ResolvePlanTargetAndNode(connPlan plan.SealedConnectionPlan, explicitNodeID string) (plan.HopSpec, string, error) {
	targetHop, ok := connPlan.Target()
	if !ok {
		return ZeroVal[plan.HopSpec](), "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "target_hop"))
	}
	if explicitNodeID == "" {
		explicitNodeID = targetHop.NodeID()
	}
	return targetHop, explicitNodeID, nil
}

// BuildForwardBindingParams 为隧道转发门控绑定生成规范化的只读参数映射，
// 强制纳入 ForwardBindOptions（gateway_ports / stream_local_bind_unlink / stream_local_bind_mask；
// 三字段未覆写时均输出 "default"，与显式覆写值区分）锁定两步审批防篡改。
func BuildForwardBindingParams(spec ports.ForwardSpec, targetHop plan.HopSpec, bindOpts ports.ForwardBindOptions) map[string]string {
	if !bindOpts.IsValid() {
		bindOpts = ports.DefaultForwardBindOptions()
	}
	gwVal := "default"
	if bindOpts.GatewayPorts().IsSet() {
		gwVal = bindOpts.GatewayPorts().String()
	}
	unlinkVal := "default"
	if u, ok := bindOpts.StreamLocalBindUnlink().Get(); ok {
		unlinkVal = strconv.FormatBool(u)
	}
	maskVal := "default"
	if m, ok := bindOpts.StreamLocalBindMask().Get(); ok && m.IsValid() {
		maskVal = m.String()
	}
	afVal := "default"
	if bindOpts.AddressFamily().IsSet() {
		afVal = bindOpts.AddressFamily().String()
	}
	params := map[string]string{
		"user":                     targetHop.Username().String(),
		"gateway_ports":            gwVal,
		"stream_local_bind_unlink": unlinkVal,
		"stream_local_bind_mask":   maskVal,
		"address_family":           afVal,
	}
	if root, ok := bindOpts.ConfineUnixRoot().Get(); ok && root.IsValid() {
		params["confine_unix_root"] = root.String()
	}
	AppendForwardSpecBindingParams(params, spec, "direction", "local_unit", "remote_unit")
	return params
}

// AppendForwardSpecBindingParams 将 ForwardSpec 的全维度端点与 TUN 拓扑字段写入门控绑定参数映射，
// 供 StartForward 与 ControlMux(-O forward/cancel) 共享复用，防止两步审批 Round-2 替换转发目标端或 TUN 单元。
func AppendForwardSpecBindingParams(params map[string]string, spec ports.ForwardSpec, dirKey, tunLocalKey, tunRemoteKey string) {
	AppendPrefixedForwardSpecParams(params, "", spec, dirKey, tunLocalKey, tunRemoteKey)
}

// AppendPrefixedForwardSpecParams 按可选前缀写入 ForwardSpec 的完整拓扑参数（供批量 -O forward/cancel 确定性绑定复用）。
func AppendPrefixedForwardSpecParams(params map[string]string, prefix string, spec ports.ForwardSpec, dirKey, tunLocalKey, tunRemoteKey string) {
	params[prefix+dirKey] = spec.Direction().String()
	params[prefix+"bind_addr"] = spec.BindAddr()
	if spec.BindKind().IsValid() {
		params[prefix+"bind_kind"] = spec.BindKind().String()
	}
	if spec.TargetKind().IsValid() {
		params[prefix+"target_kind"] = spec.TargetKind().String()
	}
	if spec.TargetAddr() != "" {
		params[prefix+"target_addr"] = spec.TargetAddr()
	}
	if spec.IsReverseDynamic() {
		params[prefix+"reverse_dynamic"] = "true"
	}
	if ts, ok := spec.TUN().Get(); ok && ts.IsValid() {
		params[prefix+"tun_mode"] = ts.Mode().String()
		params[prefix+tunLocalKey] = strconv.FormatUint(uint64(ts.LocalUnit()), 10)
		params[prefix+tunRemoteKey] = strconv.FormatUint(uint64(ts.RemoteUnit()), 10)
	}
}

// DefaultForwardRisk 返回转发方向与绑定策略的默认风险等级：
// -R（含反向动态 SOCKS5，客户端本机解析存在 SSRF 风险）/-D/TUN 转发恒为高危；
// 本地转发仅在回环 TCP 绑定或仅属主 Unix 掩码下保持中等风险，
// 凡启用非回环 TCP 绑定或放宽 Unix 非属主权限位（filePerm&0o077 != 0）均单调升至 security.RiskDangerous。
func DefaultForwardRisk(spec ports.ForwardSpec, bindOpts ports.ForwardBindOptions) security.RiskLevel {
	if spec.IsReverseDynamic() || spec.Direction() != ports.ForwardLocal {
		return security.RiskDangerous
	}
	switch spec.BindKind() {
	case ports.ForwardEndpointUnix:
		if m, ok := bindOpts.StreamLocalBindMask().Get(); ok && m.IsValid() {
			if (^m.Value() & 0o077) != 0 {
				return security.RiskDangerous
			}
		}
		return security.RiskModerate
	case ports.ForwardEndpointTCP:
		return classifyLocalTCPBindRisk(spec.BindAddr(), bindOpts.GatewayPorts())
	default:
		return security.RiskDangerous
	}
}

func classifyLocalTCPBindRisk(raw string, gw option.GatewayPortsMode) security.RiskLevel {
	if gw == option.GatewayPortsYes {
		return security.RiskDangerous
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return security.RiskDangerous
	}
	if strings.EqualFold(host, "localhost") {
		return security.RiskModerate
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return security.RiskDangerous
	}
	return security.RiskModerate
}

// NormalizeShellProbeResult 对 2 阶段远端 Shell 探针原始结果执行二次失败关闭校验并重构造规范快照。
func NormalizeShellProbeResult(raw ports.ShellProbeResult) (ports.ShellProbeResult, error) {
	if !raw.IsValid() || !raw.Dialect().IsValid() || !raw.Interpreter().IsValid() || !raw.LaunchProfile().IsValid() || raw.Dialect() == execution.DialectUnknown || (raw.ProbeStage() != 1 && raw.ProbeStage() != 2) {
		return ZeroVal[ports.ShellProbeResult](), domi18n.EF(ErrInvalidProbeResult, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "probe_stage"), domi18n.Int("value", int(raw.ProbeStage())))
	}
	norm, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{Dialect: raw.Dialect(), Interpreter: raw.Interpreter(), OSFamily: raw.OSFamily(), ProbeStage: raw.ProbeStage(), RawBanner: raw.RawBanner()})
	if err != nil {
		return ZeroVal[ports.ShellProbeResult](), domi18n.WrapSentinel(ErrInvalidProbeResult, err)
	}
	return norm, nil
}

// ExpandControlPath 展开 ControlPath 模板占位符（%r/%h/%p/%l/%u/%i/%j/%C）与前导 ~/；
// 对任何无法展开的前导 ~（含 Env 缺失、HomeDir 为空、~user 或字面量 ~）一律严格失败关闭。
func ExpandControlPath(targetHop plan.HopSpec, spec option.ControlPathSpec, env ports.EnvPort) (pathalg.LocalSourcePath, error) {
	if !spec.IsEnabled() {
		return ZeroVal[pathalg.LocalSourcePath](), domi18n.EF(ErrControlMasterDisabled, domi18n.KeyUCSessMuxDisabledInfo, domi18n.Str("mode", "unset"))
	}
	raw := spec.String()
	tokCtx := option.TokenContext{
		TargetHost: targetHop.Endpoint().Host().String(), Port: targetHop.Endpoint().Port(), RemoteUser: targetHop.Username().String(),
		OriginalHost: targetHop.OriginalHost().String(), JumpHost: ExtractJumpHostForPercentJ(targetHop),
	}
	if env != nil {
		if id, err := env.LookupLocalIdentity(); err == nil && id.IsValid() {
			tokCtx = id.ApplyToTokenContext(tokCtx)
		}
	}
	if !spec.IsLiteral() {
		expanded, err := option.ExpandPathTokens(raw, tokCtx)
		if err != nil {
			return ZeroVal[pathalg.LocalSourcePath](), domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		raw = expanded
	}
	if strings.HasPrefix(raw, "~") {
		home, hErr := pathalg.ParseLocalSourcePath(tokCtx.HomeDir)
		if (!strings.HasPrefix(raw, "~/") && !strings.HasPrefix(raw, `~\`)) || hErr != nil || !home.IsAbs() {
			return ZeroVal[pathalg.LocalSourcePath](), domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessControlTilde, domi18n.BoundStr("path", raw))
		}
		raw = strings.TrimRight(tokCtx.HomeDir, `/\`) + raw[1:]
	}
	p, err := pathalg.ParseLocalSourcePath(raw)
	if err != nil {
		return ZeroVal[pathalg.LocalSourcePath](), domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_socket_path"), domi18n.BoundStr("value", raw))
	}
	return p, nil
}

// ExtractJumpHostForPercentJ 严格遵循 RFC §3.6 与 option/solver.go：
// 仅在 ProxyJumpChain 激活时返回末跳规范主机名，其余路由（ProxyUnset/ProxyDisabled/ProxyCommandSpec）一律返回空串。
func ExtractJumpHostForPercentJ(targetHop plan.HopSpec) string {
	switch route := targetHop.Transport().ProxyRoute().(type) {
	case *option.ProxyJumpChain:
		if route.IsValid() {
			hops := route.Hops().Slice()
			return hops[len(hops)-1].Host()
		}
	case nil, *option.ProxyUnset, *option.ProxyDisabled, *option.ProxyCommandSpec:
		return ""
	default:
		return ""
	}
	return ""
}

// VerifyDialedMuxConn 核验复用 ControlMaster 返回连接的存活态及 (HopDigest, Endpoint) 身份精确匹配，失配即关闭并失败关闭报错。
func VerifyDialedMuxConn(conn ports.TransportConn, leafDigest plan.HopDigest, ep netaddr.Endpoint) (ports.TransportConn, bool, error) {
	if conn == nil || !conn.IsAlive() || !conn.HopDigest().Equal(leafDigest) || !conn.Endpoint().Equal(ep) {
		_ = CloseClosers(conn)
		return nil, false, domi18n.WrapSentinel(ErrMuxMasterUnavailable, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "mux_conn")))
	}
	return conn, true, nil
}

// ConfirmMuxMaster 在 ask/autoask 策略下经 InteractionPort 向操作员请求 ControlMaster 确认，无交互终端或拒绝均失败关闭。
func ConfirmMuxMaster(ctx context.Context, interaction ports.InteractionPort, nodeID string, bodyMsg domi18n.Message) error {
	if interaction == nil || !interaction.CanInteract() {
		return domi18n.WrapS(ErrMuxMasterUnavailable, ports.ErrInteractionUnavailable, domi18n.KeyUCSessMuxAskNeedsTTY)
	}
	tMsg := domi18n.NewMessage(domi18n.KeyInteractMuxConfirmTitle)
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Title: tMsg.Canonical(), Message: bodyMsg.Canonical(), Subject: nodeID, Risk: security.RiskModerate, TitleMessage: algebraic.Some(tMsg), BodyMessage: algebraic.Some(bodyMsg)})
	if err != nil {
		return err
	}
	if verdict, err := interaction.Confirm(ctx, cReq); err != nil {
		return domi18n.WrapSentinel(ErrMuxMasterUnavailable, err)
	} else if !verdict.Allowed() {
		return domi18n.EF(ErrMuxMasterUnavailable, domi18n.KeyUCSessMuxRejected)
	}
	return nil
}

// ConfirmAutoAskMuxAttach 在 autoask 客户端透明附着前先探测主进程存活，再请求操作员交互确认。
func ConfirmAutoAskMuxAttach(ctx context.Context, muxPort ports.MuxSocketPort, interaction ports.InteractionPort, sockPath pathalg.LocalSourcePath, nodeID string) (bool, error) {
	resp, err := muxPort.Probe(ctx, sockPath)
	if errors.Is(err, ports.ErrNotFound) || errors.Is(err, ports.ErrMuxUnavailable) {
		return false, nil
	}
	if err != nil || !resp.IsValid() || !resp.Alive() {
		return false, err
	}
	err = ConfirmMuxMaster(ctx, interaction, nodeID, domi18n.NewMessage(domi18n.KeyInteractMuxAttachBody))
	return err == nil, err
}
