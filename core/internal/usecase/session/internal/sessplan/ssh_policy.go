package sessplan

import (
	"net"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

// SSHPolicyPlanData 封装从 option.EffectivePolicy 投影得到的显式 CLI ssh 会话与转发激活规划数据。
type SSHPolicyPlanData struct {
	Forwards               []ports.ForwardSpec
	RemoteCommand          algebraic.Option[string]
	RequestTTY             TTYMode
	SessionType            option.SessionTypeMode
	EscapeChar             option.EscapeCharSpec
	SetEnv                 map[string]string
	StdinNull              bool
	ExitOnForwardFailure   bool
	ForkAfterAuth          bool
	AutoSpawnControlMaster bool
}

// BuildSSHPolicyPlan 将持久化 option.EffectivePolicy 投影为显式 CLI ssh 激活规划：
//   - 投影 ForkAfterAuth 与仅限显式 CLI 的 AutoSpawnControlMaster（ControlMaster ∈ {auto,autoask,yes,ask} 且 ControlPersist 启用）；
//   - 投影 LocalForward/RemoteForward（含 -R 反向动态）/DynamicForward（含 -D Unix）/Tunnel+TunnelDevice 为强类型 []ports.ForwardSpec
//     （遵守 ClearAllForwardings；本地 GatewayPorts 仅作用于 -L/-D，绝不改写 -R 远端绑定）；
//   - 仅当未提供显式 CLI 命令且 SessionType!=none 时投影持久化 RemoteCommand（必要时按 targetHop+env 展开 % 令牌）。
func BuildSSHPolicyPlan(
	policy option.EffectivePolicy,
	hasExplicitCommand bool,
	targetHop algebraic.Option[plan.HopSpec],
	env ports.EnvPort,
) (SSHPolicyPlanData, error) {
	if !policy.IsValid() {
		return SSHPolicyPlanData{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "EffectivePolicy"))
	}
	forwards, err := projectPolicyForwards(policy)
	if err != nil {
		return SSHPolicyPlanData{}, err
	}
	rcOpt, err := projectPolicyRemoteCommand(policy, hasExplicitCommand, targetHop, env)
	if err != nil {
		return SSHPolicyPlanData{}, err
	}
	ttyMode, err := mapOptionRequestTTY(policy.RequestTTY())
	if err != nil {
		return SSHPolicyPlanData{}, err
	}
	return SSHPolicyPlanData{
		Forwards:               forwards,
		RemoteCommand:          rcOpt,
		RequestTTY:             ttyMode,
		SessionType:            policy.SessionType(),
		EscapeChar:             policy.EscapeChar(),
		SetEnv:                 policy.SetEnv().Map(),
		StdinNull:              policy.StdinNull(),
		ExitOnForwardFailure:   policy.ExitOnForwardFailure(),
		ForkAfterAuth:          policy.ForkAfterAuthentication(),
		AutoSpawnControlMaster: shouldAutoSpawnControlMaster(policy.Control()),
	}, nil
}

func shouldAutoSpawnControlMaster(cp option.ControlPolicy) bool {
	if !cp.IsEnabled() || !cp.EffectivePersist().IsEnabled() {
		return false
	}
	switch cp.EffectiveMaster() {
	case option.ControlMasterAuto, option.ControlMasterAutoAsk, option.ControlMasterYes, option.ControlMasterAsk:
		return true
	default:
		return false
	}
}

func projectPolicyForwards(policy option.EffectivePolicy) ([]ports.ForwardSpec, error) {
	gw := policy.GatewayPorts()
	var out []ports.ForwardSpec
	for _, lf := range policy.LocalForwards().Items() {
		fs, err := projectDirectedForward(ports.ForwardLocal, lf, gw)
		if err != nil {
			return nil, err
		}
		out = append(out, fs)
	}
	for _, rf := range policy.RemoteForwards().Items() {
		fs, err := projectDirectedForward(ports.ForwardRemote, rf, option.GatewayPortsUnset)
		if err != nil {
			return nil, err
		}
		out = append(out, fs)
	}
	for _, df := range policy.DynamicForwards().Items() {
		fs, err := projectDynamicForward(df, gw)
		if err != nil {
			return nil, err
		}
		out = append(out, fs)
	}
	if tunOpt, err := projectTunnelForward(policy.Tunnel(), policy.TunnelDevice()); err != nil {
		return nil, err
	} else if fs, ok := tunOpt.Get(); ok {
		out = append(out, fs)
	}
	return out, nil
}

func projectDirectedForward(dir ports.ForwardDirection, spec option.ForwardSpec, gw option.GatewayPortsMode) (ports.ForwardSpec, error) {
	if !spec.IsValid() {
		return ZeroVal[ports.ForwardSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardSpec"))
	}
	if spec.IsDynamic() {
		if dir != ports.ForwardRemote {
			return ZeroVal[ports.ForwardSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardSpec"))
		}
		bindKind, bindAddr := projectRemoteBindEndpoint(spec.Bind())
		fs, err := ports.NewTypedForwardSpec(ports.ForwardRemote, bindKind, bindAddr, ports.ForwardEndpointInvalid, "")
		if err != nil {
			return ZeroVal[ports.ForwardSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return fs, nil
	}
	var bindKind ports.ForwardEndpointKind
	var bindAddr string
	if dir == ports.ForwardRemote {
		bindKind, bindAddr = projectRemoteBindEndpoint(spec.Bind())
	} else {
		bindKind, bindAddr = projectLocalBindEndpoint(spec.Bind(), gw)
	}
	destKind, destAddr := projectDestEndpoint(spec.Dest())
	fs, err := ports.NewTypedForwardSpec(dir, bindKind, bindAddr, destKind, destAddr)
	if err != nil {
		return ZeroVal[ports.ForwardSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return fs, nil
}

func projectDynamicForward(ep option.ForwardEndpoint, gw option.GatewayPortsMode) (ports.ForwardSpec, error) {
	if !ep.IsValid() {
		return ZeroVal[ports.ForwardSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DynamicForward"))
	}
	bindKind, bindAddr := projectLocalBindEndpoint(ep, gw)
	fs, err := ports.NewTypedForwardSpec(ports.ForwardDynamic, bindKind, bindAddr, ports.ForwardEndpointInvalid, "")
	if err != nil {
		return ZeroVal[ports.ForwardSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return fs, nil
}

func projectDestEndpoint(ep option.ForwardEndpoint) (ports.ForwardEndpointKind, string) {
	if ep.IsUnix() {
		return ports.ForwardEndpointUnix, ep.SocketPath()
	}
	return ports.ForwardEndpointTCP, net.JoinHostPort(ep.Host(), strconv.Itoa(int(ep.Port())))
}

// projectLocalBindEndpoint 仅用于客户端本地监听（-L / -D），按客户端 GatewayPorts 策略投影回环或通配地址。
func projectLocalBindEndpoint(ep option.ForwardEndpoint, gw option.GatewayPortsMode) (ports.ForwardEndpointKind, string) {
	if ep.IsUnix() {
		return ports.ForwardEndpointUnix, ep.SocketPath()
	}
	portStr := strconv.Itoa(int(ep.Port()))
	host := ep.Host()
	switch {
	case !ep.HasHost():
		if gw == option.GatewayPortsYes {
			host = "0.0.0.0"
		} else {
			host = "127.0.0.1"
		}
	case ep.IsWildcard():
		if gw == option.GatewayPortsNo || gw == option.GatewayPortsUnset {
			host = "127.0.0.1"
		} else {
			host = "0.0.0.0"
		}
	}
	return ports.ForwardEndpointTCP, net.JoinHostPort(host, portStr)
}

// projectRemoteBindEndpoint 专用于远端监听（-R ForwardRemote），绝不读取客户端本地 GatewayPorts：
// 无主机默认绑定远端回环 127.0.0.1，通配符投影为 ":port"（RFC 4254 空主机通配请求），显式主机原样保留。
func projectRemoteBindEndpoint(ep option.ForwardEndpoint) (ports.ForwardEndpointKind, string) {
	if ep.IsUnix() {
		return ports.ForwardEndpointUnix, ep.SocketPath()
	}
	portStr := strconv.Itoa(int(ep.Port()))
	switch {
	case !ep.HasHost():
		return ports.ForwardEndpointTCP, "127.0.0.1:" + portStr
	case ep.IsWildcard():
		return ports.ForwardEndpointTCP, ":" + portStr
	default:
		return ports.ForwardEndpointTCP, net.JoinHostPort(ep.Host(), portStr)
	}
}

func projectTunnelForward(mode option.TunnelMode, dev option.TunnelDeviceSpec) (algebraic.Option[ports.ForwardSpec], error) {
	var tunMode ports.TUNMode
	switch mode {
	case option.TunnelUnset, option.TunnelNo:
		return algebraic.None[ports.ForwardSpec](), nil
	case option.TunnelPointToPoint, option.TunnelYes:
		tunMode = ports.TUNModePointToPoint
	case option.TunnelEthernet:
		tunMode = ports.TUNModeEthernet
	default:
		return algebraic.None[ports.ForwardSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Tunnel"))
	}
	if !dev.IsValid() {
		dev = option.DefaultTunnelDeviceSpec()
	}
	spec, err := ports.NewTUNSpec(tunMode, mapTunnelUnit(dev.LocalUnit()), mapTunnelUnit(dev.RemoteUnit()))
	if err != nil {
		return algebraic.None[ports.ForwardSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	fs, err := ports.NewForwardTUNSpec(spec)
	if err != nil {
		return algebraic.None[ports.ForwardSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return algebraic.Some(fs), nil
}

func mapTunnelUnit(u uint32) uint32 {
	if u == option.TunnelIDAny {
		return ports.TUNUnitAny
	}
	return u
}

func projectPolicyRemoteCommand(
	policy option.EffectivePolicy,
	hasExplicitCommand bool,
	targetHop algebraic.Option[plan.HopSpec],
	env ports.EnvPort,
) (algebraic.Option[string], error) {
	if hasExplicitCommand || policy.SessionType() == option.SessionTypeNone {
		return algebraic.None[string](), nil
	}
	rc, ok := policy.RemoteCommand().Get()
	if !ok || !rc.IsEnabled() {
		return algebraic.None[string](), nil
	}
	raw := rc.String()
	if hop, hasHop := targetHop.Get(); hasHop && hop.IsValid() && strings.ContainsRune(raw, '%') {
		expanded, err := expandHopCommandTokens(raw, hop, env)
		if err != nil {
			return algebraic.None[string](), err
		}
		raw = expanded
	}
	return algebraic.Some(raw), nil
}

func expandHopCommandTokens(raw string, targetHop plan.HopSpec, env ports.EnvPort) (string, error) {
	tokCtx := option.TokenContext{
		TargetHost:   targetHop.Endpoint().Host().String(),
		Port:         targetHop.Endpoint().Port(),
		RemoteUser:   targetHop.Username().String(),
		OriginalHost: targetHop.OriginalHost().String(),
		JumpHost:     ExtractJumpHostForPercentJ(targetHop),
	}
	if env != nil {
		if id, err := env.LookupLocalIdentity(); err == nil && id.IsValid() {
			tokCtx = id.ApplyToTokenContext(tokCtx)
		}
	}
	expanded, err := option.ExpandTokens(raw, tokCtx)
	if err != nil {
		return "", domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_command"))
	}
	return expanded, nil
}

func mapOptionRequestTTY(m option.RequestTTYMode) (TTYMode, error) {
	switch m {
	case option.RequestTTYUnset:
		return TTYUnset, nil
	case option.RequestTTYAuto:
		return TTYAuto, nil
	case option.RequestTTYYes:
		return TTYYes, nil
	case option.RequestTTYNo:
		return TTYNo, nil
	case option.RequestTTYForce:
		return TTYForce, nil
	default:
		return TTYUnset, ErrInvalidRequestTTY
	}
}
