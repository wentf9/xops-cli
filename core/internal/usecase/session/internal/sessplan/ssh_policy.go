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
	Forwards             []ports.ForwardSpec
	RemoteCommand        algebraic.Option[string]
	RequestTTY           TTYMode
	SessionType          option.SessionTypeMode
	SetEnv               map[string]string
	StdinNull            bool
	ExitOnForwardFailure bool
}

// BuildSSHPolicyPlan 将持久化 option.EffectivePolicy 投影为显式 CLI ssh 激活规划：
//   - 对 ForkAfterAuthentication==true 一律按 Go 多协程运行时边界严格失败关闭（ErrInvalidRequest + ports.ErrUnsupported）；
//   - 投影 LocalForward/RemoteForward/DynamicForward/Tunnel+TunnelDevice 为强类型 []ports.ForwardSpec（遵守 ClearAllForwardings 与 GatewayPorts）；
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
	if policy.ForkAfterAuthentication() {
		return SSHPolicyPlanData{}, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "fork_after_authentication"))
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
		Forwards:             forwards,
		RemoteCommand:        rcOpt,
		RequestTTY:           ttyMode,
		SessionType:          policy.SessionType(),
		SetEnv:               policy.SetEnv().Map(),
		StdinNull:            policy.StdinNull(),
		ExitOnForwardFailure: policy.ExitOnForwardFailure(),
	}, nil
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
		fs, err := projectDirectedForward(ports.ForwardRemote, rf, gw)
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
		return ZeroVal[ports.ForwardSpec](), domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "reverse_dynamic_forward"))
	}
	bindKind, bindAddr := projectForwardEndpoint(spec.Bind(), true, gw)
	destKind, destAddr := projectForwardEndpoint(spec.Dest(), false, gw)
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
	if ep.IsUnix() {
		return ZeroVal[ports.ForwardSpec](), domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "dynamic_unix_forward"))
	}
	_, bindAddr := projectForwardEndpoint(ep, true, gw)
	fs, err := ports.NewForwardSpec(ports.ForwardDynamic, bindAddr, "")
	if err != nil {
		return ZeroVal[ports.ForwardSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return fs, nil
}

func projectForwardEndpoint(ep option.ForwardEndpoint, isBind bool, gw option.GatewayPortsMode) (ports.ForwardEndpointKind, string) {
	if ep.IsUnix() {
		return ports.ForwardEndpointUnix, ep.SocketPath()
	}
	portStr := strconv.Itoa(int(ep.Port()))
	if !isBind {
		return ports.ForwardEndpointTCP, net.JoinHostPort(ep.Host(), portStr)
	}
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
