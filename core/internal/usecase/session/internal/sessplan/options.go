package sessplan

import (
	"context"
	"errors"
	"net"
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
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultTTYTerm               = "xterm-256color"
	DefaultTTYCols        uint16 = 80
	DefaultTTYRows        uint16 = 24
	OutputChunkMaxSize           = 32 * 1024
	DefaultPTYBufferBytes        = 1 << 20
	MaxPTYBufferBytes            = 16 << 20
	DefaultPTYReadBytes          = 64 << 10
)

type TTYDecision struct {
	RequestPTY     bool
	UseRawTerminal bool
}

func ResolveTTYDecision(mode option.RequestTTYMode, isShell, cmdPTY, localInteractive bool) TTYDecision {
	switch mode {
	case option.RequestTTYYes:
		return TTYDecision{RequestPTY: localInteractive, UseRawTerminal: localInteractive}
	case option.RequestTTYForce:
		return TTYDecision{RequestPTY: true, UseRawTerminal: localInteractive}
	case option.RequestTTYAuto:
		ok := (isShell || cmdPTY) && localInteractive
		return TTYDecision{RequestPTY: ok, UseRawTerminal: ok}
	case option.RequestTTYUnset:
		return TTYDecision{RequestPTY: cmdPTY || (isShell && localInteractive), UseRawTerminal: (cmdPTY || isShell) && localInteractive}
	case option.RequestTTYNo:
		return TTYDecision{}
	default:
		return TTYDecision{}
	}
}

func ValidateScriptTTY(cmd execution.CommandPlan, tty option.RequestTTYMode) error {
	return ValidateScriptKindTTY(cmd.Kind(), cmd.PTY(), tty)
}

func ValidateScriptKindTTY(kind execution.PlanKind, pty bool, tty option.RequestTTYMode) error {
	if kind == execution.PlanKindScript && (pty || tty == option.RequestTTYYes || tty == option.RequestTTYForce) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "PTY/RequestTTY"))
	}
	return nil
}

func ValidateScriptStdin(cmd execution.CommandPlan, hasStdin bool) error {
	return ValidateScriptKindStdin(cmd.Kind(), hasStdin)
}

func ValidateScriptKindStdin(kind execution.PlanKind, hasStdin bool) error {
	if kind == execution.PlanKindScript && hasStdin {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "Stdin"))
	}
	return nil
}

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

func BuildPTYRequest(termName string, sz ports.TerminalSize) (ports.PTYRequest, error) {
	if !sz.IsValid() {
		var err error
		if sz, err = ports.NewTerminalSize(DefaultTTYCols, DefaultTTYRows); err != nil {
			return algebraic.Zero[ports.PTYRequest](), err
		}
	}
	if req, err := ports.NewPTYRequest(termName, sz); err == nil {
		return req, nil
	}
	return ports.NewPTYRequest(DefaultTTYTerm, sz)
}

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

func FilterSendEnv(targetHop plan.HopSpec, env ports.EnvPort) map[string]string {
	return opstream.FilterSendEnv(targetHop, env)
}

func ResolvePlanTargetAndNode(connPlan plan.SealedConnectionPlan, explicitNodeID string) (plan.HopSpec, string, error) {
	targetHop, ok := connPlan.Target()
	if !ok {
		return algebraic.Zero[plan.HopSpec](), "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "target_hop"))
	}
	if explicitNodeID == "" {
		explicitNodeID = targetHop.NodeID()
	}
	return targetHop, explicitNodeID, nil
}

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

func AppendForwardSpecBindingParams(params map[string]string, spec ports.ForwardSpec, dirKey, tunLocalKey, tunRemoteKey string) {
	AppendPrefixedForwardSpecParams(params, "", spec, dirKey, tunLocalKey, tunRemoteKey)
}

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
	if err != nil || !netaddr.IsLoopbackBindHost(host) {
		return security.RiskDangerous
	}
	return security.RiskModerate
}

func NormalizeShellProbeResult(raw ports.ShellProbeResult) (ports.ShellProbeResult, error) {
	return cmdbind.NormalizeShellProbeResult(raw, ErrInvalidProbeResult)
}

func ExpandControlPath(targetHop plan.HopSpec, spec option.ControlPathSpec, env ports.EnvPort) (pathalg.LocalSourcePath, error) {
	if !spec.IsEnabled() {
		return algebraic.Zero[pathalg.LocalSourcePath](), domi18n.EF(ErrControlMasterDisabled, domi18n.KeyUCSessMuxDisabledInfo, domi18n.Str("mode", "unset"))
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
			return algebraic.Zero[pathalg.LocalSourcePath](), domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonPathTemplateFailed, domi18n.BoundStr("target", raw))
		}
		raw = expanded
	}
	if strings.HasPrefix(raw, "~") {
		home, hErr := pathalg.ParseLocalSourcePath(tokCtx.HomeDir)
		if (!strings.HasPrefix(raw, "~/") && !strings.HasPrefix(raw, `~\`)) || hErr != nil || !home.IsAbs() {
			return algebraic.Zero[pathalg.LocalSourcePath](), domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessControlTilde, domi18n.BoundStr("path", raw))
		}
		raw = strings.TrimRight(tokCtx.HomeDir, `/\`) + raw[1:]
	}
	p, err := pathalg.ParseLocalSourcePath(raw)
	if err != nil {
		return algebraic.Zero[pathalg.LocalSourcePath](), domi18n.WrapS(
			ErrInvalidRequest,
			err,
			domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "control_socket_path"),
			domi18n.BoundStr("value", raw),
		)
	}
	return p, nil
}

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

func VerifyDialedMuxConn(conn ports.TransportConn, leafDigest plan.HopDigest, ep netaddr.Endpoint) (ports.TransportConn, bool, error) {
	if conn == nil || !conn.IsAlive() || !conn.HopDigest().Equal(leafDigest) || !conn.Endpoint().Equal(ep) {
		_ = CloseClosers(conn)
		return nil, false, domi18n.WrapSentinel(ErrMuxMasterUnavailable, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "mux_conn")))
	}
	return conn, true, nil
}

func ConfirmMuxMaster(ctx context.Context, interaction ports.InteractionPort, nodeID string, bodyMsg domi18n.Message) error {
	if interaction == nil || !interaction.CanInteract() {
		return domi18n.WrapS(ErrMuxMasterUnavailable, ports.ErrInteractionUnavailable, domi18n.KeyUCSessMuxAskNeedsTTY)
	}
	tMsg := domi18n.NewMessage(domi18n.KeyInteractMuxConfirmTitle)
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:        tMsg.Canonical(),
		Message:      bodyMsg.Canonical(),
		Subject:      nodeID,
		Risk:         security.RiskModerate,
		TitleMessage: algebraic.Some(tMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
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
