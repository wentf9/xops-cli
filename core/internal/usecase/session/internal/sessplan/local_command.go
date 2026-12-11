package sessplan

import (
	"context"
	"crypto/sha256"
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
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	localCommandDigestTag             = "xops.session.local_command.v1"
	maxTunnelDeviceNameLen            = 32
	DefaultLocalCommandMaxOutputBytes = uint64(1 << 20)
)

type ExecutablePathResolver interface {
	LookPath(file string) (string, error)
}

type LocalCommandPlan struct {
	Template       option.CommandTemplate
	RawTemplate    string
	FrozenExecPath string
	AuditCommand   string
	BaseTokenCtx   option.TokenContext
	PreCheckTexts  []string
	BindingDigest  security.Digest
}

func BuildHopTokenContext(targetHop plan.HopSpec, env ports.EnvPort) option.TokenContext {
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
	return tokCtx
}

func BuildEnvLookup(env ports.EnvPort) func(string) (string, bool) {
	if env == nil {
		return nil
	}
	return env.LookupEnv
}

func PrepareLocalCommand(
	cmd option.SanitizedCmd,
	targetHop plan.HopSpec,
	env ports.EnvPort,
	proc ports.ProcessPort,
	explicitResolver func(string) (string, error),
) (LocalCommandPlan, error) {
	rawCmd := cmd.String()
	tpl, err := option.ParseLocalCommandTemplate(cmd)
	if err != nil {
		return LocalCommandPlan{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	baseCtx := BuildHopTokenContext(targetHop, env)
	baseCtx.TunnelDevice = "NONE"
	lookupEnv := BuildEnvLookup(env)
	arg0, err := tpl.ExpandExecutable(baseCtx, lookupEnv)
	if err != nil {
		return LocalCommandPlan{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	frozenExec, err := freezeAbsoluteExecutable(arg0, proc, explicitResolver)
	if err != nil {
		return LocalCommandPlan{}, err
	}
	preArgv, err := tpl.Expand(baseCtx, lookupEnv)
	if err != nil {
		return LocalCommandPlan{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	preArgv[0] = frozenExec
	sum := sha256.Sum256([]byte(localCommandDigestTag + "\x00" + frozenExec + "\x00" + rawCmd))
	return LocalCommandPlan{
		Template:       tpl,
		RawTemplate:    rawCmd,
		FrozenExecPath: frozenExec,
		AuditCommand:   strings.Join(preArgv, " "),
		BaseTokenCtx:   baseCtx,
		PreCheckTexts:  buildLocalCommandCheckTexts(rawCmd, frozenExec, preArgv),
		BindingDigest:  security.DigestFromSHA256(sum),
	}, nil
}

func freezeAbsoluteExecutable(raw string, proc ports.ProcessPort, explicitResolver func(string) (string, error)) (string, error) {
	if p, err := pathalg.ParseLocalSourcePath(raw); err == nil && p.IsAbs() {
		return p.String(), nil
	}
	if strings.ContainsAny(raw, `/\`) {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessLocalCmdExecNotAbs)
	}
	var resolved string
	var rErr error
	switch {
	case explicitResolver != nil:
		resolved, rErr = explicitResolver(raw)
	case proc != nil:
		if lr, ok := proc.(ExecutablePathResolver); ok {
			resolved, rErr = lr.LookPath(raw)
		} else {
			return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessLocalCmdExecNotAbs)
		}
	default:
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessLocalCmdExecNotAbs)
	}
	if rErr != nil {
		return "", domi18n.WrapS(ErrInvalidRequest, rErr, domi18n.KeyUCSessLocalCmdExecNotAbs)
	}
	rp, pErr := pathalg.ParseLocalSourcePath(resolved)
	if pErr != nil || !rp.IsAbs() {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessLocalCmdExecNotAbs)
	}
	return rp.String(), nil
}

func ValidateLocalCommandTunnelDevice(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "NONE" {
		return "NONE", nil
	}
	if len(trimmed) > maxTunnelDeviceNameLen || !isASCIIAlphaNum(trimmed[0]) {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessLocalCmdBadTunnelDev)
	}
	for i := 1; i < len(trimmed); i++ {
		c := trimmed[i]
		if !isASCIIAlphaNum(c) && c != '_' && c != '-' && c != '.' {
			return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessLocalCmdBadTunnelDev)
		}
	}
	return trimmed, nil
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func ExpandFinalLocalCommand(lcPlan LocalCommandPlan, tunnelDevice string, env ports.EnvPort) ([]string, []string, error) {
	safeDev, err := ValidateLocalCommandTunnelDevice(tunnelDevice)
	if err != nil {
		return nil, nil, err
	}
	tokCtx := lcPlan.BaseTokenCtx
	tokCtx.TunnelDevice = safeDev
	argv, err := lcPlan.Template.Expand(tokCtx, BuildEnvLookup(env))
	if err != nil {
		return nil, nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "local_command"))
	}
	argv[0] = lcPlan.FrozenExecPath
	return argv, buildLocalCommandCheckTexts(lcPlan.RawTemplate, lcPlan.FrozenExecPath, argv), nil
}

func buildLocalCommandCheckTexts(rawTemplate, frozenExec string, argv []string) []string {
	joined := strings.Join(argv, " ")
	out := []string{joined, frozenExec}
	if rawTemplate != "" && rawTemplate != joined {
		out = append(out, rawTemplate)
	}
	if base := lastPathComponent(frozenExec); base != "" && base != frozenExec {
		alt := make([]string, len(argv))
		copy(alt, argv)
		alt[0] = base
		out = append(out, strings.Join(alt, " "))
	}
	return out
}

func lastPathComponent(p string) string {
	idx := strings.LastIndexAny(p, `/\`)
	if idx < 0 || idx+1 >= len(p) {
		return p
	}
	return p[idx+1:]
}

func ExpandStdioForwardTarget(rawTemplate string, targetHop plan.HopSpec) (netaddr.HostPort, error) {
	trimmed := strings.TrimSpace(rawTemplate)
	if trimmed == "" {
		return algebraic.Zero[netaddr.HostPort](), domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessStdioTargetInvalid, domi18n.BoundStr("target", rawTemplate))
	}
	expanded, err := expandStdioPercentTokens(trimmed, targetHop.Endpoint().Host().String(), strconv.Itoa(int(targetHop.Endpoint().Port())))
	if err != nil {
		return algebraic.Zero[netaddr.HostPort](), err
	}
	hp, err := netaddr.ParseHostPort(expanded)
	if err != nil {
		return algebraic.Zero[netaddr.HostPort](), domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyUCSessStdioTargetInvalid, domi18n.BoundStr("target", rawTemplate))
	}
	return hp, nil
}

func expandStdioPercentTokens(raw, host, port string) (string, error) {
	var b strings.Builder
	b.Grow(len(raw) + len(host))
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			b.WriteByte(raw[i])
			continue
		}
		if i+1 >= len(raw) {
			return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessStdioTargetInvalid, domi18n.BoundStr("target", raw))
		}
		i++
		switch raw[i] {
		case '%':
			b.WriteByte('%')
		case 'h':
			needBrackets := strings.ContainsRune(host, ':') && (b.Len() == 0 || b.String()[b.Len()-1] != '[') && i+1 < len(raw) && raw[i+1] == ':'
			if needBrackets {
				b.WriteByte('[')
				b.WriteString(host)
				b.WriteByte(']')
			} else {
				b.WriteString(host)
			}
		case 'p':
			b.WriteString(port)
		default:
			return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessStdioTargetInvalid, domi18n.BoundStr("target", raw))
		}
	}
	return b.String(), nil
}

func IsValidSubsystemName(name string) bool {
	return execution.IsValidSubsystemName(name)
}

func EmitDiagnostic(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	opstream.EmitDiagnostic(ctx, sink, level, scope, hostLabel, msg)
}

func BuildLocalCommandGateReq(
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	lcPlan LocalCommandPlan,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	stream *events.OperationStream,
) (gate.GateRequest[security.CapExecute], error) {
	return BuildGateReq[security.CapExecute](GateReqInput{
		Plan:         connPlan,
		TargetHop:    targetHop,
		NodeID:       nodeID,
		Action:       "local_command",
		Summary:      "local_command " + lcPlan.FrozenExecPath,
		AuditCommand: lcPlan.AuditCommand,
		Risk:         security.RiskDangerous.Join(risk.OrElse(security.RiskSafe)),
		CmdDigest:    algebraic.Some(lcPlan.BindingDigest),
		CommandTexts: lcPlan.PreCheckTexts,
		Params:       map[string]string{"user": targetHop.Username().String(), "local_command_exec": lcPlan.FrozenExecPath},
		Approver:     approver,
		Stream:       stream,
	})
}
