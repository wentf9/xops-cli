package sessplan

import (
	"context"
	"crypto/sha256"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	localCommandDigestTag        = "xops.session.local_command.v1"
	maxTunnelDeviceNameLen       = 32
	maxSubsystemNameLen          = 256
	DefaultLocalCommandMaxOutput = uint64(1 << 20) // LocalCommand 默认有界输出上限 1 MiB
)

// ExecutablePathResolver 是 ports.ProcessPort 的具名可选扩展接口（零匿名断言），
// 用于在 LocalCommand 预授权阶段将非绝对命令名解析并冻结为绝对可执行路径（防 PATH TOCTOU）。
type ExecutablePathResolver interface {
	LookPath(file string) (string, error)
}

// LocalCommandPlan 封装 C2 LocalCommand 预授权阶段解析并冻结的不可变命令计划。
type LocalCommandPlan struct {
	Template       option.CommandTemplate
	RawTemplate    string
	FrozenExecPath string
	BaseTokenCtx   option.TokenContext
	PreCheckTexts  []string
	BindingDigest  security.Digest
}

// BuildHopTokenContext 基于目标跳板与可选 EnvPort 构造标准 OpenSSH TokenContext。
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

// BuildEnvLookup 将可选 EnvPort 适配为 optval 展开所需的环境变量查询函数。
func BuildEnvLookup(env ports.EnvPort) func(string) (string, bool) {
	if env == nil {
		return nil
	}
	return env.LookupEnv
}

// PrepareLocalCommand 执行 ADR-019 C2 阶段 1：词法分词校验、展开并冻结绝对可执行路径（防 PATH TOCTOU）、
// 构造门控预检 CommandTexts 与确定性命令摘要（严禁将原始命令文本暴露于审计参数中）。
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

// ValidateLocalCommandTunnelDevice 严格校验 LocalCommand %T 隧道设备名处于安全有界字符集内；
// 空串或 "NONE" 统一归一化为 "NONE"，任何空白、控制字符、前导 '-' 或注入元字符一律失败关闭。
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

// ExpandFinalLocalCommand 执行 ADR-019 C2 阶段 2：校验有界 %T、展开最终 argv、
// 强制钉死 argv[0] 为阶段 1 已冻结绝对路径（防 PATH TOCTOU）并生成阶段 2 黑名单复核文本集合。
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

// ExpandStdioForwardTarget 对 -W host:port 原始模板执行单遍无重叠 %h/%p/%% 展开并经 netaddr.ParseHostPort 强校验。
func ExpandStdioForwardTarget(rawTemplate string, targetHop plan.HopSpec) (netaddr.HostPort, error) {
	trimmed := strings.TrimSpace(rawTemplate)
	if trimmed == "" {
		return ZeroVal[netaddr.HostPort](), domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessStdioTargetInvalid, domi18n.BoundStr("target", rawTemplate))
	}
	expanded, err := expandStdioPercentTokens(trimmed, targetHop.Endpoint().Host().String(), strconv.Itoa(int(targetHop.Endpoint().Port())))
	if err != nil {
		return ZeroVal[netaddr.HostPort](), err
	}
	hp, err := netaddr.ParseHostPort(expanded)
	if err != nil {
		return ZeroVal[netaddr.HostPort](), domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyUCSessStdioTargetInvalid, domi18n.BoundStr("target", rawTemplate))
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

// IsValidSubsystemName 校验 RFC 4254 SSH 子系统名称非空、有界且仅含可打印非空白 ASCII 字符。
func IsValidSubsystemName(name string) bool {
	if len(name) == 0 || len(name) > maxSubsystemNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x21 || name[i] > 0x7e {
			return false
		}
	}
	return true
}

// EmitDiagnostic 在无锁路径上向可选 ports.DiagnosticSink 发射单条脱敏诊断记录（ADR-019 C3；严禁持锁调用或携带明文凭据）。
func EmitDiagnostic(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	if sink == nil || ctx == nil || msg == "" {
		return
	}
	var traceOpt algebraic.Option[security.TraceID]
	if tid, ok := trace.TraceIDFromContext(ctx); ok && tid.IsValid() {
		traceOpt = algebraic.Some(tid)
	}
	rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     level,
		Scope:     scope,
		TraceID:   traceOpt,
		HostLabel: hostLabel,
		Message:   msg,
	})
	if err == nil {
		sink.Emit(ctx, rec)
	}
}

// BuildLocalCommandGateReq 构造 ADR-019 C2 本机 LocalCommand 预授权阶段的 CapExecute 门控请求（风险恒抬升至 RiskDangerous）。
func BuildLocalCommandGateReq(
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	lcPlan LocalCommandPlan,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[security.CapExecute], error) {
	return BuildGateReq[security.CapExecute](GateReqInput{
		Plan:         connPlan,
		TargetHop:    targetHop,
		NodeID:       nodeID,
		Action:       "local_command",
		Summary:      "local_command " + lcPlan.FrozenExecPath,
		Risk:         security.RiskDangerous.Join(risk.OrElse(security.RiskSafe)),
		CmdDigest:    algebraic.Some(lcPlan.BindingDigest),
		CommandTexts: lcPlan.PreCheckTexts,
		Params:       map[string]string{"user": targetHop.Username().String(), "local_command_exec": lcPlan.FrozenExecPath},
		Approval:     approval,
		Stream:       stream,
	})
}
