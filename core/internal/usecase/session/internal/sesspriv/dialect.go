package sesspriv

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// MaxAutoPrivilegeProbeBytes 限制 method=auto 远端提权探测输出字节上限，防止恶意输出耗尽内存。
	MaxAutoPrivilegeProbeBytes = 4096

	// UnifiedAutoPrivProbeCmd 是跨 POSIX/fish/csh/tcsh 登录壳统一执行的只读提权工具探针
	// （优先级 sudo > doas > su；内层经 /bin/sh -c 隔离词法并以 XOPS_PRIV= 前缀防 MOTD 污染）。
	UnifiedAutoPrivProbeCmd = `/bin/sh -c 'for c in sudo doas su; do command -v "$c" >/dev/null 2>&1 && { printf "XOPS_PRIV=%s\n" "$c"; exit 0; }; done; printf "XOPS_PRIV=none\n"'`
)

// ValidatePrivilegeOuterDialect 校验远端提权外层登录壳方言，对非 Unix 提权受支持方言
// （PowerShell / Cmd / Raw）立即失败关闭返回 ports.ErrUnsupported。
func ValidatePrivilegeOuterDialect(dialect execution.LaunchDialect) error {
	if dialect == execution.DialectPowerShell || dialect == execution.DialectCmd || dialect == execution.DialectRaw {
		return domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_dialect"))
	}
	return nil
}

// ReprojectPrivilegeOuterDialect 在命令原外层方言为 DialectUnknown 且已探测到合法外层方言时执行重投影。
func ReprojectPrivilegeOuterDialect(cmd execution.CommandPlan, probed execution.LaunchDialect) (execution.CommandPlan, error) {
	if cmd.Profile().Dialect() != execution.DialectUnknown || probed == execution.DialectUnknown {
		return cmd, nil
	}
	reproj, err := cmd.WithOuterDialect(probed)
	if err != nil {
		return sessplan.ZeroVal[execution.CommandPlan](), domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	return reproj, nil
}

// BuildPrivilegeAutoProbePlan 构造面向 method=auto 的跨壳统一只读提权工具探测计划（优先级 sudo > doas > su）；
// 对 PowerShell/Cmd/Raw 或未知非法方言严格失败关闭。
func BuildPrivilegeAutoProbePlan(dialect execution.LaunchDialect) (execution.CommandPlan, error) {
	var dialectOpt algebraic.Option[execution.LaunchDialect]
	switch dialect {
	case execution.DialectUnknown:
	case execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh:
		dialectOpt = algebraic.Some(dialect)
	case execution.DialectPowerShell, execution.DialectCmd, execution.DialectRaw:
		return sessplan.ZeroVal[execution.CommandPlan](), domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto_dialect"))
	default:
		return sessplan.ZeroVal[execution.CommandPlan](), domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto_dialect"))
	}
	prof, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: dialectOpt, Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if err != nil {
		return sessplan.ZeroVal[execution.CommandPlan](), err
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: prof, Command: UnifiedAutoPrivProbeCmd,
		MaxOutputBytes: algebraic.Some(uint64(MaxAutoPrivilegeProbeBytes)),
	})
}

// ParsePrivilegeAutoProbeOutput 解析 method=auto 远端探针输出为具体三态 ports.PrivilegeMethod（sudo/doas/su）；
// 命中 XOPS_PRIV=none 或缺失合法标记时严格失败关闭，绝不盲猜回退。
func ParsePrivilegeAutoProbeOutput(raw string) (ports.PrivilegeMethod, error) {
	for line := range strings.SplitSeq(raw, "\n") {
		switch strings.TrimSpace(line) {
		case "XOPS_PRIV=sudo":
			return ports.PrivilegeMethodSudo, nil
		case "XOPS_PRIV=doas":
			return ports.PrivilegeMethodDoas, nil
		case "XOPS_PRIV=su":
			return ports.PrivilegeMethodSu, nil
		case "XOPS_PRIV=none":
			return ports.PrivilegeMethodInvalid, domi18n.WrapS(sessplan.ErrInvalidProbeResult, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
		}
	}
	return ports.PrivilegeMethodInvalid, domi18n.WrapS(sessplan.ErrInvalidProbeResult, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
}

// BoundedBuffer 提供带硬字节上限的只追加内存缓冲区，用于吸收受限只读探针输出并防 OOM。
type BoundedBuffer struct {
	limit int
	buf   strings.Builder
}

// NewBoundedBuffer 构造字节上限为 limit 的只追加缓冲区。
func NewBoundedBuffer(limit int) *BoundedBuffer { return &BoundedBuffer{limit: limit} }

// Write 实现 io.Writer，超限部分静默截断同时报告完整写入长度避免中断远端进程。
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

// String 返回已缓冲的文本内容。
func (b *BoundedBuffer) String() string { return b.buf.String() }

// ResolvePrivilegeTimeout 取提权请求与内嵌命令两者中更紧的正超时预算。
func ResolvePrivilegeTimeout(priv ports.PrivilegeRequest) algebraic.Option[algebraic.Duration] {
	pDur, hasP := priv.Timeout().Get()
	cDur, hasC := priv.Command().Timeout().Get()
	if hasP && (!hasC || pDur.Std() <= cDur.Std()) {
		return algebraic.Some(pDur)
	}
	return priv.Command().Timeout()
}

// ClassifyPrivilegeOutcome 对提权端口返回结果实施兜底分类：识别已知启动前拒绝错误，其余缺省映射为 OutcomeUnknown。
func ClassifyPrivilegeOutcome(ctx context.Context, out execution.ExecutionOutcome, runErr error) execution.ExecutionOutcome {
	if out != nil && out.IsValid() {
		return out
	}
	if runErr == nil {
		return sessplan.OutcomeForAbortedRun(ctx, domi18n.E(domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "outcome")))
	}
	if slices.ContainsFunc([]error{
		ports.ErrAuthFailed,
		ports.ErrPermissionDenied,
		ports.ErrVaultLocked,
		ports.ErrSecretNotFound,
		ports.ErrInteractionUnavailable,
		ports.ErrInteractionCanceled,
		ports.ErrInvalidArgument,
		ports.ErrUnsupported,
	}, func(t error) bool { return errors.Is(runErr, t) }) {
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_prestart_failed", runErr)
	}
	return sessplan.OutcomeForAbortedRun(ctx, runErr)
}

// PreparePrivilegedStreamPTY 解析终端名称并按需预查终端尺寸构造提权流会话的可选 ports.PTYRequest。
func PreparePrivilegedStreamPTY(
	termPort ports.TerminalPort,
	env ports.EnvPort,
	reqTerm string,
	wantPTY bool,
) (string, algebraic.Option[ports.PTYRequest], error) {
	termName := sessplan.ResolvePTYTerm(reqTerm, env)
	var initSize ports.TerminalSize
	if wantPTY && termPort != nil {
		initSize, _ = termPort.Size()
	}
	ptyOpt, err := sessplan.PrepareOptionalPTY(wantPTY, termName, initSize)
	return termName, ptyOpt, err
}

// BuildPrivilegeStreams 构造提权执行所需的标准流、可选 PTY 与 SendEnv 环境变量集合。
func BuildPrivilegeStreams(
	ctx context.Context,
	termPort ports.TerminalPort,
	env ports.EnvPort,
	reqTerm string,
	reqTTY sessplan.TTYMode,
	cmd execution.CommandPlan,
	targetHop plan.HopSpec,
	stdin io.Reader,
	stdout, stderr io.Writer,
	emitter *sessplan.OperationEmitter,
) (ports.ExecStreams, error) {
	localInteractive := stdin != nil && termPort != nil && termPort.IsInteractive()
	wantPTY := sessplan.ResolveTTYDecision(reqTTY, false, cmd.PTY(), localInteractive).RequestPTY
	var sz ports.TerminalSize
	if wantPTY && localInteractive {
		sz, _ = termPort.Size()
	}
	ptyOpt, err := sessplan.PrepareOptionalPTY(wantPTY, sessplan.ResolvePTYTerm(reqTerm, env), sz)
	if err != nil {
		return ports.ExecStreams{}, err
	}
	return ports.ExecStreams{
		Stdin:  stdin,
		Stdout: sessplan.WrapOutputWriter(ctx, stdout, emitter, events.OutputStreamStdout),
		Stderr: sessplan.WrapOutputWriter(ctx, stderr, emitter, events.OutputStreamStderr),
		PTY:    ptyOpt,
		Env:    sessplan.FilterSendEnv(targetHop, env),
	}, nil
}

// ConcreteAllowsLoginFallback 报告显式具体三态提权请求是否允许隐式复用登录密码（仅 sudo 与 doas）。
func ConcreteAllowsLoginFallback(opt algebraic.Option[ports.PrivilegeRequest]) bool {
	priv, ok := opt.Get()
	return ok && privpass.MethodAllowsLoginFallback(priv.Method())
}

// WillRetryPrivilegeAttempt 精确判定当前单轮提权失败是否会触发 privpass 自动弹窗重试；
// 用于在 ExecPrivilegedWithSpill 中仅抑制真实中间轮落盘，避免非重试型启动前失败漏落盘。
func WillRetryPrivilegeAttempt(in privpass.AttemptInput, unretryable bool, err error) bool {
	return in.WillRetryOnAuth && !unretryable && (privpass.IsPasswordRequired(err) || (in.LoginFallbackOnly && privpass.IsAuthRejected(err)))
}

// RunOptionalHookOnce 保证可选钩子在跨口令重试的多轮尝试中最多成功执行一次。
func RunOptionalHookOnce(fn func() error, ran *bool) error {
	if *ran {
		return nil
	}
	err := sessplan.CallOptionalHook(fn)
	if err == nil {
		*ran = true
	}
	return err
}
