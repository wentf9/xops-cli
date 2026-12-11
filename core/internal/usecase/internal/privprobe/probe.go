// Package privprobe 统一封装用例层 method=auto 远端提权工具探测逻辑。
package privprobe

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// MaxProbeOutputBytes accommodates leading remote MOTD output while capping memory.
	MaxProbeOutputBytes = 4096

	ShellProbeCommand = `/bin/sh -c '` +
		`command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1 && { printf "XOPS_PRIV=sudo\n"; exit 0; }; ` +
		`command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1 && { printf "XOPS_PRIV=doas\n"; exit 0; }; ` +
		`for c in sudo doas su; do command -v "$c" >/dev/null 2>&1 && { printf "XOPS_PRIV=%s\n" "$c"; exit 0; }; done; ` +
		`printf "XOPS_PRIV=none\n"'`

	// SFTPProbeCommand omits su (incompatible with non-PTY SFTP) and returns doas_nopass for passwordless doas so SFTP runs `doas -n`.
	SFTPProbeCommand = `/bin/sh -c '` +
		`command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1 && { printf "XOPS_PRIV=sudo\n"; exit 0; }; ` +
		`command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1 && { printf "XOPS_PRIV=doas_nopass\n"; exit 0; }; ` +
		`command -v sudo >/dev/null 2>&1 && { printf "XOPS_PRIV=sudo\n"; exit 0; }; ` +
		`command -v doas >/dev/null 2>&1 && { printf "XOPS_PRIV=doas\n"; exit 0; }; ` +
		`printf "XOPS_PRIV=none\n"'`
)

type SFTPProbeResult struct {
	Method         ports.PrivilegeMethod
	NonInteractive bool
}

func ResolveNodeOrAutoPolicy(
	cliPolicy algebraic.Option[inventory.PrivilegePolicy],
	useNodeDefault bool,
	nodePolicy algebraic.Option[inventory.PrivilegePolicy],
) algebraic.Option[inventory.PrivilegePolicy] {
	return inventory.ResolveNodeOrAutoPrivilegePolicy(cliPolicy, useNodeDefault, nodePolicy)
}

func BuildProbePlan(dialect execution.LaunchDialect, command string, invalidErr error) (execution.CommandPlan, error) {
	var zero execution.CommandPlan
	var dialectOpt algebraic.Option[execution.LaunchDialect]
	switch dialect {
	case execution.DialectUnknown:
	case execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh:
		dialectOpt = algebraic.Some(dialect)
	case execution.DialectPowerShell, execution.DialectCmd, execution.DialectRaw:
		return zero, cmdbind.ValidatePrivilegeOuterDialect(dialect, invalidErr)
	default:
		return zero, cmdbind.ValidatePrivilegeOuterDialect(dialect, invalidErr)
	}
	prof, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: dialectOpt, Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if err != nil {
		return zero, err
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        prof,
		Command:        command,
		MaxOutputBytes: algebraic.Some(uint64(MaxProbeOutputBytes)),
	})
}

func ProbeShellAuto(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	knownDialect execution.LaunchDialect,
	invalidErr, probeInvalidErr error,
) (ports.PrivilegeMethod, execution.LaunchDialect, error) {
	dialect, err := resolveProbeDialect(ctx, shellProbe, opener, knownDialect, invalidErr, probeInvalidErr)
	if err != nil {
		return ports.PrivilegeMethodInvalid, execution.DialectUnknown, err
	}
	out, err := runBoundedProbe(ctx, opener, dialect, ShellProbeCommand, invalidErr)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	method, ok := ParseShellProbeOutput(out)
	if !ok {
		return ports.PrivilegeMethodInvalid, dialect, wrapUnsupported(probeInvalidErr, "privilege_auto")
	}
	return method, dialect, nil
}

func ProbeSFTPAuto(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	dialect execution.LaunchDialect,
	nonInteractive bool,
	invalidErr error,
) (SFTPProbeResult, error) {
	out, err := runBoundedProbe(ctx, opener, dialect, SFTPProbeCommand, invalidErr)
	if err != nil {
		return SFTPProbeResult{}, err
	}
	return ParseSFTPProbeOutput(out, nonInteractive)
}

func ParseShellProbeOutput(raw string) (ports.PrivilegeMethod, bool) {
	for line := range strings.SplitSeq(raw, "\n") {
		switch strings.TrimSpace(line) {
		case "XOPS_PRIV=sudo":
			return ports.PrivilegeMethodSudo, true
		case "XOPS_PRIV=doas", "XOPS_PRIV=doas_nopass":
			return ports.PrivilegeMethodDoas, true
		case "XOPS_PRIV=su":
			return ports.PrivilegeMethodSu, true
		case "XOPS_PRIV=none":
			return ports.PrivilegeMethodInvalid, false
		}
	}
	return ports.PrivilegeMethodInvalid, false
}

func ParseSFTPProbeOutput(raw string, nonInteractive bool) (SFTPProbeResult, error) {
	for line := range strings.SplitSeq(raw, "\n") {
		switch strings.TrimSpace(line) {
		case "XOPS_PRIV=sudo":
			return SFTPProbeResult{Method: ports.PrivilegeMethodSudo, NonInteractive: nonInteractive}, nil
		case "XOPS_PRIV=doas_nopass":
			return SFTPProbeResult{Method: ports.PrivilegeMethodDoas, NonInteractive: true}, nil
		case "XOPS_PRIV=doas":
			if !nonInteractive {
				return SFTPProbeResult{}, domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
			}
			return SFTPProbeResult{Method: ports.PrivilegeMethodDoas, NonInteractive: true}, nil
		case "XOPS_PRIV=none", "XOPS_PRIV=su":
			return SFTPProbeResult{}, domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
		}
	}
	return SFTPProbeResult{}, domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
}

func resolveProbeDialect(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	knownDialect execution.LaunchDialect,
	invalidErr, probeInvalidErr error,
) (execution.LaunchDialect, error) {
	if knownDialect != execution.DialectUnknown {
		if err := cmdbind.ValidatePrivilegeOuterDialect(knownDialect, invalidErr); err != nil {
			return knownDialect, err
		}
		return knownDialect, nil
	}
	if shellProbe == nil {
		return execution.DialectUnknown, nil
	}
	return cmdbind.ProbePrivilegeOuterDialect(ctx, shellProbe, opener, invalidErr, probeInvalidErr)
}

func runBoundedProbe(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	dialect execution.LaunchDialect,
	command string,
	invalidErr error,
) (string, error) {
	probePlan, err := BuildProbePlan(dialect, command, invalidErr)
	if err != nil {
		return "", err
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	buf := &boundedBuf{limit: MaxProbeOutputBytes}
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: buf, Stderr: io.Discard}); err != nil {
		return "", err
	}
	out, err := sess.Wait(ctx)
	if err != nil {
		return "", err
	}
	if !probeOutcomeSucceeded(out) {
		return "", wrapUnsupported(invalidErr, "privilege_auto")
	}
	return buf.String(), nil
}

func probeOutcomeSucceeded(out execution.ExecutionOutcome) bool {
	if out == nil || !out.IsValid() {
		return false
	}
	switch v := out.(type) {
	case *execution.OutcomeCompleted:
		return v.Succeeded()
	case *execution.OutcomeNotStarted, *execution.OutcomeUnknown:
		return false
	default:
		return false
	}
}

func wrapUnsupported(baseErr error, feature string) error {
	if baseErr != nil {
		return domi18n.WrapS(baseErr, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", feature))
	}
	return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", feature))
}

type boundedBuf struct {
	limit int
	buf   strings.Builder
}

func (b *boundedBuf) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

func (b *boundedBuf) String() string { return b.buf.String() }
