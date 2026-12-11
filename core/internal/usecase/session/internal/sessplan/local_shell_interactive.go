package sessplan

import (
	"crypto/sha256"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	interactiveLocalShellCmdDigestTag = "xops.session.local_shell_command.interactive.v1"
	interactiveLocalShellDigestTag    = "xops.session.local_interactive_shell.v1"
)

type InteractiveLocalPlan struct {
	Action     string
	NodeID     string
	ProcSpec   ports.ProcessSpec
	CheckTexts []string
	GateReq    gate.GateRequest[security.CapExecute]
}

type InteractiveLocalShellCmdInput struct {
	ExplicitCLI     bool
	ScopedLocalOnly bool
	Command         string
	WorkDir         algebraic.Option[pathalg.LocalDir]
	Interactive     bool
	ShellBinary     string
	ShellArgs       []string
	ResolveExecPath func(string) (string, error)
	NodeID          string
	Timeout         algebraic.Option[algebraic.Duration]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
	Process         ports.ProcessPort
	GOOS            string
}

type InteractiveLocalShellInput struct {
	ExplicitCLI     bool
	ScopedLocalOnly bool
	HasStdin        bool
	HasStdout       bool
	ShellOverride   string
	ResolveExecPath func(string) (string, error)
	WorkDir         algebraic.Option[pathalg.LocalDir]
	NodeID          string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
	Env             ports.EnvPort
	Process         ports.ProcessPort
	GOOS            string
}

func ValidateLocalShellBase(
	explicitCLI, scopedLocalOnly bool,
	proc ports.ProcessPort,
	risk algebraic.Option[security.RiskLevel],
	action string,
) error {
	if !explicitCLI {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", action), domi18n.Str("state", "non_cli_path"))
	}
	if scopedLocalOnly {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", action), domi18n.Str("state", "scoped_local_only"))
	}
	if proc == nil {
		return domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ProcessPort"))
	}
	if r, ok := risk.Get(); ok && !r.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	return nil
}

func NormalizeLocalNodeID(nodeID string) string {
	trimmed := strings.TrimSpace(nodeID)
	if trimmed == "" {
		return "local"
	}
	return trimmed
}

func BuildLocalShellProcessSpec(
	lcPlan LocalShellCommandPlan,
	timeout algebraic.Option[algebraic.Duration],
	maxOut algebraic.Option[uint64],
) (ports.ProcessSpec, error) {
	if maxOut.IsNone() {
		maxOut = algebraic.Some(DefaultLocalCommandMaxOutputBytes)
	}
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        lcPlan.FrozenExecPath,
		Args:           lcPlan.Args,
		WorkDir:        lcPlan.WorkDir,
		Timeout:        timeout,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		return algebraic.Zero[ports.ProcessSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return spec, nil
}

func PrepareInteractiveLocalShellCommand(in InteractiveLocalShellCmdInput) (InteractiveLocalPlan, error) {
	if err := ValidateLocalShellBase(in.ExplicitCLI, in.ScopedLocalOnly, in.Process, in.Risk, "run_local_shell_command"); err != nil {
		return InteractiveLocalPlan{}, err
	}
	trimmedCmd, err := validateInteractiveLocalCmdFields(in.Command, in.WorkDir, in.Timeout)
	if err != nil {
		return InteractiveLocalPlan{}, err
	}
	goos := effectiveGOOS(in.GOOS)
	frozenShell, prefixArgs, err := resolveLocalShellCmdExec(goos, in.ShellBinary, in.ShellArgs, in.Process, in.ResolveExecPath)
	if err != nil {
		return InteractiveLocalPlan{}, err
	}
	args := append(prefixArgs, trimmedCmd)
	procSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        frozenShell,
		Args:           args,
		WorkDir:        in.WorkDir,
		Timeout:        in.Timeout,
		MaxOutputBytes: algebraic.Some(DefaultLocalCommandMaxOutputBytes),
	})
	if err != nil {
		return InteractiveLocalPlan{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	fullArgv := append([]string{frozenShell}, args...)
	checkTexts := buildLocalCommandCheckTexts(trimmedCmd, frozenShell, fullArgv)
	wdStr := optLocalDirString(in.WorkDir)
	sum := sha256.Sum256([]byte(
		interactiveLocalShellCmdDigestTag + "\x00" + frozenShell + "\x00" +
			strings.Join(prefixArgs, "\x1f") + "\x00" + wdStr + "\x00" +
			strconv.FormatBool(in.Interactive) + "\x00" + trimmedCmd,
	))
	nodeID := NormalizeLocalNodeID(in.NodeID)
	params := map[string]string{
		"local_command_exec": frozenShell,
		"interactive":        strconv.FormatBool(in.Interactive),
	}
	gateReq, err := buildInteractiveLocalGateReq(interactiveLocalGateInput{
		Action:       "local_shell_command",
		NodeID:       nodeID,
		FrozenShell:  frozenShell,
		WorkDir:      in.WorkDir,
		Digest:       security.DigestFromSHA256(sum),
		Params:       params,
		CheckTexts:   checkTexts,
		Risk:         in.Risk,
		Approver:     in.Approver,
		Stream:       in.OperationStream,
		ScopeSummary: "local_shell_command " + frozenShell,
		AuditCommand: trimmedCmd,
	})
	if err != nil {
		return InteractiveLocalPlan{}, err
	}
	return InteractiveLocalPlan{
		Action:     "local_shell_command",
		NodeID:     nodeID,
		ProcSpec:   procSpec,
		CheckTexts: checkTexts,
		GateReq:    gateReq,
	}, nil
}

func PrepareInteractiveLocalShell(in InteractiveLocalShellInput) (InteractiveLocalPlan, error) {
	if err := ValidateLocalShellBase(in.ExplicitCLI, in.ScopedLocalOnly, in.Process, in.Risk, "run_interactive_local_shell"); err != nil {
		return InteractiveLocalPlan{}, err
	}
	if err := validateInteractiveLocalShellIO(in.HasStdin, in.HasStdout, in.WorkDir); err != nil {
		return InteractiveLocalPlan{}, err
	}
	goos := effectiveGOOS(in.GOOS)
	cand, err := resolveInteractiveShellCandidate(goos, in.ShellOverride, in.Env)
	if err != nil {
		return InteractiveLocalPlan{}, err
	}
	frozenShell, err := freezeAbsoluteExecutable(cand, in.Process, in.ResolveExecPath)
	if err != nil {
		return InteractiveLocalPlan{}, err
	}
	procSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        frozenShell,
		WorkDir:        in.WorkDir,
		MaxOutputBytes: algebraic.Some(DefaultLocalCommandMaxOutputBytes),
	})
	if err != nil {
		return InteractiveLocalPlan{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	checkTexts := buildLocalCommandCheckTexts("", frozenShell, []string{frozenShell})
	wdStr := optLocalDirString(in.WorkDir)
	sum := sha256.Sum256([]byte(interactiveLocalShellDigestTag + "\x00" + frozenShell + "\x00" + wdStr))
	nodeID := NormalizeLocalNodeID(in.NodeID)
	gateReq, err := buildInteractiveLocalGateReq(interactiveLocalGateInput{
		Action:       "local_interactive_shell",
		NodeID:       nodeID,
		FrozenShell:  frozenShell,
		WorkDir:      in.WorkDir,
		Digest:       security.DigestFromSHA256(sum),
		Params:       map[string]string{"local_shell_exec": frozenShell},
		CheckTexts:   checkTexts,
		Risk:         in.Risk,
		Approver:     in.Approver,
		Stream:       in.OperationStream,
		ScopeSummary: "local_interactive_shell " + frozenShell,
		AuditCommand: frozenShell,
	})
	if err != nil {
		return InteractiveLocalPlan{}, err
	}
	return InteractiveLocalPlan{
		Action:     "local_interactive_shell",
		NodeID:     nodeID,
		ProcSpec:   procSpec,
		CheckTexts: checkTexts,
		GateReq:    gateReq,
	}, nil
}

func validateInteractiveLocalCmdFields(
	rawCmd string,
	workDir algebraic.Option[pathalg.LocalDir],
	timeout algebraic.Option[algebraic.Duration],
) (string, error) {
	if wd, ok := workDir.Get(); ok && !wd.IsValid() {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "WorkDir"))
	}
	if d, ok := timeout.Get(); ok && !d.IsPositive() {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	if strings.IndexByte(rawCmd, 0) >= 0 {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "Command"))
	}
	trimmed := strings.TrimSpace(rawCmd)
	if trimmed == "" {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "Command"))
	}
	return trimmed, nil
}

func validateInteractiveLocalShellIO(hasStdin, hasStdout bool, workDir algebraic.Option[pathalg.LocalDir]) error {
	if !hasStdin {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Stdin"))
	}
	if !hasStdout {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Stdout"))
	}
	if wd, ok := workDir.Get(); ok && !wd.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "WorkDir"))
	}
	return nil
}

func effectiveGOOS(override string) string {
	if override != "" {
		return override
	}
	return runtime.GOOS
}

func resolveLocalShellCmdExec(
	goos, shellBinary string,
	shellArgs []string,
	proc ports.ProcessPort,
	explicitResolver func(string) (string, error),
) (string, []string, error) {
	if shellBinary == "" && len(shellArgs) > 0 {
		return "", nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "ShellBinary"))
	}
	cand, err := selectLocalShellCmdCandidate(goos, shellBinary)
	if err != nil {
		return "", nil, err
	}
	frozenShell, err := freezeAbsoluteExecutable(cand, proc, explicitResolver)
	if err != nil {
		return "", nil, err
	}
	if len(shellArgs) > 0 {
		return frozenShell, slices.Clone(shellArgs), nil
	}
	return frozenShell, defaultShellCommandArgs(goos, frozenShell), nil
}

func selectLocalShellCmdCandidate(goos, shellBinary string) (string, error) {
	if shellBinary != "" {
		return validateNonEmptyNoNUL(shellBinary, "ShellBinary")
	}
	if goos == "windows" {
		return "powershell.exe", nil
	}
	return "/bin/sh", nil
}

func resolveInteractiveShellCandidate(goos, shellOverride string, env ports.EnvPort) (string, error) {
	if shellOverride != "" {
		return validateNonEmptyNoNUL(shellOverride, "ShellOverride")
	}
	if goos != "windows" && env != nil {
		if raw, ok := env.LookupEnv("SHELL"); ok {
			if strings.IndexByte(raw, 0) >= 0 {
				return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "SHELL"))
			}
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				return trimmed, nil
			}
		}
	}
	if goos == "windows" {
		return "powershell.exe", nil
	}
	return "/bin/sh", nil
}

func validateNonEmptyNoNUL(raw, field string) (string, error) {
	if strings.IndexByte(raw, 0) >= 0 {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", field))
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", field))
	}
	return trimmed, nil
}

func defaultShellCommandArgs(goos, frozenShell string) []string {
	base := strings.ToLower(lastPathComponent(frozenShell))
	switch base {
	case "powershell.exe", "powershell", "pwsh.exe", "pwsh":
		return []string{"-NoProfile", "-Command"}
	case "cmd.exe", "cmd":
		return []string{"/d", "/s", "/c"}
	default:
		if goos == "windows" {
			return []string{"-NoProfile", "-Command"}
		}
		return []string{"-c"}
	}
}

func optLocalDirString(wdOpt algebraic.Option[pathalg.LocalDir]) string {
	if wd, ok := wdOpt.Get(); ok && wd.IsValid() {
		return wd.String()
	}
	return ""
}

type interactiveLocalGateInput struct {
	Action       string
	NodeID       string
	FrozenShell  string
	WorkDir      algebraic.Option[pathalg.LocalDir]
	Digest       security.Digest
	Params       map[string]string
	CheckTexts   []string
	Risk         algebraic.Option[security.RiskLevel]
	Approver     ports.ApprovalPort
	Stream       *events.OperationStream
	ScopeSummary string
	AuditCommand string
}

func buildInteractiveLocalGateReq(in interactiveLocalGateInput) (gate.GateRequest[security.CapExecute], error) {
	var paths []string
	if wd, ok := in.WorkDir.Get(); ok && wd.IsValid() {
		in.Params["work_dir"] = wd.String()
		paths = []string{wd.String()}
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "sftpshell",
		Action:         in.Action,
		NodeID:         in.NodeID,
		CanonicalPaths: paths,
		CommandDigest:  algebraic.Some(in.Digest),
		Parameters:     in.Params,
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), err
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:         binding,
		Risk:            security.RiskDangerous.Join(in.Risk.OrElse(security.RiskSafe)),
		ScopeSummary:    in.ScopeSummary,
		AuditCommand:    in.AuditCommand,
		Paths:           paths,
		CommandTexts:    in.CheckTexts,
		Approver:        in.Approver,
		OperationStream: in.Stream,
	})
}
