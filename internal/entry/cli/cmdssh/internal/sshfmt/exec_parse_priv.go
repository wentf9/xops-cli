package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func applyExecPlanOccurrence(occ cliflag.Occurrence, st *execParseState) (bool, error) {
	switch occ.ID {
	case "symlink-policy":
		p, err := parseExecSymlinkPolicy(occ.Value)
		if err != nil {
			return true, err
		}
		st.out.SymlinkPolicy = p
		st.out.HasSymlinkPolicy = true
		return true, nil
	case "dialect", "interpreter", "login", "workdir", "env":
		return true, applyExecPlanFlagValue(occ.ID, occ.Value, &st.out)
	default:
		return false, nil
	}
}

func parseExecSymlinkPolicy(raw string) (pathalg.SymlinkPolicy, error) {
	p, err := pathalg.ParseSymlinkPolicy(raw)
	if err != nil {
		return pathalg.SymlinkReject, i18n.WrapS(
			clikit.ErrUsage,
			err,
			i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--symlink-policy"),
			i18n.Str("allowed", "reject|follow_operator_source"),
			i18n.BoundStr("value", raw),
		)
	}
	if p != pathalg.SymlinkReject && p != pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject, i18n.EF(
			clikit.ErrUsage,
			i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--symlink-policy"),
			i18n.Str("allowed", "reject|follow_operator_source"),
			i18n.BoundStr("value", raw),
		)
	}
	return p, nil
}

func applyExecPlanFlagValue(id, raw string, out *ExecArgs) error {
	switch id {
	case "dialect":
		return applyExecDialect(raw, out)
	case "interpreter":
		return applyExecInterpreter(raw, out)
	case "login":
		return applyExecLoginMode(raw, out)
	case "workdir":
		return applyExecWorkDir(raw, out)
	case "env":
		k, v, err := clikit.ParseKeyValue("--env", raw)
		if err != nil {
			return err
		}
		out.EnvVars[k] = v
		return nil
	default:
		return nil
	}
}

func applyExecDialect(raw string, out *ExecArgs) error {
	d, err := execution.ParseLaunchDialect(raw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dialect"), i18n.BoundStr("value", raw))
	}
	out.Dialect = algebraic.Some(d)
	return nil
}

func applyExecInterpreter(raw string, out *ExecArgs) error {
	interp, err := execution.ParseInterpreter(raw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--interpreter"), i18n.BoundStr("value", raw))
	}
	out.Interpreter = interp
	return nil
}

func applyExecLoginMode(raw string, out *ExecArgs) error {
	lm, err := execution.ParseLoginMode(raw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--login"), i18n.BoundStr("value", raw))
	}
	out.LoginMode = lm
	return nil
}

func applyExecWorkDir(raw string, out *ExecArgs) error {
	rp, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--workdir"), i18n.BoundStr("value", raw))
	}
	out.WorkDir = algebraic.Some(rp)
	return nil
}

func finalizeExecArgs(st execParseState) (ExecArgs, error) {
	commandArgs, err := resolveExecTargets(&st)
	if err != nil {
		return ExecArgs{}, err
	}
	if err := finalizeExecShellOrCommand(&st, commandArgs); err != nil {
		return ExecArgs{}, err
	}
	if st.out.Common.JSON && IsRequestTTYEnabled(st.out.RequestTTY) {
		return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "exec"))
	}
	priv, err := clikit.FinalizePrivilegeFlags(st.rawPriv)
	if err != nil {
		return ExecArgs{}, err
	}
	st.out.Privilege = priv
	rem, err := clikit.FinalizeRememberFlags(st.out.Remember)
	if err != nil {
		return ExecArgs{}, err
	}
	if rem.Enabled && (st.out.IsBatch() || len(st.explicitTargets) > 0) {
		return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIRememberConflictFlag, i18n.Str("flag", "--all/--nodes/--tags/--target"))
	}
	st.out.Remember = rem
	if err := st.out.CLIOpts.Validate(); err != nil {
		return ExecArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return st.out, nil
}

func resolveExecTargets(st *execParseState) ([]string, error) {
	hasFinalInc := st.out.AllNodes || len(st.out.Nodes) > 0 || len(st.out.Tags) > 0 || len(st.explicitTargets) > 0
	if st.hasPosTarget && hasFinalInc {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecPosTargetConflictSelector)
	}
	if st.hasPosTarget {
		if st.posTarget == "" {
			return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingTarget)
		}
		if strings.Contains(st.posTarget, ",") {
			return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecCommaPosTarget, i18n.BoundStr("targets", st.posTarget))
		}
		st.out.Targets = []string{st.posTarget}
		return st.passThrough, nil
	}
	hasExclude := len(st.out.ExcludeNodes) > 0 || len(st.out.ExcludeTags) > 0
	if !st.out.HasShell && st.out.HasDash && !hasFinalInc && !hasExclude {
		return promoteExecDashTarget(st)
	}
	if !hasFinalInc {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingTarget)
	}
	st.out.Targets = st.explicitTargets
	return st.passThrough, nil
}

func promoteExecDashTarget(st *execParseState) ([]string, error) {
	if len(st.afterDash) == 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingTarget)
	}
	trimmed := strings.TrimSpace(st.afterDash[0])
	if trimmed == "" {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingTarget)
	}
	st.out.Targets = []string{trimmed}
	return st.afterDash[1:], nil
}

func finalizeExecShellOrCommand(st *execParseState, commandArgs []string) error {
	if st.out.HasShell {
		return finalizeExecScriptMode(st)
	}
	if st.out.HasSymlinkPolicy {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSymlinkPolicyRequiresFile)
	}
	st.out.CommandArgs = commandArgs
	if st.out.HasDash && len(st.out.CommandArgs) == 0 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingCommand)
	}
	return nil
}

func finalizeExecScriptMode(st *execParseState) error {
	trimmedShell := strings.TrimSpace(st.out.ShellPath)
	if trimmedShell == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--shell"), i18n.BoundStr("value", st.out.ShellPath))
	}
	if st.out.RequestTTY == engine.RequestTTYYes || st.out.RequestTTY == engine.RequestTTYForce {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecScriptNoPTY)
	}
	if st.out.HasSymlinkPolicy && trimmedShell == "-" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSymlinkPolicyRequiresFile)
	}
	if st.out.HasDash {
		st.out.ScriptArgs = st.afterDash
		return nil
	}
	if len(st.passThrough) > 0 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecScriptArgsRequireDash)
	}
	return nil
}

func appendParsedTargetExprs(flagLabel, raw string, dst *[]string) error {
	items, err := clikit.ParseNonEmptyCSV(flagLabel, raw)
	if err != nil {
		return err
	}
	*dst = append(*dst, items...)
	return nil
}

func appendParsedTags(flagLabel, raw string, dst *[]inventory.Tag) error {
	items, err := clikit.ParseNonEmptyCSV(flagLabel, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		tag, err := inventory.ParseTag(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, tag)
	}
	return nil
}
