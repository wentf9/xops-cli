package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func parseExecPlanFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, out *ExecArgs) (bool, error) {
	switch name {
	case "dialect", "interpreter", "login", "workdir", "env":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		return true, applyExecPlanFlagValue(name, raw, out)
	default:
		return false, nil
	}
}

func applyExecPlanFlagValue(name, raw string, out *ExecArgs) error {
	switch name {
	case "dialect":
		d, err := execution.ParseLaunchDialect(raw)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dialect"), i18n.BoundStr("value", raw))
		}
		out.Dialect = algebraic.Some(d)
	case "interpreter":
		interp, err := execution.ParseInterpreter(raw)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--interpreter"), i18n.BoundStr("value", raw))
		}
		out.Interpreter = interp
	case "login":
		lm, err := execution.ParseLoginMode(raw)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--login"), i18n.BoundStr("value", raw))
		}
		out.LoginMode = lm
	case "workdir":
		rp, err := pathalg.ParseRemotePath(raw)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--workdir"), i18n.BoundStr("value", raw))
		}
		out.WorkDir = algebraic.Some(rp)
	case "env":
		k, v, err := clikit.ParseKeyValue("--env", raw)
		if err != nil {
			return err
		}
		out.EnvVars[k] = v
	}
	return nil
}

func parseExecPrivFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, rawTok string, out *ExecArgs) error {
	if handled, err := clikit.ParsePrivilegeLongFlag(cur, name, inlineVal, hasEq, &out.Privilege, false); handled || err != nil {
		return err
	}
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
}

func finalizeExecArgs(out ExecArgs) (ExecArgs, error) {
	if !out.IsBatch() && len(out.Targets) == 0 {
		return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingTarget)
	}
	if out.HasShell {
		if strings.TrimSpace(out.ShellPath) == "" {
			return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--shell"), i18n.BoundStr("value", out.ShellPath))
		}
		if len(out.CommandArgs) > 0 {
			return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecShellConflictCmd)
		}
		if out.RequestTTY == engine.RequestTTYYes || out.RequestTTY == engine.RequestTTYForce {
			return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecScriptNoPTY)
		}
	}
	priv, err := clikit.FinalizePrivilegeFlags(out.Privilege)
	if err != nil {
		return ExecArgs{}, err
	}
	out.Privilege = priv
	if err := out.CLIOpts.Validate(); err != nil {
		return ExecArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func appendParsedNodeIDs(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, dst *[]inventory.NodeID) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	for _, item := range clikit.SplitCSV(raw) {
		id, err := inventory.ParseNodeID(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", "--"+name), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, id)
	}
	return nil
}

func appendParsedTags(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, dst *[]inventory.Tag) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	for _, item := range clikit.SplitCSV(raw) {
		tag, err := inventory.ParseTag(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", "--"+name), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, tag)
	}
	return nil
}
