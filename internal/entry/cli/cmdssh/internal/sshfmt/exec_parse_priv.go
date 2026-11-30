package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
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
	if handled, err := parseExecPrivShortcutFlag(name, inlineVal, hasEq, out); handled || err != nil {
		return err
	}
	switch name {
	case "privilege":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		out.PrivMethodRaw = raw
		return err
	case "privilege-non-interactive":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.PrivNonInteract = v
		return err
	case "privilege-prompt-pattern":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		out.PrivPromptPat = raw
		return err
	case "privilege-user", "sudo-user":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		out.PrivUser = raw
		return err
	case "password-ref":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return err
		}
		ref, err := secret.ParseRef(raw)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--password-ref"), i18n.BoundStr("value", raw))
		}
		out.PrivPasswordRef = algebraic.Some(ref)
		return nil
	case "prompt-password":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.PromptPassword = v
		return err
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
}

func parseExecPrivShortcutFlag(name, inlineVal string, hasEq bool, out *ExecArgs) (bool, error) {
	switch name {
	case "sudo":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil && v {
			out.PrivMethod = engine.PrivilegeMethodSudo
		}
		return true, err
	case "su":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil && v {
			out.PrivMethod = engine.PrivilegeMethodSu
		}
		return true, err
	case "doas":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil && v {
			out.PrivMethod = engine.PrivilegeMethodDoas
		}
		return true, err
	default:
		return false, nil
	}
}

func finalizeExecArgs(out ExecArgs) (ExecArgs, error) {
	if !out.IsBatch() && len(out.Targets) == 0 {
		return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingTarget)
	}
	if len(out.CommandArgs) == 0 {
		return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecMissingCommand)
	}
	hasPolicyFlags := strings.TrimSpace(out.PrivMethodRaw) != "" || out.PrivNonInteract || out.PrivPromptPat != ""
	if out.PrivMethod.IsValid() && hasPolicyFlags {
		return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecPrivilegeConflict)
	}
	privPolicy, err := clikit.BuildOptionalPrivilegePolicy(out.PrivMethodRaw, out.PrivNonInteract, out.PrivPromptPat)
	if err != nil {
		return ExecArgs{}, err
	}
	out.PrivPolicy = privPolicy
	if out.IsBatch() && (out.PrivMethod.IsValid() || out.HasActivePrivilegePolicy()) {
		return ExecArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecBatchPrivUnsupported)
	}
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
