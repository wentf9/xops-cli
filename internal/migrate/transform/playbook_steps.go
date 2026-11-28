package transform

import (
	"strconv"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

func buildPlaybookSteps(legacy legacyschema.LegacyPlaybook, opts PlaybookTransformOptions, rep *reportBuilder) []playbook.Step {
	usedIDs := make(map[string]bool, len(legacy.Steps))
	out := make([]playbook.Step, 0, len(legacy.Steps))
	for i, step := range legacy.Steps {
		if built, ok := convertSinglePlaybookStep(i, step, legacy.Settings.Sudo, legacy.Vars, opts, usedIDs, rep).Get(); ok {
			out = append(out, built)
		}
	}
	return out
}

func convertSinglePlaybookStep(
	idx int,
	step legacyschema.LegacyPlaybookStep,
	settingsSudo bool,
	vars map[string]string,
	opts PlaybookTransformOptions,
	usedIDs map[string]bool,
	rep *reportBuilder,
) algebraic.Option[playbook.Step] {
	stepID, okID := xformutil.AllocateStepID(idx, step.Name, usedIDs).Get()
	if !okID {
		return algebraic.None[playbook.Step]()
	}
	action := buildPlaybookStepAction(idx, step, settingsSudo, vars, opts, rep)
	if action == nil {
		return algebraic.None[playbook.Step]()
	}
	spec := playbook.StepSpec{ID: stepID, Name: step.Name, Action: action}
	if step.IgnoreError {
		spec.OnError = algebraic.Some(playbook.OnErrorContinue)
	}
	if action.Kind() != playbook.StepActionKindEnsure {
		applyStepRetries(idx, step, &spec, rep)
	}
	built, err := playbook.NewStep(spec)
	if err != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"]", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "step"),
			i18n.BoundStr("section", "steps["+strconv.Itoa(idx)+"]"),
		))
		return algebraic.None[playbook.Step]()
	}
	return algebraic.Some(built)
}

func applyStepRetries(idx int, step legacyschema.LegacyPlaybookStep, spec *playbook.StepSpec, rep *reportBuilder) {
	if step.Retries > int(playbook.MaxStepRetries) {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"].retries", i18n.NewMessage(
			domi18n.KeyCommonFieldMaxExceeded,
			i18n.Str("field", "retries"),
			i18n.Int("value", step.Retries),
			i18n.Uint64("max", uint64(playbook.MaxStepRetries)),
		))
		return
	}
	if step.Retries > 0 {
		spec.Retries = uint8(step.Retries)
		if d, ok := step.RetryDelay.Get(); ok && d.IsPositive() {
			spec.RetryDelay = algebraic.Some(d)
		} else {
			// 旧版 Playbook 在 retries > 0 且省略（或非正）retry_delay 时默认退避 1s，v2 None 为零等待，须显式补齐保真。
			spec.RetryDelay = algebraic.Some(algebraic.FromStdDuration(time.Second))
		}
	}
}

func buildPlaybookStepAction(
	idx int,
	step legacyschema.LegacyPlaybookStep,
	settingsSudo bool,
	vars map[string]string,
	opts PlaybookTransformOptions,
	rep *reportBuilder,
) playbook.StepAction {
	switch step.ActionKind() {
	case legacyschema.StepKindShell:
		return buildShellStepAction(idx, step, settingsSudo, vars, opts, rep)
	case legacyschema.StepKindScript:
		return buildScriptStepAction(idx, step, settingsSudo, vars, opts, rep)
	case legacyschema.StepKindCopy:
		return buildCopyOrTemplateStepAction(idx, step, false, settingsSudo, vars, opts, rep)
	case legacyschema.StepKindTemplate:
		return buildCopyOrTemplateStepAction(idx, step, true, settingsSudo, vars, opts, rep)
	case legacyschema.StepKindEnsure:
		return buildEnsureStepAction(idx, step, settingsSudo, vars, opts, rep)
	default:
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"]", i18n.NewMessage(
			i18n.KeyMigrateSchemaPlaybookStepAction,
			i18n.Int("index", idx),
			i18n.BoundStr("step", step.Name),
		))
		return nil
	}
}

func buildShellStepAction(
	idx int,
	step legacyschema.LegacyPlaybookStep,
	settingsSudo bool,
	vars map[string]string,
	opts PlaybookTransformOptions,
	rep *reportBuilder,
) playbook.StepAction {
	cmd, ok := scanStepField(idx, step.Name, "shell", step.Shell, vars, opts.ExpandPlaybookVars, rep)
	if !ok {
		return nil
	}
	prof := buildLaunchProfile("steps["+strconv.Itoa(idx)+"].execution", step.Execution, rep)
	act, err := playbook.NewStepShell(playbook.StepShellSpec{
		Command:   cmd,
		Profile:   prof,
		Privilege: xformutil.BuildStepPrivilegeOpt(step.Sudo, settingsSudo),
	})
	if err != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"].shell", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "shell"),
			i18n.BoundStr("section", "steps["+strconv.Itoa(idx)+"]"),
		))
		return nil
	}
	return act
}

func buildScriptStepAction(
	idx int,
	step legacyschema.LegacyPlaybookStep,
	settingsSudo bool,
	vars map[string]string,
	opts PlaybookTransformOptions,
	rep *reportBuilder,
) playbook.StepAction {
	srcRaw, okSrc := scanStepField(idx, step.Name, "script", step.Script, vars, opts.ExpandPlaybookVars, rep)
	args := make([]string, 0, len(step.Args))
	allArgsOK := true
	for j, a := range step.Args {
		exp, okA := scanStepField(idx, step.Name, "args["+strconv.Itoa(j)+"]", a, vars, opts.ExpandPlaybookVars, rep)
		if !okA {
			allArgsOK = false
		}
		args = append(args, exp)
	}
	if !okSrc || !allArgsOK {
		return nil
	}
	srcPath, err := pathalg.ParseLocalSourcePath(srcRaw)
	if err != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"].script", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", srcRaw),
			i18n.Str("field", "script"),
			i18n.BoundStr("section", "steps["+strconv.Itoa(idx)+"]"),
		))
		return nil
	}
	prof := buildScriptLaunchProfile(idx, step.Execution, rep)
	act, aErr := playbook.NewStepScript(playbook.StepScriptSpec{
		Source: srcPath, SymlinkPolicy: pathalg.SymlinkReject, Args: args,
		Profile: prof, Privilege: xformutil.BuildStepPrivilegeOpt(step.Sudo, settingsSudo),
	})
	if aErr != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"].script", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "script"),
			i18n.BoundStr("section", "steps["+strconv.Itoa(idx)+"]"),
		))
		return nil
	}
	return act
}

func buildScriptLaunchProfile(idx int, legacy *legacyschema.LegacyExecutionConfig, rep *reportBuilder) algebraic.Option[execution.LaunchProfile] {
	resolved, ok := xformutil.InferScriptExecution(legacy)
	if !ok {
		return algebraic.None[execution.LaunchProfile]()
	}
	return buildLaunchProfile("steps["+strconv.Itoa(idx)+"].execution", resolved, rep)
}

func buildCopyOrTemplateStepAction(
	idx int,
	step legacyschema.LegacyPlaybookStep,
	isTemplate bool,
	settingsSudo bool,
	vars map[string]string,
	opts PlaybookTransformOptions,
	rep *reportBuilder,
) playbook.StepAction {
	kind := "copy"
	spec := step.Copy
	if isTemplate {
		kind = "template"
		spec = step.Template
	}

	effectiveSudo := settingsSudo
	if step.Sudo != nil {
		effectiveSudo = *step.Sudo
	}
	if effectiveSudo {
		rep.add(SeverityBlocking, IncompatPlaybookSudoCopy, "steps["+strconv.Itoa(idx)+"].sudo", i18n.NewMessage(
			i18n.KeyMigrateTransformPlaybookSudoCopy,
			i18n.Int("index", idx),
			i18n.BoundStr("step", step.Name),
			i18n.Str("kind", kind),
		))
	}

	srcRaw, okSrc := scanStepField(idx, step.Name, kind+".src", spec.Src, vars, opts.ExpandPlaybookVars, rep)
	destRaw, okDest := scanStepField(idx, step.Name, kind+".dest", spec.Dest, vars, opts.ExpandPlaybookVars, rep)
	modeRaw, okMode := scanStepField(idx, step.Name, kind+".mode", spec.Mode, vars, opts.ExpandPlaybookVars, rep)
	if effectiveSudo || !okSrc || !okDest || !okMode {
		return nil
	}

	res := xformutil.BuildTransferStepAction(isTemplate, srcRaw, destRaw, modeRaw)
	if res.InvalidMode {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"]."+kind+".mode", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", modeRaw),
			i18n.Str("field", "mode"),
			i18n.BoundStr("section", "steps["+strconv.Itoa(idx)+"]."+kind),
		))
		return nil
	}
	if res.InvalidPath || res.Action == nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"]."+kind, i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", kind),
			i18n.BoundStr("section", "steps["+strconv.Itoa(idx)+"]"),
		))
		return nil
	}
	return res.Action
}

func buildEnsureStepAction(
	idx int,
	step legacyschema.LegacyPlaybookStep,
	settingsSudo bool,
	vars map[string]string,
	opts PlaybookTransformOptions,
	rep *reportBuilder,
) playbook.StepAction {
	chkCmd, okChk := scanStepField(idx, step.Name, "ensure.check", step.Ensure.Check, vars, opts.ExpandPlaybookVars, rep)
	actCmd, okAct := scanStepField(idx, step.Name, "ensure.action", step.Ensure.Action, vars, opts.ExpandPlaybookVars, rep)
	if !okChk || !okAct {
		return nil
	}
	prof := buildLaunchProfile("steps["+strconv.Itoa(idx)+"].execution", step.Execution, rep)
	priv := xformutil.BuildStepPrivilegeOpt(step.Sudo, settingsSudo)
	chkAction, errChk := playbook.NewStepShell(playbook.StepShellSpec{Command: chkCmd, Profile: prof, Privilege: priv})
	convAction, errAct := playbook.NewStepShell(playbook.StepShellSpec{Command: actCmd, Profile: prof, Privilege: priv})
	if errChk != nil || errAct != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"].ensure", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "ensure"),
			i18n.BoundStr("section", "steps["+strconv.Itoa(idx)+"]"),
		))
		return nil
	}
	if step.Retries > int(playbook.MaxEnsureRetries) {
		rep.add(SeverityBlocking, IncompatInvalidReference, "steps["+strconv.Itoa(idx)+"].retries", i18n.NewMessage(
			domi18n.KeyCommonFieldMaxExceeded,
			i18n.Str("field", "retries"),
			i18n.Int("value", step.Retries),
			i18n.Uint64("max", uint64(playbook.MaxEnsureRetries)),
		))
		return nil
	}
	var maxRetries uint8
	if step.Retries > 0 {
		maxRetries = uint8(step.Retries)
	}
	ensureAct, err := playbook.NewStepEnsure(playbook.StepEnsureSpec{
		Check: chkAction, Action: convAction, MaxRetries: maxRetries,
	})
	if err != nil {
		return nil
	}
	return ensureAct
}

func scanStepField(
	idx int,
	stepName, field, raw string,
	vars map[string]string,
	expand bool,
	rep *reportBuilder,
) (string, bool) {
	res := xformutil.ScanAndExpandTemplate(raw, vars, expand)
	if !res.HasTemplate {
		return raw, true
	}
	path := "steps[" + strconv.Itoa(idx) + "]." + field
	msg := i18n.NewMessage(
		i18n.KeyMigrateTransformPlaybookTemplate,
		i18n.Int("index", idx),
		i18n.BoundStr("step", stepName),
		i18n.BoundStr("field", field),
	)
	if res.AllStatic {
		rep.add(SeverityWarning, IncompatPlaybookTemplate, path, msg)
		return res.Expanded, true
	}
	rep.add(SeverityBlocking, IncompatPlaybookTemplate, path, msg)
	return raw, false
}
