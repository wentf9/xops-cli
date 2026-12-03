package cmdops

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const defaultAuditListLimit = 50

// RunAudit 执行 `xops audit` 命令族：reconcile（调用 Engine.ReconcileCrashedAudits）与 list/tail/inspect（经宿主只读钩子）。
func RunAudit(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("audit", args, AuditHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	leafSpec, ok := cliflag.FindSubcommand(clispec.Audit(), sub)
	if !ok {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Audit(), rest), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "audit"), i18n.BoundStr("sub", sub)))
	}
	switch leafSpec.Name {
	case "reconcile":
		return runAuditReconcile(ctx, rt, leafSpec, rest)
	case "list", "tail":
		return runAuditQuery(ctx, rt, leafSpec, rest)
	case "inspect":
		return runAuditInspect(ctx, rt, leafSpec, rest)
	default:
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Audit(), rest), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "audit"), i18n.BoundStr("sub", sub)))
	}
}

// parseAuditCommonOnly 委托 cliflag.Parse 解析仅接受跨命令通用标志的 audit 子命令（reconcile / inspect）；
// 命中独立 `-h`/`--help` 时先于回放调用 clikit.ResolveHelpCommon 收口 `--lang`/`--json`（R-N7）。
func parseAuditCommonOnly(spec cliflag.CommandSpec, args []string) (clikit.CommonFlags, []string, error) {
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return clikit.CommonFlags{}, nil, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return clikit.CommonFlags{}, nil, hErr
		}
		return helpCommon, nil, nil
	}
	var common clikit.CommonFlags
	for _, occ := range parsed.Occurrences {
		handled, applyErr := clikit.ApplyCommonOccurrence(occ, &common)
		if applyErr != nil {
			return clikit.CommonFlags{}, nil, applyErr
		}
		if !handled {
			return clikit.CommonFlags{}, nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
	}
	return common, parsed.Positionals, nil
}

func runAuditReconcile(ctx context.Context, rt *clikit.Runtime, spec cliflag.CommandSpec, args []string) int {
	common, pos, err := parseAuditCommonOnly(spec, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), err)
	}
	rt = rt.WithCommon(common)
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, AuditHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(common)
	if len(pos) > 0 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[0])))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := requireReconcileClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		rep, err := client.ReconcileCrashedAudits(ctx)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		loc := rt.Loc()
		return rt.WriteResult(jsonOut, rep, func(w io.Writer) {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIAuditReconcileSummary,
				i18n.Int("scanned", rep.ScannedLocks()),
				i18n.Int("live", rep.LiveLocksSkipped()),
				i18n.Int("dead_claimed", rep.DeadLocksClaimed()),
				i18n.Int("aborted", len(rep.AbortedOperations())),
			))
		})
	})
}

func runAuditQuery(ctx context.Context, rt *clikit.Runtime, spec cliflag.CommandSpec, args []string) int {
	common, req, err := parseAuditQueryArgs(spec, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), err)
	}
	rt = rt.WithCommon(common)
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, AuditHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(common)
	return executeAuditRead(ctx, rt, req, jsonOut)
}

func parseAuditQueryArgs(spec cliflag.CommandSpec, args []string) (clikit.CommonFlags, clikit.AuditQueryRequest, error) {
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, hErr
		}
		return helpCommon, clikit.AuditQueryRequest{}, nil
	}
	var common clikit.CommonFlags
	req := clikit.AuditQueryRequest{Limit: defaultAuditListLimit, Tail: spec.Name == "tail"}
	for _, occ := range parsed.Occurrences {
		if err := applyAuditQueryOccurrence(occ, &common, &req); err != nil {
			return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, err
		}
	}
	if len(parsed.Positionals) > 0 {
		return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	return common, req, nil
}

func applyAuditQueryOccurrence(occ cliflag.Occurrence, common *clikit.CommonFlags, req *clikit.AuditQueryRequest) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, common); handled || err != nil {
		return err
	}
	switch occ.ID {
	case "limit":
		limit, err := clikit.ParsePositiveInt("--limit", occ.Value)
		req.Limit = limit
		return err
	case "phase":
		return setValidatedAuditPhase(&req.Phase, occ.Value)
	case "outcome":
		return setValidatedAuditOutcome(&req.Outcome, occ.Value)
	case "node":
		req.NodeID = strings.TrimSpace(occ.Value)
		return nil
	case "op-id":
		id, err := security.ParseOperationID(occ.Value)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--op-id"), i18n.BoundStr("value", occ.Value))
		}
		req.OperationID = algebraic.Some(id)
		return nil
	case "trace-id":
		id, err := security.ParseTraceID(occ.Value)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--trace-id"), i18n.BoundStr("value", occ.Value))
		}
		req.TraceID = algebraic.Some(id)
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
}

func setValidatedAuditPhase(dst *string, raw string) error {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "denied", "authorized", "finalized":
		*dst = p
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--phase"), i18n.Str("allowed", "denied|authorized|finalized"), i18n.BoundStr("value", raw))
	}
}

func setValidatedAuditOutcome(dst *string, raw string) error {
	o := strings.ToLower(strings.TrimSpace(raw))
	switch o {
	case "pending", "denied", "succeeded", "failed", "canceled", "escalated", "aborted_by_crash", "outcome_unknown":
		*dst = o
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--outcome"), i18n.Str("allowed", "pending|denied|succeeded|failed|canceled|escalated|aborted_by_crash|outcome_unknown"), i18n.BoundStr("value", raw))
	}
}

func runAuditInspect(ctx context.Context, rt *clikit.Runtime, spec cliflag.CommandSpec, args []string) int {
	common, pos, err := parseAuditCommonOnly(spec, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), err)
	}
	rt = rt.WithCommon(common)
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, AuditHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(common)
	if len(pos) != 1 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "audit inspect"), i18n.Int("count", 1), i18n.Str("usage", "<operation_id>")))
	}
	opID, err := security.ParseOperationID(pos[0])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "OperationID"), i18n.BoundStr("value", pos[0])))
	}
	return executeAuditRead(ctx, rt, clikit.AuditQueryRequest{Limit: defaultAuditListLimit, OperationID: algebraic.Some(opID)}, jsonOut)
}

func executeAuditRead(ctx context.Context, rt *clikit.Runtime, req clikit.AuditQueryRequest, jsonOut bool) int {
	if rt.Hooks.ReadAuditLog == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "ReadAuditLog")))
	}
	res, err := rt.Hooks.ReadAuditLog(ctx, req)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, res, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIAuditEntriesSummary,
			i18n.Int("matched", res.TotalMatched),
			i18n.Int("shown", len(res.Entries)),
			i18n.Bool("truncated", res.Truncated),
		))
		for _, e := range res.Entries {
			_, _ = fmt.Fprintf(w, "  %s op=%s phase=%s outcome=%s risk=%s tool=%s/%s node=%s\n",
				e.Timestamp.UTC().Format("2006-01-02T15:04:05Z"), e.OperationID, e.Phase, e.Outcome, e.Risk, e.Tool, e.Action, e.NodeID)
		}
	})
}
