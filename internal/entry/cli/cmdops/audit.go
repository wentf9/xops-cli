package cmdops

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultAuditListLimit    = 50
	minAuditOpPrefixLen      = 8
	maxAuditAmbiguousDisplay = 10
)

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

type auditReconcileJSONEnvelope struct {
	OK                bool                   `json:"ok"`
	ScannedLocks      int                    `json:"scanned_locks"`
	LiveLocksSkipped  int                    `json:"live_locks_skipped"`
	DeadLocksClaimed  int                    `json:"dead_locks_claimed"`
	AbortedOperations []security.OperationID `json:"aborted_operations,omitzero"`
}

type auditReconcileClient interface {
	ReconcileCrashedAudits(ctx context.Context) (engine.ReconcileReport, error)
}

var _ auditReconcileClient = (*engine.Engine)(nil)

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
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[auditReconcileClient](clients.Reconciler, "AuditReconcileClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		rep, err := client.ReconcileCrashedAudits(ctx)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		loc := rt.Loc()
		env := auditReconcileJSONEnvelope{
			OK:                true,
			ScannedLocks:      rep.ScannedLocks(),
			LiveLocksSkipped:  rep.LiveLocksSkipped(),
			DeadLocksClaimed:  rep.DeadLocksClaimed(),
			AbortedOperations: rep.AbortedOperations(),
		}
		return rt.WriteResult(jsonOut, env, func(w io.Writer) {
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
	common, req, allPhases, err := parseAuditQueryArgs(spec, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(spec, args), err)
	}
	rt = rt.WithCommon(common)
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, AuditHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(common)
	return executeAuditQuery(ctx, rt, req, allPhases, jsonOut)
}

func parseAuditQueryArgs(spec cliflag.CommandSpec, args []string) (clikit.CommonFlags, clikit.AuditQueryRequest, bool, error) {
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, false, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, false, hErr
		}
		return helpCommon, clikit.AuditQueryRequest{}, false, nil
	}
	var common clikit.CommonFlags
	var allPhases bool
	req := clikit.AuditQueryRequest{Limit: defaultAuditListLimit, Tail: spec.Name == "tail"}
	for _, occ := range parsed.Occurrences {
		if err := applyAuditQueryOccurrence(occ, &common, &req, &allPhases); err != nil {
			return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, false, err
		}
	}
	if len(parsed.Positionals) > 0 {
		return clikit.CommonFlags{}, clikit.AuditQueryRequest{}, false, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	return common, req, allPhases, nil
}

func applyAuditQueryOccurrence(occ cliflag.Occurrence, common *clikit.CommonFlags, req *clikit.AuditQueryRequest, allPhases *bool) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, common); handled || err != nil {
		return err
	}
	switch occ.ID {
	case "limit":
		limit, err := clikit.ParsePositiveInt("--limit", occ.Value)
		req.Limit = limit
		return err
	case "all-phases":
		*allPhases = occ.BoolVal
		return nil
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
	case "search":
		req.Search = strings.TrimSpace(occ.Value)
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
		return i18n.EF(
			clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--outcome"),
			i18n.Str("allowed", "pending|denied|succeeded|failed|canceled|escalated|aborted_by_crash|outcome_unknown"),
			i18n.BoundStr("value", raw),
		)
	}
}

func executeAuditQuery(ctx context.Context, rt *clikit.Runtime, req clikit.AuditQueryRequest, allPhases, jsonOut bool) int {
	if rt.Hooks.ReadAuditLog == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "ReadAuditLog")))
	}
	res, err := rt.Hooks.ReadAuditLog(ctx, req)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if allPhases || req.Phase != "" {
		return renderAuditRaw(rt, res, jsonOut)
	}
	rawEntries := res.Entries
	if res.Truncated {
		fullReq := req
		fullReq.Limit = 0
		fullReq.Tail = false
		fullReq.Outcome = ""
		fullRes, fErr := rt.Hooks.ReadAuditLog(ctx, fullReq)
		if fErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, fErr)
		}
		rawEntries = fullRes.Entries
	}
	ops := aggregateAuditEntries(rawEntries, req.Outcome)
	totalOps := len(ops)
	shown, truncated := sliceAuditViews(ops, req.Limit, req.Tail)
	return renderAuditAggregated(rt, shown, totalOps, truncated, jsonOut)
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
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "audit inspect"), i18n.Int("count", 1), i18n.Str("usage", "<operation_id|prefix>")),
		)
	}
	raw := strings.TrimSpace(pos[0])
	opID, err := security.ParseOperationID(raw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "OperationID"), i18n.BoundStr("value", pos[0])))
	}
	if len(raw) < minAuditOpPrefixLen {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIAuditPrefixTooShort, i18n.BoundStr("value", raw)))
	}
	if rt.Hooks.ReadAuditLog == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "ReadAuditLog")))
	}
	exactRes, err := rt.Hooks.ReadAuditLog(ctx, clikit.AuditQueryRequest{Limit: 0, OperationID: algebraic.Some(opID)})
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if len(exactRes.Entries) > 0 {
		return renderAuditInspect(rt, opID.String(), exactRes.Entries, jsonOut)
	}
	return scanAuditInspectPrefix(ctx, rt, raw, jsonOut)
}

func scanAuditInspectPrefix(ctx context.Context, rt *clikit.Runtime, raw string, jsonOut bool) int {
	allRes, err := rt.Hooks.ReadAuditLog(ctx, clikit.AuditQueryRequest{Limit: 0})
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	prefixLower := strings.ToLower(raw)
	grouped := make(map[string][]clikit.AuditRecordView)
	var matchedIDs []string
	for _, entry := range allRes.Entries {
		idStr := entry.OperationID.String()
		if !strings.HasPrefix(strings.ToLower(idStr), prefixLower) {
			continue
		}
		if _, seen := grouped[idStr]; !seen {
			matchedIDs = append(matchedIDs, idStr)
		}
		grouped[idStr] = append(grouped[idStr], entry)
	}
	switch len(matchedIDs) {
	case 0:
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(engine.ErrNotFound, i18n.KeyCLIAuditOpNotFound, i18n.BoundStr("value", raw)))
	case 1:
		chosen := matchedIDs[0]
		return renderAuditInspect(rt, chosen, grouped[chosen], jsonOut)
	default:
		slices.Sort(matchedIDs)
		return failAuditAmbiguous(rt, raw, matchedIDs, grouped, jsonOut)
	}
}
