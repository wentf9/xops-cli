package assetprof

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type profileBatchClient interface {
	BatchAttachProfile(ctx context.Context, req engine.BatchProfileRequest) (engine.BatchProfileResult, error)
	BatchDetachProfile(ctx context.Context, req engine.BatchProfileRequest) (engine.BatchProfileResult, error)
}

var _ profileBatchClient = (*engine.InventoryFacade)(nil)

type profileBatchFlags struct {
	common        clikit.CommonFlags
	tags          []inventory.Tag
	nodeIDs       []string
	clearIdentity bool
	dryRun        bool
	expRevRaw     string
	pos           []string
}

func runProfileBatch(ctx context.Context, rt *clikit.Runtime, isDetach bool, args []string, helpText func(*i18n.Localizer) string) int {
	subName := "attach"
	if isDetach {
		subName = "detach"
	}
	spec := assetfmt.HostsProfileLeafSpec(subName)
	f, err := parseProfileBatchFlags(spec, isDetach, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	req, err := buildProfileBatchRequest(f, isDetach)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, cErr := clikit.RequireCap[profileBatchClient](clients.Inventory, "ProfileBatchClient")
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		var res engine.BatchProfileResult
		var runErr error
		if isDetach {
			res, runErr = client.BatchDetachProfile(ctx, req)
		} else {
			res, runErr = client.BatchAttachProfile(ctx, req)
		}
		if runErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, runErr)
		}
		return renderProfileBatchResult(rt, res, jsonOut)
	})
}

func parseProfileBatchFlags(spec cliflag.CommandSpec, isDetach bool, args []string) (profileBatchFlags, error) {
	var f profileBatchFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "tag":
			return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.tags)
		case "nodes":
			items, cErr := clikit.ParseNonEmptyCSV(clikit.OccFlagLabel(occ), occ.Value)
			if cErr != nil {
				return cErr
			}
			f.nodeIDs = append(f.nodeIDs, items...)
			return nil
		case "clear-identity":
			if isDetach {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
			}
			f.clearIdentity = occ.BoolVal
			return nil
		case "dry-run":
			f.dryRun = occ.BoolVal
			return nil
		case "expected-revision":
			f.expRevRaw = occ.Value
			return nil
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
	})
	f.pos = pos
	return f, err
}

func buildProfileBatchRequest(f profileBatchFlags, isDetach bool) (engine.BatchProfileRequest, error) {
	cmd := "hosts profile attach"
	if isDetach {
		cmd = "hosts profile detach"
	}
	if len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "" {
		return engine.BatchProfileRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact,
			i18n.Str("cmd", cmd), i18n.Int("count", 1), i18n.Str("usage", "<profile-id>"))
	}
	pid, err := inventory.ParseProfileID(f.pos[0])
	if err != nil {
		return engine.BatchProfileRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
			i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldProfileID)), i18n.BoundStr("value", f.pos[0]))
	}
	if len(f.tags) == 0 && len(f.nodeIDs) == 0 {
		return engine.BatchProfileRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsProfileSelectorRequired)
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.BatchProfileRequest{}, err
	}
	return engine.BatchProfileRequest{
		ProfileID:        pid,
		Tags:             f.tags,
		NodeIDs:          f.nodeIDs,
		ClearIdentity:    f.clearIdentity,
		DryRun:           f.dryRun,
		ExpectedRevision: expRev,
		ScopeSummary:     cmd + " " + pid.String(),
	}, nil
}

func renderProfileBatchResult(rt *clikit.Runtime, res engine.BatchProfileResult, jsonOut bool) int {
	action := "attach_profile"
	if res.IsDetach() {
		action = "detach_profile"
	}
	type view struct {
		OK                 bool                                       `json:"ok"`
		Action             string                                     `json:"action"`
		ProfileID          inventory.ProfileID                        `json:"profile_id"`
		DryRun             bool                                       `json:"dry_run,omitzero"`
		MatchedNodes       []inventory.NodeID                         `json:"matched_nodes,omitzero"`
		UpdatedNodes       []inventory.NodeID                         `json:"updated_nodes,omitzero"`
		UnchangedNodes     []inventory.NodeID                         `json:"unchanged_nodes,omitzero"`
		ShadowedNodes      []inventory.NodeID                         `json:"shadowed_nodes,omitzero"`
		PrunedIdentities   []inventory.IdentityID                     `json:"pruned_identities,omitzero"`
		RetainedIdentities []inventory.IdentityID                     `json:"retained_identities,omitzero"`
		Revision           algebraic.Option[engine.Revision]          `json:"revision,omitzero"`
		Durability         algebraic.Option[engine.DurabilityOutcome] `json:"durability,omitzero"`
	}
	v := view{
		OK: true, Action: action, ProfileID: res.ProfileID(), DryRun: res.DryRun(),
		MatchedNodes: res.MatchedNodeIDs(), UpdatedNodes: res.UpdatedNodeIDs(),
		UnchangedNodes: res.UnchangedNodeIDs(), ShadowedNodes: res.ShadowedNodeIDs(),
		PrunedIdentities: res.PrunedIdentityIDs(), RetainedIdentities: res.RetainedIdentityIDs(),
		Revision: res.Revision(), Durability: res.Durability(),
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		writeProfileBatchHuman(rt, w, res)
	})
}

func writeProfileBatchHuman(rt *clikit.Runtime, w io.Writer, res engine.BatchProfileResult) {
	loc := rt.Loc()
	st := rt.StdoutStyle(false)
	shortRev := "-"
	if rev, ok := res.Revision().Get(); ok && rev.IsValid() {
		if s := termkit.ShortRevision(rev.String()); s != "" {
			shortRev = s
		}
	}
	msgKey := i18n.KeyCLIHostsProfileAttached
	if res.IsDetach() {
		msgKey = i18n.KeyCLIHostsProfileDetached
	}
	if res.DryRun() {
		msgKey = i18n.KeyCLIHostsProfileBatchDryRun
	}
	summary := loc.T(msgKey,
		i18n.BoundStr("id", res.ProfileID().String()),
		i18n.Int("matched", len(res.MatchedNodeIDs())),
		i18n.Int("updated", len(res.UpdatedNodeIDs())),
		i18n.Int("unchanged", len(res.UnchangedNodeIDs())),
		i18n.BoundStr("revision", shortRev),
	)
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, summary))
	if sh := res.ShadowedNodeIDs(); len(sh) > 0 {
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, loc.T(
			i18n.KeyCLIHostsProfileShadowedWarn,
			i18n.BoundStr("id", res.ProfileID().String()),
			i18n.Int("count", len(sh)),
			i18n.BoundStr("nodes", joinNodeIDs(sh)),
		)))
	}
	if pr := res.PrunedIdentityIDs(); len(pr) > 0 {
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleHint, loc.T(
			i18n.KeyCLIHostsProfilePrunedIdents,
			i18n.BoundStr("ids", joinIdentityIDs(pr)),
		)))
	}
	if ret := res.RetainedIdentityIDs(); len(ret) > 0 {
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, loc.T(
			i18n.KeyCLIHostsProfileRetainedSecretIdents,
			i18n.BoundStr("ids", joinIdentityIDs(ret)),
		)))
	}
	if dur, ok := res.Durability().Get(); ok {
		assetview.WriteDurabilityWarningIfUncertain(loc, st, w, dur)
	}
}

func joinNodeIDs(ids []inventory.NodeID) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id.String()
	}
	return strings.Join(parts, ",")
}

func joinIdentityIDs(ids []inventory.IdentityID) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id.String()
	}
	return strings.Join(parts, ",")
}
