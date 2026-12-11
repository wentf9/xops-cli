package assetfmt

import (
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type MutationView = assetview.MutationView

func RenderMutationResult(rt *clikit.Runtime, action, subjectID string, res engine.MutationResult, jsonOut bool) int {
	return assetview.RenderMutationResult(rt, action, subjectID, res, jsonOut)
}

func RenderRenameNodeResult(rt *clikit.Runtime, res engine.RenameNodeResult, jsonOut bool) int {
	return assetview.RenderRenameNodeResult(rt, res, jsonOut)
}

type RenameNodeFlags struct {
	Common      clikit.CommonFlags
	KeepAlias   bool
	CascadeRefs bool
	StrictDrift bool
	ExpRevRaw   string
	Pos         []string
}

func ParseRenameNodeFlags(args []string) (RenameNodeFlags, error) {
	f := RenameNodeFlags{CascadeRefs: true}
	pos, err := ParseSpecFlags(HostsNodeLeafSpec("rename"), args, true, &f.Common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "keep-alias":
			f.KeepAlias = occ.BoolVal
		case "cascade-refs":
			f.CascadeRefs = occ.BoolVal
		case "strict-policy-drift":
			f.StrictDrift = occ.BoolVal
		case "expected-revision":
			f.ExpRevRaw = occ.Value
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	f.Pos = pos
	return f, err
}

func paintBoundedParam(st termstyle.Styler, role termstyle.Role, raw string) string {
	return termstyle.PaintBoundedParam(st, role, raw)
}

type resolvedTargetView struct {
	OK                  bool                                         `json:"ok"`
	NodeID              string                                       `json:"node_id"`
	Origin              string                                       `json:"origin"`
	Endpoint            string                                       `json:"endpoint"`
	HopCount            int                                          `json:"hop_count"`
	PlanDigest          string                                       `json:"plan_digest"`
	MatchedAdHocProfile string                                       `json:"matched_adhoc_profile,omitzero"`
	Trace               algebraic.Option[domdns.ResolutionTraceView] `json:"trace,omitzero"`
}

func RenderResolvedTarget(rt *clikit.Runtime, res engine.ResolvedTarget, jsonOut bool) int {
	targetHop, _ := res.Plan().Target()
	var traceOpt algebraic.Option[domdns.ResolutionTraceView]
	if tr := res.Trace(); tr.IsValid() {
		traceOpt = algebraic.Some(tr.ToView())
	}
	matchedProf := ""
	if pid, ok := res.MatchedAdHocProfile().Get(); ok {
		matchedProf = pid.String()
	}
	v := resolvedTargetView{
		OK:                  true,
		NodeID:              res.NodeID(),
		Origin:              res.OriginKind().String(),
		Endpoint:            targetHop.Endpoint().String(),
		HopCount:            res.Plan().Len(),
		PlanDigest:          res.Plan().PlanDigest().String(),
		MatchedAdHocProfile: matchedProf,
		Trace:               traceOpt,
	}
	return renderResolvedTargetView(rt, v, res.Trace(), jsonOut)
}

func renderResolvedTargetView(rt *clikit.Runtime, v resolvedTargetView, trace domdns.ResolutionTrace, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsResolved,
			i18n.BoundStr("node", paintBoundedParam(st, termstyle.RoleAccent, v.NodeID)),
			i18n.Str("origin", v.Origin),
			i18n.BoundStr("endpoint", termkit.SanitizeDisplay(v.Endpoint)),
			i18n.Int("hops", v.HopCount),
			i18n.Str("digest", v.PlanDigest),
		))
		if line := assetview.FormatLocalizedTraceLine(loc, trace); line != "" {
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleMuted, line))
		}
	})
}

func RenderDAGReport(rt *clikit.Runtime, rep inventory.DAGReport, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, rep, func(w io.Writer) {
		role := termstyle.RoleSuccess
		if len(rep.Cycles) > 0 {
			role = termstyle.RoleError
		}
		msg := loc.T(
			i18n.KeyCLIHostsDAGValid,
			i18n.Int("max_depth", rep.MaxObservedDepth),
			i18n.Int("nodes", len(rep.TopoOrder)),
			i18n.Int("cycles", len(rep.Cycles)),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(role, msg))
	})
}

func RenderSecretRefCheck(rt *clikit.Runtime, refs []inventory.SecretReference, jsonOut bool) int {
	type view struct {
		OK         bool                        `json:"ok"`
		References []inventory.SecretReference `json:"references"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, References: refs}, func(w io.Writer) {
		summary := loc.T(i18n.KeyCLIHostsFoundRefs, i18n.Int("count", len(refs)))
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleHeading, summary))
		for _, r := range refs {
			_, _ = fmt.Fprintf(w, "  %s owner=%s ref=%s\n", termkit.SanitizeDisplay(string(r.Location)), termkit.SanitizeDisplay(r.OwnerID), termkit.SanitizeDisplay(r.Ref.String()))
		}
	})
}

func RenderNodesList(rt *clikit.Runtime, rev engine.Revision, g inventory.Graph, nodes []inventory.Node, wide, filtered, jsonOut bool) int {
	return assetview.RenderNodesList(rt, rev, g, nodes, wide, filtered, jsonOut)
}

func RenderHostsList(rt *clikit.Runtime, rev engine.Revision, hosts []inventory.Host, wide, jsonOut bool) int {
	return assetview.RenderHostsList(rt, rev, hosts, wide, jsonOut)
}

func RenderIdentitiesList(rt *clikit.Runtime, rev engine.Revision, idents []inventory.Identity, wide, jsonOut bool) int {
	return assetview.RenderIdentitiesList(rt, rev, idents, wide, jsonOut)
}

func RenderAllAssetsList(rt *clikit.Runtime, snap engine.InventorySnapshot, wide, jsonOut bool) int {
	g := snap.Graph()
	return renderAllAssetsView(rt, snap.Revision(), g, g.Hosts(), g.Identities(), g.Profiles(), g.Nodes(), g.DefaultIdentity(), wide, jsonOut)
}

func renderAllAssetsView(
	rt *clikit.Runtime,
	rev engine.Revision,
	g inventory.Graph,
	hosts []inventory.Host,
	idents []inventory.Identity,
	profiles []inventory.Profile,
	nodes []inventory.Node,
	defIdent algebraic.Option[inventory.IdentityID],
	wide, jsonOut bool,
) int {
	return assetview.RenderAllAssets(rt, rev, g, hosts, idents, profiles, nodes, defIdent, wide, jsonOut)
}

func RenderGetNode(rt *clikit.Runtime, rev engine.Revision, g inventory.Graph, item inventory.Node, jsonOut bool) int {
	return assetview.RenderGetNode(rt, rev, g, item, jsonOut)
}

func RenderGetHost(rt *clikit.Runtime, rev engine.Revision, item inventory.Host, jsonOut bool) int {
	return assetview.RenderGetHost(rt, rev, item, jsonOut)
}

func RenderGetIdentity(rt *clikit.Runtime, rev engine.Revision, item inventory.Identity, jsonOut bool) int {
	return assetview.RenderGetIdentity(rt, rev, item, jsonOut)
}
