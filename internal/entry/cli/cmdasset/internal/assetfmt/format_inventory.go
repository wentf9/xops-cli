package assetfmt

import (
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// MutationView 描述资产目录 CAS 写操作（Host/Identity/Node 增改删）的规范 JSON 输出视图。
type MutationView struct {
	OK              bool                      `json:"ok"`
	Action          string                    `json:"action"`
	Revision        engine.Revision           `json:"revision"`
	Durability      engine.DurabilityOutcome  `json:"durability"`
	DeletedSecrets  []secret.Ref              `json:"deleted_secrets,omitzero"`
	RetainedSecrets []engine.RetainedSecret   `json:"retained_secrets,omitzero"`
	RenamedNodes    []engine.NodeRenameRecord `json:"renamed_nodes,omitzero"`
	Warnings        []engine.MutationWarning  `json:"warnings,omitzero"`
}

// RenderMutationResult 输出资产变更结果的 JSON 或双语文本摘要（含联动重命名、护栏漂移与过期 ID 提示）。
func RenderMutationResult(rt *clikit.Runtime, action string, res engine.MutationResult, jsonOut bool) int {
	renamed := res.RenamedNodes()
	warnings := res.Warnings()
	v := MutationView{
		OK:              true,
		Action:          action,
		Revision:        res.Revision(),
		Durability:      res.Durability(),
		DeletedSecrets:  res.DeletedSecrets(),
		RetainedSecrets: res.RetainedSecrets(),
		RenamedNodes:    renamed,
		Warnings:        warnings,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsMutationOK,
			i18n.Str("action", action),
			i18n.BoundStr("revision", res.Revision().String()),
			i18n.Str("durability", res.Durability().Status().String()),
		))
		for _, rec := range renamed {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIHostsSyncRenameLine,
				i18n.BoundStr("old", rec.OldID.String()),
				i18n.BoundStr("new", rec.NewID.String()),
				i18n.Int("jumps", len(rec.RewrittenJumpNodes)),
				i18n.Int("parents", len(rec.RewrittenParentNodes)),
			))
			for range rec.PolicyDriftWarnings {
				_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIHostsPolicyDriftWarn,
					i18n.BoundStr("old", rec.OldID.String()),
					i18n.BoundStr("new", rec.NewID.String())))
			}
		}
		for _, warn := range warnings {
			sug := warn.SuggestedID
			if sug == "" {
				sug = "new-node-id"
			}
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIHostsStaleIDWarn,
				i18n.BoundStr("node", warn.Subject),
				i18n.BoundStr("endpoint", warn.Endpoint),
				i18n.BoundStr("suggested", sug),
			))
		}
	})
}

// RenderRenameNodeResult 输出 `hosts rename-node` 的单次 CAS 原子重命名及级联重写结果。
func RenderRenameNodeResult(rt *clikit.Runtime, res engine.RenameNodeResult, jsonOut bool) int {
	type view struct {
		OK                   bool                     `json:"ok"`
		Action               string                   `json:"action"`
		OldID                inventory.NodeID         `json:"old_id"`
		NewID                inventory.NodeID         `json:"new_id"`
		KeptOldAlias         bool                     `json:"kept_old_alias,omitzero"`
		RewrittenJumpNodes   []inventory.NodeID       `json:"rewritten_jump_nodes,omitzero"`
		RewrittenParentNodes []inventory.NodeID       `json:"rewritten_parent_nodes,omitzero"`
		PolicyDriftWarnings  []domi18n.Message        `json:"policy_drift_warnings,omitzero"`
		Revision             engine.Revision          `json:"revision"`
		Durability           engine.DurabilityOutcome `json:"durability"`
	}
	v := view{
		OK:                   true,
		Action:               "rename_node",
		OldID:                res.OldID(),
		NewID:                res.NewID(),
		KeptOldAlias:         res.KeptOldAlias(),
		RewrittenJumpNodes:   res.RewrittenJumpNodes(),
		RewrittenParentNodes: res.RewrittenParentNodes(),
		PolicyDriftWarnings:  res.PolicyDriftWarnings(),
		Revision:             res.Mutation().Revision(),
		Durability:           res.Mutation().Durability(),
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsRenameOK,
			i18n.BoundStr("old", v.OldID.String()),
			i18n.BoundStr("new", v.NewID.String()),
			i18n.BoundStr("rev", v.Revision.String()),
			i18n.Int("jumps", len(v.RewrittenJumpNodes)),
			i18n.Int("parents", len(v.RewrittenParentNodes)),
			i18n.Bool("kept_alias", v.KeptOldAlias),
		))
		for range v.PolicyDriftWarnings {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIHostsPolicyDriftWarn,
				i18n.BoundStr("old", v.OldID.String()),
				i18n.BoundStr("new", v.NewID.String())))
		}
	})
}

// RenameNodeFlags 承载 `hosts rename-node` 解析后的强类型参数。
type RenameNodeFlags struct {
	Common      clikit.CommonFlags
	KeepAlias   bool
	CascadeRefs bool
	StrictDrift bool
	ExpRevRaw   string
	Pos         []string
}

// ParseRenameNodeFlags 解析 `xops hosts rename-node <old-id> <new-id>` 标志（默认 CascadeRefs=true）。
func ParseRenameNodeFlags(args []string) (RenameNodeFlags, error) {
	f := RenameNodeFlags{CascadeRefs: true}
	err := ParseLongFlags(args, &f.Common, func(cur *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "--") {
			name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
			switch name {
			case "keep-alias":
				v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
				f.KeepAlias = v
				return pErr
			case "cascade-refs":
				v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
				f.CascadeRefs = v
				return pErr
			case "strict-policy-drift":
				v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
				f.StrictDrift = v
				return pErr
			case "expected-revision":
				val, pErr := cur.ConsumeLongValue(name, inlineVal, hasEq)
				f.ExpRevRaw = val
				return pErr
			default:
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
			}
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		f.Pos = append(f.Pos, tok)
		return nil
	})
	return f, err
}

// RequireInventoryNodeManageClient 断言 runner 具备按别名查资产与原子重命名节点能力。
func RequireInventoryNodeManageClient(runner clikit.SessionRunner) (clikit.InventoryNodeManageClient, error) {
	c, ok := runner.(clikit.InventoryNodeManageClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "InventoryNodeManageClient"))
	}
	return c, nil
}

// RenderResolvedTarget 输出 `hosts resolve` 的目标解析结果（含三级解析溯源轨迹与可选 AdHocRule 命中模板）。
func RenderResolvedTarget(rt *clikit.Runtime, res engine.ResolvedTarget, jsonOut bool) int {
	targetHop, _ := res.Plan().Target()
	type view struct {
		OK                  bool                                         `json:"ok"`
		NodeID              string                                       `json:"node_id"`
		Origin              string                                       `json:"origin"`
		Endpoint            string                                       `json:"endpoint"`
		HopCount            int                                          `json:"hop_count"`
		PlanDigest          string                                       `json:"plan_digest"`
		MatchedAdHocProfile string                                       `json:"matched_adhoc_profile,omitzero"`
		Trace               algebraic.Option[domdns.ResolutionTraceView] `json:"trace,omitzero"`
	}
	var traceOpt algebraic.Option[domdns.ResolutionTraceView]
	if tr := res.Trace(); tr.IsValid() {
		traceOpt = algebraic.Some(tr.ToView())
	}
	matchedProf := ""
	if pid, ok := res.MatchedAdHocProfile().Get(); ok {
		matchedProf = pid.String()
	}
	v := view{
		OK:                  true,
		NodeID:              res.NodeID(),
		Origin:              res.OriginKind().String(),
		Endpoint:            targetHop.Endpoint().String(),
		HopCount:            res.Plan().Len(),
		PlanDigest:          res.Plan().PlanDigest().String(),
		MatchedAdHocProfile: matchedProf,
		Trace:               traceOpt,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsResolved,
			i18n.BoundStr("node", v.NodeID),
			i18n.Str("origin", v.Origin),
			i18n.BoundStr("endpoint", v.Endpoint),
			i18n.Int("hops", v.HopCount),
			i18n.Str("digest", v.PlanDigest),
		))
		if line := FormatResolutionTraceLine(res.Trace()); line != "" {
			_, _ = fmt.Fprintln(w, line)
		}
	})
}

// RenderDAGReport 输出 `hosts validate-dag` 的拓扑校验结果。
func RenderDAGReport(rt *clikit.Runtime, rep inventory.DAGReport, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, rep, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsDAGValid,
			i18n.Int("max_depth", rep.MaxObservedDepth),
			i18n.Int("nodes", len(rep.TopoOrder)),
			i18n.Int("cycles", len(rep.Cycles)),
		))
	})
}

// RenderSecretRefCheck 输出 `hosts check-secret-refs` 的凭据引用扫描结果。
func RenderSecretRefCheck(rt *clikit.Runtime, refs []inventory.SecretReference, jsonOut bool) int {
	type view struct {
		OK         bool                        `json:"ok"`
		References []inventory.SecretReference `json:"references"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, References: refs}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIHostsFoundRefs, i18n.Int("count", len(refs))))
		for _, r := range refs {
			_, _ = fmt.Fprintf(w, "  %s owner=%s ref=%s\n", r.Location, r.OwnerID, r.Ref)
		}
	})
}

// RenderNodesList 输出 `hosts list --kind nodes` 列表结果（适配可选 IdentityRef 与 Profiles）。
func RenderNodesList(rt *clikit.Runtime, rev engine.Revision, nodes []inventory.Node, jsonOut bool) int {
	type view struct {
		OK       bool             `json:"ok"`
		Revision engine.Revision  `json:"revision"`
		Nodes    []inventory.Node `json:"nodes"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Nodes: nodes}, func(w io.Writer) {
		for _, n := range nodes {
			_, _ = fmt.Fprintf(w, "%-20s host=%-18s identity=%-18s origin=%s%s%s\n",
				n.ID(), n.HostRef(), formatOptionalNodeIdentity(loc, n.IdentityRef()), n.OriginKind(),
				formatNodeProfilesSuffix(n), formatNodePrivSuffix(n))
		}
	})
}

// RenderHostsList 输出 `hosts list --kind hosts` 列表结果。
func RenderHostsList(rt *clikit.Runtime, rev engine.Revision, hosts []inventory.Host, jsonOut bool) int {
	type view struct {
		OK       bool             `json:"ok"`
		Revision engine.Revision  `json:"revision"`
		Hosts    []inventory.Host `json:"hosts"`
	}
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Hosts: hosts}, func(w io.Writer) {
		for _, h := range hosts {
			_, _ = fmt.Fprintf(w, "%-20s endpoint=%s%s\n", h.ID(), h.Endpoint(), formatHostAliasesSuffix(h))
		}
	})
}

// RenderIdentitiesList 输出 `hosts list --kind identities` 列表结果。
func RenderIdentitiesList(rt *clikit.Runtime, rev engine.Revision, idents []inventory.Identity, jsonOut bool) int {
	type view struct {
		OK         bool                 `json:"ok"`
		Revision   engine.Revision      `json:"revision"`
		Identities []inventory.Identity `json:"identities"`
	}
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Identities: idents}, func(w io.Writer) {
		for _, id := range idents {
			_, _ = fmt.Fprintf(w, "%-20s user=%-14s auth=%s\n", id.ID(), id.User(), formatAuthSummary(id.Auth()))
		}
	})
}

// RenderAllAssetsList 输出 `hosts list --kind all` 完整资产快照结果（含 Profiles 与 DefaultIdentity）。
func RenderAllAssetsList(rt *clikit.Runtime, snap engine.InventorySnapshot, jsonOut bool) int {
	g := snap.Graph()
	return renderAllAssetsView(rt, snap.Revision(), g.Hosts(), g.Identities(), g.Profiles(), g.Nodes(), g.DefaultIdentity(), jsonOut)
}

func renderAllAssetsView(
	rt *clikit.Runtime,
	rev engine.Revision,
	hosts []inventory.Host,
	idents []inventory.Identity,
	profiles []inventory.Profile,
	nodes []inventory.Node,
	defIdent algebraic.Option[inventory.IdentityID],
	jsonOut bool,
) int {
	type view struct {
		OK              bool                                   `json:"ok"`
		Revision        engine.Revision                        `json:"revision"`
		DefaultIdentity algebraic.Option[inventory.IdentityID] `json:"default_identity,omitzero"`
		Hosts           []inventory.Host                       `json:"hosts"`
		Identities      []inventory.Identity                   `json:"identities"`
		Profiles        []inventory.Profile                    `json:"profiles,omitzero"`
		Nodes           []inventory.Node                       `json:"nodes"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{
		OK: true, Revision: rev, DefaultIdentity: defIdent,
		Hosts: hosts, Identities: idents, Profiles: profiles, Nodes: nodes,
	}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsAllSummary,
			i18n.BoundStr("revision", rev.String()),
			i18n.Int("hosts", len(hosts)),
			i18n.Int("identities", len(idents)),
			i18n.Int("profiles", len(profiles)),
			i18n.Int("nodes", len(nodes)),
			i18n.BoundStr("default_identity", formatDefaultIdentityValue(defIdent)),
		))
	})
}

// RenderGetNode 输出单个节点详情（适配可选 IdentityRef、Profiles 与可选 SyncSource）。
func RenderGetNode(rt *clikit.Runtime, rev engine.Revision, item inventory.Node, jsonOut bool) int {
	type view struct {
		OK       bool            `json:"ok"`
		Revision engine.Revision `json:"revision"`
		Node     inventory.Node  `json:"node"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Node: item}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "node=%s host=%s identity=%s origin=%s%s%s revision=%s\n",
			item.ID(), item.HostRef(), formatOptionalNodeIdentity(loc, item.IdentityRef()),
			item.OriginKind(), formatNodeProfilesSuffix(item), formatNodePrivSuffix(item), rev)
		writeSyncSourceLine(loc, w, item.SyncSource())
	})
}

// RenderGetHost 输出单个主机详情（含可选 SyncSource）。
func RenderGetHost(rt *clikit.Runtime, rev engine.Revision, item inventory.Host, jsonOut bool) int {
	type view struct {
		OK       bool            `json:"ok"`
		Revision engine.Revision `json:"revision"`
		Host     inventory.Host  `json:"host"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Host: item}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "host=%s endpoint=%s%s revision=%s\n", item.ID(), item.Endpoint(), formatHostAliasesSuffix(item), rev)
		writeSyncSourceLine(loc, w, item.SyncSource())
	})
}

// RenderGetIdentity 输出单个身份详情（含可选 SyncSource）。
func RenderGetIdentity(rt *clikit.Runtime, rev engine.Revision, item inventory.Identity, jsonOut bool) int {
	type view struct {
		OK       bool               `json:"ok"`
		Revision engine.Revision    `json:"revision"`
		Identity inventory.Identity `json:"identity"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Identity: item}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "identity=%s user=%s auth=%s revision=%s\n", item.ID(), item.User(), formatAuthSummary(item.Auth()), rev)
		writeSyncSourceLine(loc, w, item.SyncSource())
	})
}

func formatHostAliasesSuffix(h inventory.Host) string {
	aliases := h.Aliases()
	if len(aliases) == 0 {
		return ""
	}
	parts := make([]string, 0, len(aliases))
	for _, a := range aliases {
		parts = append(parts, a.String())
	}
	return " aliases=" + strings.Join(parts, ",")
}

func formatNodePrivSuffix(n inventory.Node) string {
	p, ok := n.Privilege().Get()
	if !ok {
		return ""
	}
	return " privilege=" + p.Method().String()
}

func formatAuthSummary(auth inventory.AuthMethod) string {
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		if v.PasswordRef().IsNone() {
			return "password(prompt)"
		}
		return v.Kind().String()
	case *inventory.AuthPrivateKey:
		return v.Kind().String()
	case *inventory.AuthAgent:
		return v.Kind().String()
	case *inventory.AuthKeyboardInteractive:
		return v.Kind().String()
	case *inventory.AuthComposite:
		return v.Kind().String()
	default:
		return inventory.AuthMethodKindInvalid.String()
	}
}
