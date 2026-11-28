package assetfmt

import (
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// MutationView 描述资产目录 CAS 写操作（Host/Identity/Node 增改删）的规范 JSON 输出视图。
type MutationView struct {
	OK              bool                     `json:"ok"`
	Action          string                   `json:"action"`
	Revision        engine.Revision          `json:"revision"`
	Durability      engine.DurabilityOutcome `json:"durability"`
	DeletedSecrets  []secret.Ref             `json:"deleted_secrets,omitzero"`
	RetainedSecrets []engine.RetainedSecret  `json:"retained_secrets,omitzero"`
}

// RenderMutationResult 输出资产变更结果的 JSON 或双语文本摘要。
func RenderMutationResult(rt *clikit.Runtime, action string, res engine.MutationResult, jsonOut bool) int {
	v := MutationView{
		OK:              true,
		Action:          action,
		Revision:        res.Revision(),
		Durability:      res.Durability(),
		DeletedSecrets:  res.DeletedSecrets(),
		RetainedSecrets: res.RetainedSecrets(),
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsMutationOK,
			i18n.Str("action", action),
			i18n.BoundStr("revision", res.Revision().String()),
			i18n.Str("durability", res.Durability().Status().String()),
		))
	})
}

// RenderResolvedTarget 输出 `hosts resolve` 的目标解析结果。
func RenderResolvedTarget(rt *clikit.Runtime, res engine.ResolvedTarget, jsonOut bool) int {
	targetHop, _ := res.Plan().Target()
	type view struct {
		OK         bool   `json:"ok"`
		NodeID     string `json:"node_id"`
		Origin     string `json:"origin"`
		Endpoint   string `json:"endpoint"`
		HopCount   int    `json:"hop_count"`
		PlanDigest string `json:"plan_digest"`
	}
	v := view{
		OK:         true,
		NodeID:     res.NodeID(),
		Origin:     res.OriginKind().String(),
		Endpoint:   targetHop.Endpoint().String(),
		HopCount:   res.Plan().Len(),
		PlanDigest: res.Plan().PlanDigest().String(),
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

// RenderNodesList 输出 `hosts list --kind nodes` 列表结果。
func RenderNodesList(rt *clikit.Runtime, rev engine.Revision, nodes []inventory.Node, jsonOut bool) int {
	type view struct {
		OK       bool             `json:"ok"`
		Revision engine.Revision  `json:"revision"`
		Nodes    []inventory.Node `json:"nodes"`
	}
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Nodes: nodes}, func(w io.Writer) {
		for _, n := range nodes {
			_, _ = fmt.Fprintf(w, "%-20s host=%-18s identity=%-18s origin=%s%s\n", n.ID(), n.HostRef(), n.IdentityRef(), n.OriginKind(), formatNodePrivSuffix(n))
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

// RenderAllAssetsList 输出 `hosts list --kind all` 完整资产快照结果。
func RenderAllAssetsList(rt *clikit.Runtime, snap engine.InventorySnapshot, jsonOut bool) int {
	g := snap.Graph()
	type view struct {
		OK         bool                 `json:"ok"`
		Revision   engine.Revision      `json:"revision"`
		Hosts      []inventory.Host     `json:"hosts"`
		Identities []inventory.Identity `json:"identities"`
		Nodes      []inventory.Node     `json:"nodes"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: snap.Revision(), Hosts: g.Hosts(), Identities: g.Identities(), Nodes: g.Nodes()}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsAllSummary,
			i18n.BoundStr("revision", snap.Revision().String()),
			i18n.Int("hosts", len(g.Hosts())),
			i18n.Int("identities", len(g.Identities())),
			i18n.Int("nodes", len(g.Nodes())),
		))
	})
}

// RenderGetNode 输出单个节点详情。
func RenderGetNode(rt *clikit.Runtime, rev engine.Revision, item inventory.Node, jsonOut bool) int {
	type view struct {
		OK       bool            `json:"ok"`
		Revision engine.Revision `json:"revision"`
		Node     inventory.Node  `json:"node"`
	}
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Node: item}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "node=%s host=%s identity=%s origin=%s%s revision=%s\n", item.ID(), item.HostRef(), item.IdentityRef(), item.OriginKind(), formatNodePrivSuffix(item), rev)
	})
}

// RenderGetHost 输出单个主机详情。
func RenderGetHost(rt *clikit.Runtime, rev engine.Revision, item inventory.Host, jsonOut bool) int {
	type view struct {
		OK       bool            `json:"ok"`
		Revision engine.Revision `json:"revision"`
		Host     inventory.Host  `json:"host"`
	}
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Host: item}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "host=%s endpoint=%s%s revision=%s\n", item.ID(), item.Endpoint(), formatHostAliasesSuffix(item), rev)
	})
}

// RenderGetIdentity 输出单个身份详情。
func RenderGetIdentity(rt *clikit.Runtime, rev engine.Revision, item inventory.Identity, jsonOut bool) int {
	type view struct {
		OK       bool               `json:"ok"`
		Revision engine.Revision    `json:"revision"`
		Identity inventory.Identity `json:"identity"`
	}
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Identity: item}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "identity=%s user=%s auth=%s revision=%s\n", item.ID(), item.User(), formatAuthSummary(item.Auth()), rev)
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

// RenderImportFormats 输出 `config formats` 支持的导入格式清单。
func RenderImportFormats(rt *clikit.Runtime, formats []string, jsonOut bool) int {
	type view struct {
		OK      bool     `json:"ok"`
		Formats []string `json:"formats"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Formats: formats}, func(w io.Writer) {
		if len(formats) == 0 {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIConfigNoFormats))
			return
		}
		for _, f := range formats {
			_, _ = fmt.Fprintf(w, "%s\n", f)
		}
	})
}

// RenderImportPlan 输出 `config import --plan` 预检报告。
func RenderImportPlan(rt *clikit.Runtime, preview engine.ImportPreview, jsonOut bool) int {
	rep := preview.Report()
	type view struct {
		OK           bool                   `json:"ok"`
		BaseRevision engine.Revision        `json:"base_revision"`
		Report       inventory.ImportReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, BaseRevision: preview.BaseRevision(), Report: rep}, func(w io.Writer) {
		RenderImportReportText(loc, w, i18n.KeyCLIConfigImportLabelPlan, preview.BaseRevision(), false, rep)
	})
}

// RenderImportApply 输出 `config import` 执行落盘报告。
func RenderImportApply(rt *clikit.Runtime, res engine.ImportResult, jsonOut bool) int {
	rep := res.Report()
	type view struct {
		OK         bool                                       `json:"ok"`
		Applied    bool                                       `json:"applied"`
		Revision   engine.Revision                            `json:"revision"`
		Durability algebraic.Option[engine.DurabilityOutcome] `json:"durability,omitzero"`
		Report     inventory.ImportReport                     `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{
		OK: true, Applied: res.Applied(), Revision: res.Revision(), Durability: res.Durability(), Report: rep,
	}, func(w io.Writer) {
		RenderImportReportText(loc, w, i18n.KeyCLIConfigImportLabelImport, res.Revision(), res.Applied(), rep)
	})
}

// RenderImportReportText 以双语文本渲染导入摘要、变更明细与双轨告警列表。
func RenderImportReportText(loc *i18n.Localizer, w io.Writer, labelKey domi18n.MessageID, rev engine.Revision, applied bool, rep inventory.ImportReport) {
	eff := clikit.EnsureLocalizer(loc)
	_, _ = fmt.Fprintln(w, eff.T(
		i18n.KeyCLIConfigImportSummary,
		i18n.BoundStr("label", eff.T(labelKey)),
		i18n.BoundStr("format", rep.SourceFormat),
		i18n.BoundStr("revision", rev.String()),
		i18n.Bool("applied", applied),
		i18n.Int("add", rep.AddCount),
		i18n.Int("unchanged", rep.UnchangedCount),
		i18n.Int("conflict", rep.ConflictCount),
		i18n.Int("warnings", len(rep.Warnings)),
	))
	for _, entry := range rep.Entries {
		_, _ = fmt.Fprintf(w, "  [%s] %s/%s %s\n", entry.Action, entry.AssetKind, entry.AssetID, entry.Reason)
	}
	for _, warn := range rep.Warnings {
		msgText := warn.Message()
		if msg, ok := warn.LocalizedMessage().Get(); ok && msg.IsValid() {
			msgText = eff.Render(msg)
		}
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIConfigImportWarnLine, i18n.BoundStr("code", warn.Code()), i18n.BoundStr("subject", warn.Subject()), i18n.BoundStr("message", msgText)))
	}
}
