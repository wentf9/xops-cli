package assetview

import (
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type cardField struct {
	label string
	value string
}

func writeDetailCard(w io.Writer, st termstyle.Styler, fields []cardField) {
	maxLabel := 0
	for _, f := range fields {
		if width := termkit.StringWidth(f.label); width > maxLabel {
			maxLabel = width
		}
	}
	for _, f := range fields {
		padded := termkit.PadRightCols(f.label, maxLabel)
		_, _ = fmt.Fprintf(w, "%s  %s\n", st.Label(padded), termkit.SanitizeDisplay(f.value))
	}
}

func RenderGetNode(rt *clikit.Runtime, rev engine.Revision, g inventory.Graph, item inventory.Node, jsonOut bool) int {
	type view struct {
		OK       bool            `json:"ok"`
		Revision engine.Revision `json:"revision"`
		Node     nodeJSONView    `json:"node"`
	}
	loc := rt.Loc()
	nodeView := buildNodeJSONView(g, buildIdentityIndex(g), item)
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Node: nodeView}, func(w io.Writer) {
		noneText := loc.T(i18n.KeyCLIHostsValNone)
		fields := []cardField{
			{loc.T(i18n.KeyCLIHostsCardNode), formatNodeCardTitle(loc, item)},
			{loc.T(i18n.KeyCLIHostsCardEndpoint), formatNodeCardEndpoint(loc, g, item)},
			{loc.T(i18n.KeyCLIHostsCardLoginIdentity), formatNodeCardIdentity(loc, g, item)},
			{loc.T(i18n.KeyCLIHostsCardExecution), formatNodeCardExecution(loc, g, item, noneText)},
			{loc.T(i18n.KeyCLIHostsCardPrivilege), formatNodeCardPrivilege(loc, g, item, noneText)},
			{loc.T(i18n.KeyCLIHostsCardProxy), formatNodeCardProxy(loc, g, item)},
			{loc.T(i18n.KeyCLIHostsCardProfiles), joinProfileIDs(item.Profiles(), noneText)},
			{loc.T(i18n.KeyCLIHostsCardTags), formatNodeCardTags(g, item, noneText)},
		}
		if desc := strings.TrimSpace(item.Description()); desc != "" {
			fields = append(fields, cardField{loc.T(i18n.KeyCLIHostsCardDescription), desc})
		}
		if ss, ok := item.SyncSource().Get(); ok && ss.IsValid() {
			fields = append(fields, cardField{
				loc.T(i18n.KeyCLIHostsCardSyncSource),
				loc.T(i18n.KeyCLIHostsSyncSourceLine,
					i18n.BoundStr("format", ss.Format()),
					i18n.BoundStr("source_key", ss.SourceKey()),
					i18n.BoundStr("external_id", ss.ExternalID()),
				),
			})
		}
		if rev.IsValid() {
			fields = append(fields, cardField{loc.T(i18n.KeyCLIHostsCardRevision), termkit.ShortRevision(rev.String())})
		}
		writeDetailCard(w, rt.StdoutStyle(false), fields)
	})
}

func formatNodeCardTitle(loc *i18n.Localizer, item inventory.Node) string {
	aliases := item.Aliases()
	if len(aliases) == 0 {
		return item.ID().String()
	}
	return loc.T(
		i18n.KeyCLIHostsCardAliasesParen,
		i18n.BoundStr("id", item.ID().String()),
		i18n.BoundStr("aliases", joinAliases(aliases, "")),
	)
}

func formatNodeCardEndpoint(loc *i18n.Localizer, g inventory.Graph, item inventory.Node) string {
	if g.IsValid() {
		if h, ok := g.LookupHost(item.HostRef().String()); ok && h.IsValid() {
			return loc.T(
				i18n.KeyCLIHostsCardEndpointHost,
				i18n.BoundStr("endpoint", h.Endpoint().String()),
				i18n.BoundStr("host_id", h.ID().String()),
			)
		}
	}
	return item.HostRef().String()
}

func formatNodeCardIdentity(loc *i18n.Localizer, g inventory.Graph, item inventory.Node) string {
	if g.IsValid() {
		identIndex := buildIdentityIndex(g)
		if effID, ok := g.EffectiveNodeIdentity(item); ok {
			if ident, found := identIndex[effID]; found && ident.IsValid() {
				key := i18n.KeyCLIHostsCardIdentDetail
				if item.IdentityRef().IsNone() {
					key = i18n.KeyCLIHostsCardIdentInhDet
				}
				return loc.T(
					key,
					i18n.BoundStr("user", ident.User().String()),
					i18n.BoundStr("auth", FormatAuthKindLocalized(loc, ident.Auth())),
					i18n.BoundStr("id", ident.ID().String()),
				)
			}
			return effID.String()
		}
	}
	if directID, ok := item.IdentityRef().Get(); ok {
		return directID.String()
	}
	return loc.T(i18n.KeyCLIHostsIdentityInherited)
}

func formatNodeCardExecution(loc *i18n.Localizer, g inventory.Graph, item inventory.Node, noneText string) string {
	execOpt := item.Execution()
	if g.IsValid() {
		execOpt = g.EffectiveNodeExecution(item)
	}
	return formatExecCardValue(loc, execOpt, noneText)
}

func formatExecCardValue(loc *i18n.Localizer, execOpt algebraic.Option[execution.LaunchProfile], noneText string) string {
	ep, ok := execOpt.Get()
	if !ok || !ep.IsValid() {
		return noneText
	}
	return loc.T(
		i18n.KeyCLIHostsCardExecDetail,
		i18n.Str("dialect", ep.Dialect().String()),
		i18n.Str("interpreter", ep.Interpreter().String()),
		i18n.Str("login", ep.LoginMode().String()),
	)
}

func formatNodeCardPrivilege(loc *i18n.Localizer, g inventory.Graph, item inventory.Node, noneText string) string {
	privOpt, refOpt := item.Privilege(), item.PrivilegePasswordRef()
	if g.IsValid() {
		privOpt, refOpt = g.EffectiveNodePrivilege(item)
	}
	return formatPrivCardValue(loc, privOpt, refOpt, noneText)
}

func formatPrivCardValue(
	loc *i18n.Localizer,
	privOpt algebraic.Option[inventory.PrivilegePolicy],
	refOpt algebraic.Option[secret.Ref],
	noneText string,
) string {
	priv, ok := privOpt.Get()
	if !ok || !priv.IsValid() {
		return noneText
	}
	method := priv.Method().String()
	if priv.Method() == inventory.PrivilegePolicyNone {
		return method
	}
	if ref, hasRef := refOpt.Get(); hasRef && ref.IsValid() {
		return loc.T(i18n.KeyCLIHostsCardPrivOptInRef, i18n.Str("method", method), i18n.BoundStr("ref", ref.String()))
	}
	return loc.T(i18n.KeyCLIHostsCardPrivOptIn, i18n.Str("method", method))
}

func formatNodeCardProxy(loc *i18n.Localizer, g inventory.Graph, item inventory.Node) string {
	route := item.EffectiveProxy()
	if g.IsValid() {
		route = g.EffectiveNodeProxy(item)
	}
	return formatProxyLocalized(loc, route, loc.T(i18n.KeyCLIHostsValDirect))
}

func formatNodeCardTags(g inventory.Graph, item inventory.Node, noneText string) string {
	if g.IsValid() {
		return joinTags(g.EffectiveNodeTags(item), noneText)
	}
	return joinTags(item.Tags(), noneText)
}

func RenderGetHost(rt *clikit.Runtime, rev engine.Revision, item inventory.Host, jsonOut bool) int {
	type view struct {
		OK       bool            `json:"ok"`
		Revision engine.Revision `json:"revision"`
		Host     inventory.Host  `json:"host"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Host: item}, func(w io.Writer) {
		noneText := loc.T(i18n.KeyCLIHostsValNone)
		fields := []cardField{
			{loc.T(i18n.KeyCLIHostsCardHost), item.ID().String()},
			{loc.T(i18n.KeyCLIHostsCardEndpoint), item.Endpoint().String()},
			{loc.T(i18n.KeyCLIHostsCardAliases), joinAliases(item.Aliases(), noneText)},
			{loc.T(i18n.KeyCLIHostsCardTags), joinTags(item.Tags(), noneText)},
		}
		if desc := strings.TrimSpace(item.Description()); desc != "" {
			fields = append(fields, cardField{loc.T(i18n.KeyCLIHostsCardDescription), desc})
		}
		if ss, ok := item.SyncSource().Get(); ok && ss.IsValid() {
			fields = append(fields, cardField{
				loc.T(i18n.KeyCLIHostsCardSyncSource),
				loc.T(i18n.KeyCLIHostsSyncSourceLine,
					i18n.BoundStr("format", ss.Format()),
					i18n.BoundStr("source_key", ss.SourceKey()),
					i18n.BoundStr("external_id", ss.ExternalID()),
				),
			})
		}
		if rev.IsValid() {
			fields = append(fields, cardField{loc.T(i18n.KeyCLIHostsCardRevision), termkit.ShortRevision(rev.String())})
		}
		writeDetailCard(w, rt.StdoutStyle(false), fields)
	})
}

func RenderGetIdentity(rt *clikit.Runtime, rev engine.Revision, item inventory.Identity, jsonOut bool) int {
	type view struct {
		OK       bool               `json:"ok"`
		Revision engine.Revision    `json:"revision"`
		Identity inventory.Identity `json:"identity"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Identity: item}, func(w io.Writer) {
		noneText := loc.T(i18n.KeyCLIHostsValNone)
		fields := []cardField{
			{loc.T(i18n.KeyCLIHostsCardIdentity), item.ID().String()},
			{loc.T(i18n.KeyCLIHostsCardUser), item.User().String()},
			{loc.T(i18n.KeyCLIHostsCardAuth), FormatAuthKindLocalized(loc, item.Auth())},
			{loc.T(i18n.KeyCLIHostsCardTags), joinTags(item.Tags(), noneText)},
		}
		if desc := strings.TrimSpace(item.Description()); desc != "" {
			fields = append(fields, cardField{loc.T(i18n.KeyCLIHostsCardDescription), desc})
		}
		if ss, ok := item.SyncSource().Get(); ok && ss.IsValid() {
			fields = append(fields, cardField{
				loc.T(i18n.KeyCLIHostsCardSyncSource),
				loc.T(i18n.KeyCLIHostsSyncSourceLine,
					i18n.BoundStr("format", ss.Format()),
					i18n.BoundStr("source_key", ss.SourceKey()),
					i18n.BoundStr("external_id", ss.ExternalID()),
				),
			})
		}
		if rev.IsValid() {
			fields = append(fields, cardField{loc.T(i18n.KeyCLIHostsCardRevision), termkit.ShortRevision(rev.String())})
		}
		writeDetailCard(w, rt.StdoutStyle(false), fields)
	})
}

func RenderGetProfile(rt *clikit.Runtime, rev engine.Revision, item inventory.Profile, jsonOut bool) int {
	type view struct {
		OK       bool              `json:"ok"`
		Revision engine.Revision   `json:"revision"`
		Profile  inventory.Profile `json:"profile"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Profile: item}, func(w io.Writer) {
		noneText := loc.T(i18n.KeyCLIHostsValNone)
		identStr := noneText
		if id, ok := item.IdentityRef().Get(); ok {
			identStr = id.String()
		}
		fields := []cardField{
			{loc.T(i18n.KeyCLIHostsCardProfile), item.ID().String()},
			{loc.T(i18n.KeyCLIHostsCardIdentity), identStr},
			{loc.T(i18n.KeyCLIHostsCardProxy), formatProxyLocalized(loc, item.Proxy(), noneText)},
			{loc.T(i18n.KeyCLIHostsCardExecution), formatExecCardValue(loc, item.Execution(), noneText)},
			{loc.T(i18n.KeyCLIHostsCardPrivilege), formatPrivCardValue(loc, item.Privilege(), item.PrivilegePasswordRef(), noneText)},
			{loc.T(i18n.KeyCLIHostsCardTags), joinTags(item.Tags(), noneText)},
			{loc.T(i18n.KeyCLIHostsCardDescription), fallbackStr(item.Description(), noneText)},
		}
		if rev.IsValid() {
			fields = append(fields, cardField{loc.T(i18n.KeyCLIHostsCardRevision), termkit.ShortRevision(rev.String())})
		}
		writeDetailCard(w, rt.StdoutStyle(false), fields)
	})
}
