package assetview

import (
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func IsStdoutTTY(rt *clikit.Runtime) bool {
	if rt == nil {
		return false
	}
	if rt.Hooks.StdoutIsTTY != nil {
		return rt.Hooks.StdoutIsTTY()
	}
	if rt.IsStdoutTTY() {
		return true
	}
	if rt.Stdout == nil {
		return false
	}
	_, ok := rt.StreamTTYCols(rt.Stdout)
	return ok
}

func RenderNodesList(
	rt *clikit.Runtime,
	rev engine.Revision,
	g inventory.Graph,
	nodes []inventory.Node,
	wide, filtered, jsonOut bool,
) int {
	type view struct {
		OK       bool            `json:"ok"`
		Revision engine.Revision `json:"revision"`
		Nodes    []nodeJSONView  `json:"nodes"`
	}
	loc := rt.Loc()
	tty := IsStdoutTTY(rt)
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Nodes: buildNodeJSONViews(g, nodes)}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		if len(nodes) == 0 {
			if !filtered && tty {
				_, _ = io.WriteString(w, loc.T(i18n.KeyCLIHostsEmptyOnboarding))
			}
			return
		}
		writeNodesTable(w, loc, st, g, nodes, wide, "")
	})
}

func RenderHostsList(rt *clikit.Runtime, rev engine.Revision, hosts []inventory.Host, wide, jsonOut bool) int {
	type view struct {
		OK       bool             `json:"ok"`
		Revision engine.Revision  `json:"revision"`
		Hosts    []inventory.Host `json:"hosts"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Hosts: hosts}, func(w io.Writer) {
		if len(hosts) == 0 {
			return
		}
		writeHostsTable(w, loc, rt.StdoutStyle(false), hosts, wide, "")
	})
}

func RenderIdentitiesList(rt *clikit.Runtime, rev engine.Revision, idents []inventory.Identity, wide, jsonOut bool) int {
	type view struct {
		OK         bool                 `json:"ok"`
		Revision   engine.Revision      `json:"revision"`
		Identities []inventory.Identity `json:"identities"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Identities: idents}, func(w io.Writer) {
		if len(idents) == 0 {
			return
		}
		writeIdentitiesTable(w, loc, rt.StdoutStyle(false), idents, wide, "")
	})
}

func RenderProfilesList(rt *clikit.Runtime, rev engine.Revision, profiles []inventory.Profile, wide, jsonOut bool) int {
	type view struct {
		OK       bool                `json:"ok"`
		Revision engine.Revision     `json:"revision"`
		Profiles []inventory.Profile `json:"profiles"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Revision: rev, Profiles: profiles}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		if len(profiles) == 0 {
			_, _ = fmt.Fprintln(w, st.Muted(loc.T(i18n.KeyCLIHostsProfilesEmpty)))
			return
		}
		writeProfilesTable(w, loc, st, profiles, wide, "")
	})
}

func RenderAllAssets(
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
	type view struct {
		OK              bool                                   `json:"ok"`
		Revision        engine.Revision                        `json:"revision"`
		DefaultIdentity algebraic.Option[inventory.IdentityID] `json:"default_identity,omitzero"`
		Hosts           []inventory.Host                       `json:"hosts"`
		Identities      []inventory.Identity                   `json:"identities"`
		Profiles        []inventory.Profile                    `json:"profiles,omitzero"`
		Nodes           []nodeJSONView                         `json:"nodes"`
	}
	loc := rt.Loc()
	revDisp := termkit.ShortRevision(rev.String())
	if wide {
		revDisp = rev.String()
	}
	return rt.WriteResult(jsonOut, view{
		OK: true, Revision: rev, DefaultIdentity: defIdent,
		Hosts: hosts, Identities: idents, Profiles: profiles, Nodes: buildNodeJSONViews(g, nodes),
	}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		defDisp := loc.T(i18n.KeyCLIHostsValNone)
		if id, ok := defIdent.Get(); ok {
			defDisp = id.String()
		}
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsAllSummary,
			i18n.BoundStr("revision", revDisp),
			i18n.Int("hosts", len(hosts)),
			i18n.Int("identities", len(idents)),
			i18n.Int("profiles", len(profiles)),
			i18n.Int("nodes", len(nodes)),
			i18n.BoundStr("default_identity", defDisp),
		))
		writeAllSection(w, st, loc.T(i18n.KeyCLIHostsSectionNodes, i18n.Int("count", len(nodes))), len(nodes) > 0, func() {
			writeNodesTable(w, loc, st, g, nodes, wide, "  ")
		})
		writeAllSection(w, st, loc.T(i18n.KeyCLIHostsSectionProfiles, i18n.Int("count", len(profiles))), len(profiles) > 0, func() {
			writeProfilesTable(w, loc, st, profiles, wide, "  ")
		})
		writeAllSection(w, st, loc.T(i18n.KeyCLIHostsSectionHosts, i18n.Int("count", len(hosts))), len(hosts) > 0, func() {
			writeHostsTable(w, loc, st, hosts, wide, "  ")
		})
		writeAllSection(w, st, loc.T(i18n.KeyCLIHostsSectionIdentities, i18n.Int("count", len(idents))), len(idents) > 0, func() {
			writeIdentitiesTable(w, loc, st, idents, wide, "  ")
		})
	})
}

func writeAllSection(w io.Writer, st termstyle.Styler, title string, hasRows bool, render func()) {
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, st.Heading(title))
	if hasRows {
		render()
	}
}

func writeNodesTable(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, g inventory.Graph, nodes []inventory.Node, wide bool, indent string) {
	headers := []string{
		loc.T(i18n.KeyCLIHostsColAlias),
		loc.T(i18n.KeyCLIHostsColNodeID),
		loc.T(i18n.KeyCLIHostsColEndpoint),
		loc.T(i18n.KeyCLIHostsColUser),
		loc.T(i18n.KeyCLIHostsColDialect),
		loc.T(i18n.KeyCLIHostsColPrivilege),
		loc.T(i18n.KeyCLIHostsColTags),
	}
	if wide {
		headers = append(headers,
			loc.T(i18n.KeyCLIHostsColHostID),
			loc.T(i18n.KeyCLIHostsColIdentityID),
			loc.T(i18n.KeyCLIHostsColProfiles),
			loc.T(i18n.KeyCLIHostsColOrigin),
			loc.T(i18n.KeyCLIHostsColSync),
		)
	}
	identIndex := buildIdentityIndex(g)
	tbl := termkit.NewTable(headers...).SetStyle(st).SetIndent(indent)
	for _, n := range nodes {
		aliasStr := joinAliases(n.Aliases(), "-")
		endpoint, user, identDisp, dialect, priv, tags := resolveNodeRowColumns(loc, g, identIndex, n)
		row := []string{
			termkit.SanitizeDisplay(aliasStr),
			termkit.SanitizeDisplay(n.ID().String()),
			termkit.SanitizeDisplay(endpoint),
			termkit.SanitizeDisplay(user),
			termkit.SanitizeDisplay(dialect),
			termkit.SanitizeDisplay(priv),
			termkit.SanitizeDisplay(tags),
		}
		if wide {
			row = append(row,
				termkit.SanitizeDisplay(n.HostRef().String()),
				termkit.SanitizeDisplay(identDisp),
				termkit.SanitizeDisplay(joinProfileIDs(n.Profiles(), "-")),
				termkit.SanitizeDisplay(n.OriginKind().String()),
				termkit.SanitizeDisplay(formatSyncCompact(n.SyncSource(), "-")),
			)
		}
		tbl.AddRow(row...)
	}
	tbl.RenderTo(w)
}

func resolveNodeRowColumns(
	loc *i18n.Localizer,
	g inventory.Graph,
	identIndex map[inventory.IdentityID]inventory.Identity,
	n inventory.Node,
) (endpoint, user, identDisp, dialect, priv, tags string) {
	if !g.IsValid() {
		identDisp = loc.T(i18n.KeyCLIHostsIdentityInherited)
		if id, ok := n.IdentityRef().Get(); ok {
			identDisp = id.String()
		}
		return "-", "-", identDisp, formatExecutionCompact(n.Execution(), "-"), formatPrivilegeMethod(n.Privilege(), "-"), joinTags(n.Tags(), "-")
	}
	endpoint = "-"
	if h, ok := g.LookupHost(n.HostRef().String()); ok && h.IsValid() {
		endpoint = h.Endpoint().String()
	}
	user, identDisp = resolveNodeGraphIdentity(loc, g, identIndex, n)
	dialect = formatExecutionCompact(g.EffectiveNodeExecution(n), "-")
	effPriv, _ := g.EffectiveNodePrivilege(n)
	priv = formatPrivilegeMethod(effPriv, "-")
	tags = joinTags(g.EffectiveNodeTags(n), "-")
	return endpoint, user, identDisp, dialect, priv, tags
}

func resolveNodeGraphIdentity(
	loc *i18n.Localizer,
	g inventory.Graph,
	identIndex map[inventory.IdentityID]inventory.Identity,
	n inventory.Node,
) (user, identDisp string) {
	user = "-"
	effIdentID, ok := g.EffectiveNodeIdentity(n)
	if !ok {
		return user, loc.T(i18n.KeyCLIHostsIdentityInherited)
	}
	if id, found := identIndex[effIdentID]; found && id.IsValid() {
		user = id.User().String()
	}
	identDisp = effIdentID.String()
	if n.IdentityRef().IsNone() {
		identDisp += " " + loc.T(i18n.KeyCLIHostsIdentityInherited)
	}
	return user, identDisp
}

func writeHostsTable(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, hosts []inventory.Host, wide bool, indent string) {
	headers := []string{
		loc.T(i18n.KeyCLIHostsColHostID),
		loc.T(i18n.KeyCLIHostsColEndpoint),
		loc.T(i18n.KeyCLIHostsColAliases),
		loc.T(i18n.KeyCLIHostsColTags),
	}
	if wide {
		headers = append(headers,
			loc.T(i18n.KeyCLIHostsColDesc),
			loc.T(i18n.KeyCLIHostsColSync),
		)
	}
	tbl := termkit.NewTable(headers...).SetStyle(st).SetIndent(indent)
	for _, h := range hosts {
		row := []string{
			termkit.SanitizeDisplay(h.ID().String()),
			termkit.SanitizeDisplay(h.Endpoint().String()),
			termkit.SanitizeDisplay(joinAliases(h.Aliases(), "-")),
			termkit.SanitizeDisplay(joinTags(h.Tags(), "-")),
		}
		if wide {
			row = append(row,
				termkit.SanitizeDisplay(fallbackStr(h.Description(), "-")),
				termkit.SanitizeDisplay(formatSyncCompact(h.SyncSource(), "-")),
			)
		}
		tbl.AddRow(row...)
	}
	tbl.RenderTo(w)
}

func writeIdentitiesTable(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, idents []inventory.Identity, wide bool, indent string) {
	headers := []string{
		loc.T(i18n.KeyCLIHostsColIdentityID),
		loc.T(i18n.KeyCLIHostsColUser),
		loc.T(i18n.KeyCLIHostsColAuth),
		loc.T(i18n.KeyCLIHostsColTags),
	}
	if wide {
		headers = append(headers,
			loc.T(i18n.KeyCLIHostsColDesc),
			loc.T(i18n.KeyCLIHostsColSync),
		)
	}
	tbl := termkit.NewTable(headers...).SetStyle(st).SetIndent(indent)
	for _, id := range idents {
		row := []string{
			termkit.SanitizeDisplay(id.ID().String()),
			termkit.SanitizeDisplay(id.User().String()),
			termkit.SanitizeDisplay(FormatAuthKindLocalized(loc, id.Auth())),
			termkit.SanitizeDisplay(joinTags(id.Tags(), "-")),
		}
		if wide {
			row = append(row,
				termkit.SanitizeDisplay(fallbackStr(id.Description(), "-")),
				termkit.SanitizeDisplay(formatSyncCompact(id.SyncSource(), "-")),
			)
		}
		tbl.AddRow(row...)
	}
	tbl.RenderTo(w)
}

func writeProfilesTable(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, profiles []inventory.Profile, wide bool, indent string) {
	headers := []string{
		loc.T(i18n.KeyCLIHostsColProfileID),
		loc.T(i18n.KeyCLIHostsColIdentity),
		loc.T(i18n.KeyCLIHostsColProxy),
		loc.T(i18n.KeyCLIHostsColPrivilege),
		loc.T(i18n.KeyCLIHostsColTags),
	}
	if wide {
		headers = append(headers,
			loc.T(i18n.KeyCLIHostsColDialect),
			loc.T(i18n.KeyCLIHostsColDesc),
		)
	}
	tbl := termkit.NewTable(headers...).SetStyle(st).SetIndent(indent)
	for _, p := range profiles {
		identStr := "-"
		if id, ok := p.IdentityRef().Get(); ok {
			identStr = id.String()
		}
		row := []string{
			termkit.SanitizeDisplay(p.ID().String()),
			termkit.SanitizeDisplay(identStr),
			termkit.SanitizeDisplay(formatProxyLocalized(loc, p.Proxy(), "-")),
			termkit.SanitizeDisplay(formatProfilePrivilegeCompact(p.Privilege(), p.PrivilegePasswordRef(), "-")),
			termkit.SanitizeDisplay(joinTags(p.Tags(), "-")),
		}
		if wide {
			row = append(row,
				termkit.SanitizeDisplay(formatExecutionCompact(p.Execution(), "-")),
				termkit.SanitizeDisplay(fallbackStr(p.Description(), "-")),
			)
		}
		tbl.AddRow(row...)
	}
	tbl.RenderTo(w)
}
