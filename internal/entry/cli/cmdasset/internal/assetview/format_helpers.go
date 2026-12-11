package assetview

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func buildIdentityIndex(g inventory.Graph) map[inventory.IdentityID]inventory.Identity {
	if !g.IsValid() {
		return nil
	}
	idents := g.Identities()
	idx := make(map[inventory.IdentityID]inventory.Identity, len(idents))
	for _, id := range idents {
		idx[id.ID()] = id
	}
	return idx
}

func joinAliases(aliases []inventory.Alias, empty string) string {
	if len(aliases) == 0 {
		return empty
	}
	parts := make([]string, len(aliases))
	for i, a := range aliases {
		parts[i] = a.String()
	}
	return strings.Join(parts, ",")
}

func joinTags(tags []inventory.Tag, empty string) string {
	if len(tags) == 0 {
		return empty
	}
	parts := make([]string, len(tags))
	for i, t := range tags {
		parts[i] = t.String()
	}
	return strings.Join(parts, ",")
}

func joinProfileIDs(profs []inventory.ProfileID, empty string) string {
	if len(profs) == 0 {
		return empty
	}
	parts := make([]string, len(profs))
	for i, p := range profs {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

func formatExecutionCompact(opt algebraic.Option[execution.LaunchProfile], empty string) string {
	ep, ok := opt.Get()
	if !ok || !ep.IsValid() {
		return empty
	}
	return ep.Dialect().String() + "/" + ep.Interpreter().String()
}

func formatPrivilegeMethod(opt algebraic.Option[inventory.PrivilegePolicy], empty string) string {
	p, ok := opt.Get()
	if !ok || !p.IsValid() {
		return empty
	}
	return p.Method().String()
}

func formatProfilePrivilegeCompact(privOpt algebraic.Option[inventory.PrivilegePolicy], refOpt algebraic.Option[secret.Ref], empty string) string {
	p, ok := privOpt.Get()
	if !ok || !p.IsValid() {
		return empty
	}
	if ref, hasRef := refOpt.Get(); hasRef && ref.IsValid() {
		return p.Method().String() + "(" + ref.String() + ")"
	}
	return p.Method().String()
}

func formatSyncCompact(opt algebraic.Option[inventory.SyncSource], empty string) string {
	ss, ok := opt.Get()
	if !ok || !ss.IsValid() {
		return empty
	}
	return ss.Format() + ":" + ss.SourceKey()
}

func fallbackStr(s, empty string) string {
	if strings.TrimSpace(s) == "" {
		return empty
	}
	return strings.TrimSpace(s)
}

func formatProxyLocalized(loc *i18n.Localizer, route option.ProxyRoute, unsetLabel string) string {
	switch v := route.(type) {
	case *option.ProxyUnset, nil:
		return unsetLabel
	case *option.ProxyDisabled:
		if v.IsJumpOnly() {
			return "jump=none"
		}
		return loc.T(i18n.KeyCLIHostsValDisabled)
	case *option.ProxyJumpChain:
		hops := v.Hops().Slice()
		parts := make([]string, len(hops))
		for i, h := range hops {
			parts[i] = h.String()
		}
		return "jump:" + strings.Join(parts, ",")
	case *option.ProxyCommandSpec:
		return "command:" + v.Command().String()
	default:
		return unsetLabel
	}
}

func FormatAuthKindLocalized(loc *i18n.Localizer, auth inventory.AuthMethod) string {
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		if v.PasswordRef().IsNone() {
			return loc.T(i18n.KeyCLIHostsAuthPasswordPrm)
		}
		return loc.T(i18n.KeyCLIHostsAuthPassword)
	case *inventory.AuthPrivateKey:
		return loc.T(i18n.KeyCLIHostsAuthPrivateKey)
	case *inventory.AuthAgent:
		return loc.T(i18n.KeyCLIHostsAuthAgent)
	case *inventory.AuthKeyboardInteractive:
		return loc.T(i18n.KeyCLIHostsAuthKbdInteract)
	case *inventory.AuthComposite:
		return loc.T(i18n.KeyCLIHostsAuthComposite)
	default:
		return inventory.AuthMethodKindInvalid.String()
	}
}
