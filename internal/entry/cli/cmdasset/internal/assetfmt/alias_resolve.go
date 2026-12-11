package assetfmt

import (
	"context"
	"strings"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
)

const maxVaultPromptSubjectBytes = 128

func ResolveCLIRenameOldID(ctx context.Context, clients clikit.EngineClients, rawOld inventory.NodeID) (inventory.NodeID, error) {
	_, canonID, _, err := assetresolve.ResolveCanonicalNode(ctx, clients, rawOld)
	if err != nil {
		return rawOld, err
	}
	return canonID, nil
}

func ResolveVaultTargetNodeID(ctx context.Context, clients clikit.EngineClients, raw inventory.NodeID) (inventory.NodeID, error) {
	_, canonID, _, err := assetresolve.ResolveCanonicalNode(ctx, clients, raw)
	if err != nil {
		return raw, err
	}
	return canonID, nil
}

func ResolveVaultTargetPromptSubject(ctx context.Context, clients clikit.EngineClients, canonNodeID inventory.NodeID) string {
	fallback := canonNodeID.String()
	if target := resolveVaultTargetViaTargetResolver(ctx, clients, fallback); target != "" {
		return target
	}
	if ep := lookupVaultHostEndpoint(ctx, clients, fallback); ep != "" {
		return formatVaultPromptTarget("", ep, fallback)
	}
	return fallback
}

type targetResolverClient interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
}

var _ targetResolverClient = (*engine.SessionFacade)(nil)

func resolveVaultTargetViaTargetResolver(ctx context.Context, clients clikit.EngineClients, fallback string) string {
	resolver, ok := clikit.OptionalCap[targetResolverClient](clients.Session)
	if !ok {
		return ""
	}
	resolved, err := resolver.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: fallback})
	if err != nil || !resolved.IsValid() {
		return ""
	}
	hop, hasHop := resolved.Plan().Target()
	if !hasHop || !hop.IsValid() {
		return ""
	}
	return formatVaultPromptTarget(hop.Username().String(), hop.Endpoint().String(), fallback)
}

func lookupVaultHostEndpoint(ctx context.Context, clients clikit.EngineClients, fallback string) string {
	rawNodeID, err := inventory.ParseNodeID(fallback)
	if err != nil {
		return ""
	}
	node, _, matched, err := assetresolve.ResolveCanonicalNode(ctx, clients, rawNodeID)
	if err != nil || !matched || !node.IsValid() {
		return ""
	}
	host, _, hMatched, hErr := assetresolve.ResolveCanonicalHost(ctx, clients, node.HostRef(), true)
	if hErr != nil || !hMatched || !host.IsValid() {
		return ""
	}
	return host.Endpoint().String()
}

func formatVaultPromptTarget(user, ep, fallback string) string {
	u, e := strings.TrimSpace(user), strings.TrimSpace(ep)
	if u != "" && e != "" {
		return boundVaultUserEndpoint(u, e, maxVaultPromptSubjectBytes)
	}
	if e != "" {
		return domi18n.BoundDisplayText(e, maxVaultPromptSubjectBytes)
	}
	if u != "" {
		return domi18n.BoundDisplayText(u, maxVaultPromptSubjectBytes)
	}
	return domi18n.BoundDisplayText(strings.TrimSpace(fallback), maxVaultPromptSubjectBytes)
}

func boundVaultUserEndpoint(user, ep string, maxBytes int) string {
	raw := user + "@" + ep
	if len(raw) <= maxBytes {
		return raw
	}
	prefix := user + "@..."
	if rem := maxBytes - len(prefix); rem > 0 {
		start := len(ep) - rem
		for start < len(ep) && !utf8.RuneStart(ep[start]) {
			start++
		}
		if start < len(ep) {
			return prefix + ep[start:]
		}
	}
	return domi18n.BoundDisplayText(raw, maxBytes)
}

func IsPersistedManagedOrigin(kind option.OriginKind) bool {
	return kind.IsPersistedInventory()
}

func ProbeSaveScopeMatches(resolved engine.ResolvedTarget, host inventory.Host, ident inventory.Identity, cliOpts option.OptionLayer) bool {
	if !resolved.IsValid() || !host.IsValid() || !ident.IsValid() {
		return false
	}
	if hasCLIProxyOverride(cliOpts.Proxy()) {
		return false
	}
	pol := resolved.Policy()
	if pol.Endpoint().Port() != host.Endpoint().Port() {
		return false
	}
	effUser, hasUser := pol.User().Get()
	if !hasUser || !effUser.Equal(ident.User()) {
		return false
	}
	return pol.Endpoint().Host().Equal(host.Endpoint().Host())
}

func hasCLIProxyOverride(route option.ProxyRoute) bool {
	if route == nil {
		return false
	}
	_, isUnset := route.(*option.ProxyUnset)
	return !isUnset
}
