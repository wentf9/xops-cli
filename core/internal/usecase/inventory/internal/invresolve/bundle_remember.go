package invresolve

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

type RememberTargetRequest struct {
	ExplicitCLI          bool
	HostKeyVerified      bool
	Origin               inventory.NodeOrigin
	NodeID               algebraic.Option[inventory.NodeID]
	HostID               algebraic.Option[inventory.HostID]
	IdentityID           algebraic.Option[inventory.IdentityID]
	ExistingIdentityRef  algebraic.Option[inventory.IdentityID]
	Profiles             []inventory.ProfileID
	Endpoint             netaddr.Endpoint
	User                 option.Username
	Auth                 inventory.AuthMethod
	Aliases              []inventory.Alias
	Tags                 []inventory.Tag
	Proxy                option.ProxyRoute
	Execution            algebraic.Option[execution.LaunchProfile]
	Options              option.OptionLayer
	Privilege            algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef algebraic.Option[secret.Ref]
	Description          string
	ExpectedRevision     algebraic.Option[ports.Revision]
	ScopeSummary         string
	Risk                 algebraic.Option[security.RiskLevel]
	Approver             ports.ApprovalPort
	OperationStream      *events.OperationStream
}

func ValidateRememberTargetRequest(req RememberTargetRequest) error {
	if !req.ExplicitCLI {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberRequiresCLI)
	}
	if err := validateRememberOrigin(req.Origin); err != nil {
		return err
	}
	if nid, hasNID := req.NodeID.Get(); hasNID && !nid.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NodeID"))
	}
	if !req.Endpoint.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Endpoint"))
	}
	if !req.HostKeyVerified {
		targetLabel := req.Endpoint.String()
		if nid, hasNID := req.NodeID.Get(); hasNID {
			targetLabel = nid.String()
		}
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberTrustRequired, domi18n.BoundStr("target", targetLabel))
	}
	if err := validateRememberOptionalFields(req); err != nil {
		return err
	}
	return validateRememberIdentitySpec(req)
}

func validateRememberOptionalFields(req RememberTargetRequest) error {
	if hID, ok := req.HostID.Get(); ok && !hID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "HostID"))
	}
	if iID, ok := req.IdentityID.Get(); ok && !iID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IdentityID"))
	}
	if err := validateRememberProfiles(req.Profiles); err != nil {
		return err
	}
	if req.Proxy != nil {
		if err := option.ValidateProxyRoute(req.Proxy); err != nil {
			return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Proxy"))
		}
	}
	if err := req.Options.Validate(); err != nil {
		return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Options"))
	}
	if priv, ok := req.Privilege.Get(); ok && !priv.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege"))
	}
	if privRef, ok := req.PrivilegePasswordRef.Get(); ok && !privRef.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePasswordRef"))
	}
	return nil
}

func validateRememberProfiles(profiles []inventory.ProfileID) error {
	if len(profiles) > inventory.MaxNodeProfiles {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonCountLimit,
			domi18n.Str("kind", "profiles"), domi18n.Int("count", len(profiles)), domi18n.Int("limit", inventory.MaxNodeProfiles))
	}
	seen := make(map[inventory.ProfileID]bool, len(profiles))
	for i, pid := range profiles {
		if !pid.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Profiles"), domi18n.Int("index", i))
		}
		if seen[pid] {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "profile"), domi18n.BoundStr("value", pid.String()))
		}
		seen[pid] = true
	}
	return nil
}

func validateRememberOrigin(origin inventory.NodeOrigin) error {
	if origin == nil || !origin.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", "invalid"))
	}
	switch origin.(type) {
	case *inventory.OriginAdHoc:
		return nil
	case *inventory.OriginManaged:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", origin.Kind().String()))
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", "unknown"))
	}
}

func rememberUsesProfileInheritedIdentity(req RememberTargetRequest) bool {
	return len(req.Profiles) > 0 && req.ExistingIdentityRef.IsNone() && req.IdentityID.IsNone() && !req.User.IsValid() && req.Auth == nil
}

func validateRememberIdentitySpec(req RememberTargetRequest) error {
	if rememberUsesProfileInheritedIdentity(req) {
		return nil
	}
	if existingRef, ok := req.ExistingIdentityRef.Get(); ok {
		if !existingRef.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExistingIdentityRef"))
		}
		if req.Auth != nil || req.IdentityID.IsSome() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive,
				domi18n.Str("first", "ExistingIdentityRef"), domi18n.Str("second", "Auth/IdentityID"))
		}
		return nil
	}
	if !req.User.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "User"))
	}
	if !IsSafeRememberAuth(req.Auth) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberAuthForbidden)
	}
	return nil
}

func IsSafeRememberAuth(auth inventory.AuthMethod) bool {
	if auth == nil || !auth.IsValid() {
		return false
	}
	switch v := auth.(type) {
	case *inventory.AuthAgent:
		return true
	case *inventory.AuthPrivateKey:
		if pb, hasPB := v.Passphrase().Get(); hasPB {
			return pb.IsValid() && pb.PassphraseRef().IsValid() && pb.KeyFingerprint().IsValid()
		}
		return true
	case *inventory.AuthPassword:
		ref, hasRef := v.PasswordRef().Get()
		return hasRef && ref.IsValid()
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if !IsSafeRememberAuth(sub) {
				return false
			}
		}
		return true
	case *inventory.AuthKeyboardInteractive:
		return false
	default:
		return false
	}
}

type RememberBuiltEntities struct {
	Host     inventory.Host
	Identity inventory.Identity
	Node     inventory.Node
}

func ApplyRememberTarget(
	g inventory.Graph,
	req RememberTargetRequest,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, RememberBuiltEntities, error) {
	nodeID, isOpaque, err := allocateRememberNodeID(g, req)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	hosts, host, err := resolveAndMergeRememberHost(g.Hosts(), req, nodeID, isOpaque)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	idents, ident, identRefOpt, err := mergeRememberIdentity(g, req, nodeID, isOpaque)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	proxy := option.ComposeProxyRoute(req.Proxy, req.Options.Proxy())
	cleanOpts := req.Options.WithoutEntityTargetAndProxyFields()
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nodeID, HostRef: host.ID(), IdentityRef: identRefOpt, Profiles: req.Profiles,
		Aliases: req.Aliases, Tags: req.Tags, Proxy: proxy,
		Execution: req.Execution, Options: cleanOpts,
		Privilege: req.Privilege, PrivilegePasswordRef: req.PrivilegePasswordRef,
		Origin: inventory.NewOriginManaged(), Description: req.Description,
	})
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	nodes := append(g.Nodes(), node)
	return hosts, idents, nodes, RememberBuiltEntities{Host: host, Identity: ident, Node: node}, nil
}

func allocateRememberNodeID(g inventory.Graph, req RememberTargetRequest) (inventory.NodeID, bool, error) {
	usedNodes := IndexManagedNames(g.Nodes())
	for _, a := range req.Aliases {
		if usedNodes[a.String()] {
			return algebraic.Zero[inventory.NodeID](), false, domi18n.EF(ErrAssetAlreadyExists,
				domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", a.String()))
		}
	}
	if explicitID, hasExplicit := req.NodeID.Get(); hasExplicit {
		if usedNodes[explicitID.String()] {
			return algebraic.Zero[inventory.NodeID](), false, domi18n.EF(ErrAssetAlreadyExists,
				domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", explicitID.String()))
		}
		return explicitID, false, nil
	}
	for _, a := range req.Aliases {
		usedNodes[a.String()] = true
	}
	nid, err := allocateOpaqueNodeID(g, usedNodes, req)
	return nid, err == nil, err
}

func allocateOpaqueNodeID(g inventory.Graph, usedNodes map[string]bool, req RememberTargetRequest) (inventory.NodeID, error) {
	usedHosts := indexRememberHostNames(g.Hosts())
	usedIdents := indexRememberIdentNames(g.Identities())
	seedUser := resolveRememberSeedUser(g, req)
	sum := sha256.Sum256([]byte(seedUser + "@" + req.Endpoint.String()))
	hash8 := hex.EncodeToString(sum[:4])
	needsNewIdent := !rememberUsesProfileInheritedIdentity(req) && req.ExistingIdentityRef.IsNone() && req.IdentityID.IsNone()
	for seq := 1; ; seq++ {
		suffix := hash8
		if seq > 1 {
			suffix = hash8 + "-" + strconv.Itoa(seq)
		}
		nodeCand := "node-" + suffix
		if usedNodes[nodeCand] || (req.HostID.IsNone() && usedHosts[inventory.FormatBoundedDerivedID(
			"host-",
			suffix,
		)]) || (needsNewIdent && usedIdents[inventory.FormatBoundedDerivedID("id-", suffix)]) {
			continue
		}
		return inventory.ParseNodeID(nodeCand)
	}
}

func resolveRememberSeedUser(g inventory.Graph, req RememberTargetRequest) string {
	if req.User.IsValid() {
		return req.User.String()
	}
	if existingRef, ok := req.ExistingIdentityRef.Get(); ok {
		if id, found := findIdentityByID(g.Identities(), existingRef); found {
			return id.User().String()
		}
		return existingRef.String()
	}
	if id, err := resolveRememberInheritedIdentity(g, req.Profiles); err == nil {
		return id.User().String()
	}
	return ""
}

func findIdentityByID(idents []inventory.Identity, id inventory.IdentityID) (inventory.Identity, bool) {
	if idx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(id) }); idx >= 0 {
		return idents[idx], true
	}
	return algebraic.Zero[inventory.Identity](), false
}

func resolveRememberInheritedIdentity(g inventory.Graph, profiles []inventory.ProfileID) (inventory.Identity, error) {
	var effID inventory.IdentityID
	var foundRef bool
	for _, pid := range profiles {
		p, ok := g.LookupProfile(pid)
		if !ok {
			return algebraic.Zero[inventory.Identity](), domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound, domi18n.BoundStr("profile", pid.String()))
		}
		if !foundRef {
			if iid, has := p.IdentityRef().Get(); has {
				effID, foundRef = iid, true
			}
		}
	}
	if !foundRef {
		return algebraic.Zero[inventory.Identity](), domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInventoryNodeNoEffectiveIdentity, domi18n.BoundStr("node", "remember"))
	}
	ident, ok := findIdentityByID(g.Identities(), effID)
	if !ok {
		return algebraic.Zero[inventory.Identity](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "identity "+effID.String())
	}
	return ident, nil
}

func indexRememberHostNames(hosts []inventory.Host) map[string]bool {
	used := make(map[string]bool, len(hosts)*2)
	for _, h := range hosts {
		used[h.ID().String()] = true
		for _, a := range h.Aliases() {
			used[a.String()] = true
		}
	}
	return used
}

func indexRememberIdentNames(idents []inventory.Identity) map[string]bool {
	used := make(map[string]bool, len(idents))
	for _, id := range idents {
		used[id.ID().String()] = true
	}
	return used
}

func resolveAndMergeRememberHost(
	hosts []inventory.Host,
	req RememberTargetRequest,
	nodeID inventory.NodeID,
	isOpaque bool,
) ([]inventory.Host, inventory.Host, error) {
	if explicitID, ok := req.HostID.Get(); ok {
		host, err := inventory.NewHost(inventory.HostSpec{ID: explicitID, Endpoint: req.Endpoint, Description: req.Description, Tags: req.Tags})
		if err != nil {
			return nil, algebraic.Zero[inventory.Host](), err
		}
		return mergeRememberHost(hosts, host)
	}
	base := inventory.FormatBoundedDerivedID("host-", deriveNodeBody(nodeID.String(), isOpaque))
	if idx := slices.IndexFunc(hosts, func(h inventory.Host) bool {
		return canAutoReuseRememberHost(h, base, req.Endpoint, req.Description, req.Tags)
	}); idx >= 0 {
		return hosts, hosts[idx], nil
	}
	cand := nextUnusedDerivedID("host-", nodeID.String(), isOpaque, indexRememberHostNames(hosts))
	hostID, err := inventory.ParseHostID(cand)
	if err != nil {
		return nil, algebraic.Zero[inventory.Host](), err
	}
	host, err := inventory.NewHost(inventory.HostSpec{ID: hostID, Endpoint: req.Endpoint, Description: req.Description, Tags: req.Tags})
	if err != nil {
		return nil, algebraic.Zero[inventory.Host](), err
	}
	return append(hosts, host), host, nil
}

func deriveNodeBody(nodeID string, stripNodePrefix bool) string {
	if stripNodePrefix {
		if trimmed, ok := strings.CutPrefix(nodeID, "node-"); ok && trimmed != "" {
			return trimmed
		}
	}
	return nodeID
}

func nextUnusedDerivedID(prefix, nodeID string, isOpaque bool, used map[string]bool) string {
	return inventory.AllocateBoundedDerivedID(prefix, deriveNodeBody(nodeID, isOpaque), func(c string) bool { return used[c] })
}

func mergeRememberHost(hosts []inventory.Host, host inventory.Host) ([]inventory.Host, inventory.Host, error) {
	for _, h := range hosts {
		if h.ID().Equal(host.ID()) {
			if h.Endpoint().Equal(host.Endpoint()) {
				return hosts, h, nil
			}
			return nil, algebraic.Zero[inventory.Host](), domi18n.EF(
				ErrAssetAlreadyExists,
				domi18n.KeyCommonDuplicateItem,
				domi18n.Str("kind", "host"),
				domi18n.BoundStr("value", host.ID().String()),
			)
		}
		if slices.ContainsFunc(h.Aliases(), func(a inventory.Alias) bool { return a.String() == host.ID().String() }) {
			return nil, algebraic.Zero[inventory.Host](), domi18n.EF(
				ErrAssetAlreadyExists,
				domi18n.KeyCommonDuplicateItem,
				domi18n.Str("kind", "host"),
				domi18n.BoundStr("value", host.ID().String()),
			)
		}
	}
	return append(hosts, host), host, nil
}

func mergeRememberIdentity(
	g inventory.Graph,
	req RememberTargetRequest,
	nodeID inventory.NodeID,
	isOpaque bool,
) ([]inventory.Identity, inventory.Identity, algebraic.Option[inventory.IdentityID], error) {
	idents := g.Identities()
	if rememberUsesProfileInheritedIdentity(req) {
		ident, err := resolveRememberInheritedIdentity(g, req.Profiles)
		return idents, ident, algebraic.None[inventory.IdentityID](), err
	}
	if existingRef, ok := req.ExistingIdentityRef.Get(); ok {
		ident, found := findIdentityByID(idents, existingRef)
		if !found {
			return nil, algebraic.Zero[inventory.Identity](), algebraic.None[inventory.IdentityID](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "identity "+existingRef.String())
		}
		return idents, ident, algebraic.Some(ident.ID()), nil
	}
	if explicitID, hasID := req.IdentityID.Get(); hasID {
		return mergeExplicitRememberIdentity(idents, explicitID, req)
	}
	return resolveAndAppendAutoRememberIdentity(idents, nodeID, isOpaque, req)
}

func mergeExplicitRememberIdentity(
	idents []inventory.Identity,
	identID inventory.IdentityID,
	req RememberTargetRequest,
) ([]inventory.Identity, inventory.Identity, algebraic.Option[inventory.IdentityID], error) {
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: req.User, Auth: req.Auth, Description: req.Description, Tags: req.Tags})
	if err != nil {
		return nil, algebraic.Zero[inventory.Identity](), algebraic.None[inventory.IdentityID](), err
	}
	if existing, found := findIdentityByID(idents, ident.ID()); found {
		if existing.User().Equal(ident.User()) && inventory.EqualAuthMethod(existing.Auth(), ident.Auth()) {
			return idents, existing, algebraic.Some(existing.ID()), nil
		}
		return nil, algebraic.Zero[inventory.Identity](), algebraic.None[inventory.IdentityID](), domi18n.EF(
			ErrAssetAlreadyExists,
			domi18n.KeyCommonDuplicateItem,
			domi18n.Str("kind", "identity"),
			domi18n.BoundStr("value", ident.ID().String()),
		)
	}
	return append(idents, ident), ident, algebraic.Some(ident.ID()), nil
}

func resolveAndAppendAutoRememberIdentity(
	idents []inventory.Identity,
	nodeID inventory.NodeID,
	isOpaque bool,
	req RememberTargetRequest,
) ([]inventory.Identity, inventory.Identity, algebraic.Option[inventory.IdentityID], error) {
	base := inventory.FormatBoundedDerivedID("id-", deriveNodeBody(nodeID.String(), isOpaque))
	if idx := slices.IndexFunc(idents, func(i inventory.Identity) bool {
		return canAutoReuseRememberIdentity(i, base, req.User, req.Auth, req.Description, req.Tags)
	}); idx >= 0 {
		return idents, idents[idx], algebraic.Some(idents[idx].ID()), nil
	}
	identID, err := inventory.ParseIdentityID(nextUnusedDerivedID("id-", nodeID.String(), isOpaque, indexRememberIdentNames(idents)))
	if err != nil {
		return nil, algebraic.Zero[inventory.Identity](), algebraic.None[inventory.IdentityID](), err
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: req.User, Auth: req.Auth, Description: req.Description, Tags: req.Tags})
	if err != nil {
		return nil, algebraic.Zero[inventory.Identity](), algebraic.None[inventory.IdentityID](), err
	}
	return append(idents, ident), ident, algebraic.Some(ident.ID()), nil
}
