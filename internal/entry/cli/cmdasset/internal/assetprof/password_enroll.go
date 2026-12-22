package assetprof

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type vaultSagaExecClient interface {
	ExecuteVaultSagaInteractive(ctx context.Context, req engine.InteractiveVaultSagaRequest) (engine.SagaResult, error)
}

var _ vaultSagaExecClient = (*engine.VaultFacade)(nil)

var errProbeVerifiedSkipCommit = i18n.Sentinel(i18n.KeyCLIHostsVerifyEnrolled)

func WritePasswordPromptNonTTYHint(rt *clikit.Runtime, jsonOut bool) {
	if jsonOut || rt == nil || rt.Stderr == nil {
		return
	}
	_, _ = fmt.Fprintln(rt.Stderr, rt.StderrStyle(false).Hint(rt.Loc().T(i18n.KeyCLIHintHostsPasswordPromptNonTTY)))
}

func ResolveIdentitySecretRefs(g inventory.Graph, id inventory.IdentityID) (algebraic.Option[secret.Ref], []secret.Ref) {
	owner := id.String()
	var refs []secret.Ref
	for _, sr := range g.AllSecretReferences() {
		if sr.Location >= inventory.SecretLocAuthPassword && sr.Location <= inventory.SecretLocChallengeSecret && sr.OwnerID == owner {
			refs = append(refs, sr.Ref)
		}
	}
	refs = dedupSortedSecretRefs(refs)
	if len(refs) == 0 {
		return algebraic.None[secret.Ref](), nil
	}
	return algebraic.Some(refs[0]), refs[1:]
}

func dedupSortedSecretRefs(refs []secret.Ref) []secret.Ref {
	if len(refs) == 0 {
		return nil
	}
	slices.SortFunc(refs, secret.Ref.Compare)
	return slices.CompactFunc(refs, secret.Ref.Equal)
}

type BundleEnrollOptions struct {
	TargetStore string
	IsUpdate    bool
	Verify      bool
	QuickAdd    bool
	JSONOut     bool
}

func ExecuteNodeBundlePasswordEnroll(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	draft assetresolve.NodeUpsertDraft,
	opts BundleEnrollOptions,
) int {
	vaultClient, err := clikit.RequireCap[vaultSagaExecClient](clients.Vault, "VaultSecretClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, opts.JSONOut, err)
	}
	var pendingClient assetresolve.PendingEnrollmentClient
	if opts.Verify {
		pendingClient, err = clikit.RequireCap[assetresolve.PendingEnrollmentClient](clients.Inventory, "PendingEnrollmentClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, opts.JSONOut, err)
		}
	}
	canonNodeID, resolvedFromAlias, rErr := resolveEnrollTargetNode(ctx, clients, draft, opts.IsUpdate)
	if rErr != nil {
		return failQuickAddErr(rt, opts.JSONOut, rErr)
	}
	draft.RawTargetID = canonNodeID
	readClient, _ := clikit.OptionalCap[assetresolve.InventoryReadClient](clients.Inventory)
	if pErr := preflightBundlePasswordEnroll(ctx, readClient, draft, canonNodeID, resolvedFromAlias, opts.IsUpdate); pErr != nil {
		return failQuickAddErr(rt, opts.JSONOut, pErr)
	}
	subject := draft.InlineUser.String() + "@" + draft.InlineEndpoint.String()
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollPassTitle, i18n.KeyInteractVaultEnrollPassPrompt, subject)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, opts.JSONOut, err)
	}
	var verifiedFP inventory.KeyFingerprint
	sagaReq := buildBundlePasswordSagaReq(clients, draft, canonNodeID, resolvedFromAlias, opts, pendingClient, &verifiedFP)
	res, err := vaultClient.ExecuteVaultSagaInteractive(ctx, engine.InteractiveVaultSagaRequest{
		Prompt: prompt,
		Saga:   sagaReq,
	})
	if err != nil || !res.IsValid() || res.IsUncertainDurability() || res.IsFailedUncertain() {
		return assetfmt.RenderSagaResult(rt, "enroll_password", res, err, opts.JSONOut)
	}
	if opts.Verify {
		return renderVerifyEnrollWithRef(rt, canonNodeID, verifiedFP, res, opts.JSONOut)
	}
	if opts.QuickAdd {
		return renderQuickAddWithRef(rt, draft, res, opts.JSONOut)
	}
	action := "create_node"
	if opts.IsUpdate {
		action = "update_node"
	}
	return renderNodeEnrollMutationResult(rt, action, canonNodeID, res, opts.JSONOut)
}

func resolveEnrollTargetNode(
	ctx context.Context,
	clients clikit.EngineClients,
	draft assetresolve.NodeUpsertDraft,
	isUpdate bool,
) (inventory.NodeID, bool, error) {
	if !isUpdate {
		return draft.RawTargetID, false, nil
	}
	canonID, err := assetfmt.ResolveVaultTargetNodeID(ctx, clients, draft.RawTargetID)
	if err != nil {
		return draft.RawTargetID, false, err
	}
	return canonID, !canonID.Equal(draft.RawTargetID), nil
}

func preflightBundlePasswordEnroll(
	ctx context.Context,
	readClient assetresolve.InventoryReadClient,
	draft assetresolve.NodeUpsertDraft,
	canonNodeID inventory.NodeID,
	resolvedFromAlias bool,
	isUpdate bool,
) error {
	if readClient == nil {
		return nil
	}
	snap, err := readClient.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if err != nil || !snap.IsValid() {
		return nil
	}
	if !isUpdate {
		_, err = buildCreateBundleGraphFromDraft(snap.Graph(), draft, draft.InlineAuth)
		return err
	}
	_, err = buildUpdateBundlePlanFromGraph(snap.Graph(), draft, canonNodeID, resolvedFromAlias, draft.InlineAuth)
	return err
}

func buildBundlePasswordSagaReq(
	clients clikit.EngineClients,
	draft assetresolve.NodeUpsertDraft,
	canonNodeID inventory.NodeID,
	resolvedFromAlias bool,
	opts BundleEnrollOptions,
	pendingClient assetresolve.PendingEnrollmentClient,
	verifiedFP *inventory.KeyFingerprint,
) engine.VaultSagaRequest {
	var resolveOld engine.OldSecretRefsResolver
	if opts.IsUpdate {
		resolveOld = buildBundleUpdateOldRefsResolver(draft, canonNodeID, resolvedFromAlias)
	}
	var verifyNew engine.NewSecretVerifier
	if opts.Verify {
		verifyNew = buildBundleVerifyNewSecret(clients, draft, pendingClient, verifiedFP)
	}
	scopePrefix := "enroll password node "
	if opts.QuickAdd {
		scopePrefix = "quick add password node "
	}
	return engine.VaultSagaRequest{
		NodeID:           canonNodeID.String(),
		TargetStore:      strings.TrimSpace(opts.TargetStore),
		ResolveOldRefs:   resolveOld,
		VerifyNewRef:     verifyNew,
		ExpectedRevision: draft.ExpectedRevision,
		ScopeSummary:     scopePrefix + canonNodeID.String(),
		MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			pwAuth, err := inventory.NewAuthPassword(newRef)
			if err != nil {
				return algebraic.Zero[inventory.Graph](), err
			}
			if !opts.IsUpdate {
				return buildCreateBundleGraphFromDraft(snap.Graph(), draft, pwAuth)
			}
			plan, err := buildUpdateBundlePlanFromGraph(snap.Graph(), draft, canonNodeID, resolvedFromAlias, pwAuth)
			if err != nil {
				return algebraic.Zero[inventory.Graph](), err
			}
			return plan.graph, nil
		},
	}
}

// buildBundleUpdateOldRefsResolver computes old secret refs purely from snap.Graph()
// without re-entering clients.Inventory inside the VaultSaga callback.
func buildBundleUpdateOldRefsResolver(
	draft assetresolve.NodeUpsertDraft,
	canonNodeID inventory.NodeID,
	resolvedFromAlias bool,
) engine.OldSecretRefsResolver {
	return func(_ context.Context, snap engine.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
		if !snap.IsValid() {
			return algebraic.None[secret.Ref](), nil, nil
		}
		plan, err := buildUpdateBundlePlanFromGraph(snap.Graph(), draft, canonNodeID, resolvedFromAlias, draft.InlineAuth)
		if err != nil {
			return algebraic.None[secret.Ref](), nil, err
		}
		if len(plan.oldRefs) == 0 {
			return algebraic.None[secret.Ref](), nil, nil
		}
		return algebraic.Some(plan.oldRefs[0]), plan.oldRefs[1:], nil
	}
}

func buildBundleVerifyNewSecret(
	clients clikit.EngineClients,
	draft assetresolve.NodeUpsertDraft,
	pendingClient assetresolve.PendingEnrollmentClient,
	verifiedFP *inventory.KeyFingerprint,
) engine.NewSecretVerifier {
	return func(vCtx context.Context, newRef secret.Ref) error {
		pwAuth, err := inventory.NewAuthPassword(newRef)
		if err != nil {
			return err
		}
		d := draft
		d.InlineAuth = pwAuth
		pendingReq, err := assetresolve.PreparePendingEnrollmentRequest(vCtx, clients, d)
		if err != nil {
			return err
		}
		// VaultSaga owns newRef lifecycle and compensates on probe or CAS failure.
		pendingReq.PinnedRefs = nil
		_, pErr := pendingClient.WithPendingEnrollment(vCtx, pendingReq, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
			fp, prErr := lease.Probe(lCtx, func(pCtx context.Context) (inventory.KeyFingerprint, error) {
				return pendingClient.ProbePendingEnrollmentTarget(pCtx, lease, engine.ProbePendingEnrollmentRequest{})
			})
			if prErr != nil {
				return prErr
			}
			*verifiedFP = fp
			return errProbeVerifiedSkipCommit
		})
		if errors.Is(pErr, errProbeVerifiedSkipCommit) && verifiedFP.IsValid() {
			return nil
		}
		if pErr != nil {
			return pErr
		}
		return domi18n.EF(engine.ErrOutcomeUnknown, domi18n.KeyEngineHostKeyUnobs, domi18n.BoundStr("endpoint", draft.InlineEndpoint.String()))
	}
}

func buildCreateBundleGraphFromDraft(g inventory.Graph, draft assetresolve.NodeUpsertDraft, pwAuth inventory.AuthMethod) (out inventory.Graph, err error) {
	identID, hasIdent := draft.IdentID.Get()
	if !hasIdent || !draft.HasInlineIdentity {
		return out, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: draft.RawHostID, Endpoint: draft.InlineEndpoint, Description: draft.Description, Tags: draft.Tags,
	})
	if err != nil {
		return out, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: identID, User: draft.InlineUser, Auth: pwAuth, Description: draft.Description, Tags: draft.Tags,
	})
	if err != nil {
		return out, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: draft.RawTargetID, HostRef: draft.RawHostID, IdentityRef: algebraic.Some(identID),
		Profiles: draft.Profiles, Aliases: draft.Aliases, Tags: draft.Tags,
		Proxy: draft.Proxy, Execution: draft.Execution, Privilege: draft.Privilege,
		PrivilegePasswordRef: draft.PrivilegePasswordRef, Origin: inventory.NewOriginManaged(),
		SyncSource: draft.SyncSource, Description: draft.Description,
	})
	if err != nil {
		return out, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return applyCreateBundleToGraph(g, host, ident, node)
}

func applyCreateBundleToGraph(g inventory.Graph, host inventory.Host, ident inventory.Identity, node inventory.Node) (out inventory.Graph, err error) {
	if slices.ContainsFunc(g.Nodes(), func(n inventory.Node) bool { return n.ID().Equal(node.ID()) }) {
		return out, domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", node.ID().String()))
	}
	hosts, err := mergeBundleCreateHost(g.Hosts(), host)
	if err != nil {
		return out, err
	}
	idents, err := mergeBundleCreateIdentity(g.Identities(), ident)
	if err != nil {
		return out, err
	}
	nodes := append(g.Nodes(), node)
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           hosts,
		Identities:      idents,
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     g.KnownStores(),
	})
}

type bundleUpdatePlan struct {
	graph   inventory.Graph
	oldRefs []secret.Ref
}

func buildUpdateBundlePlanFromGraph(
	g inventory.Graph,
	draft assetresolve.NodeUpsertDraft,
	canonNodeID inventory.NodeID,
	resolvedFromAlias bool,
	pwAuth inventory.AuthMethod,
) (bundleUpdatePlan, error) {
	d := draft
	d.InlineAuth = pwAuth
	prevNode, host, ident, nextNode, err := assetresolve.BuildUpdateNodeBundleFromGraph(g, d, canonNodeID, resolvedFromAlias)
	if err != nil {
		return bundleUpdatePlan{}, err
	}
	nodes := g.Nodes()
	replaceNodeSliceByID(nodes, nextNode)
	if err := handleRemovedBundleAliases(g, prevNode, nextNode); err != nil {
		return bundleUpdatePlan{}, err
	}
	hosts, idents, oldRefs := mergeUpdateEntitiesAndPruneOrphans(g, prevNode, host, ident, nextNode, nodes, g.Profiles(), draft.GCUnreferencedOldSecrets)
	nextGraph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           hosts,
		Identities:      idents,
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     g.KnownStores(),
	})
	if err != nil {
		return bundleUpdatePlan{}, err
	}
	return bundleUpdatePlan{graph: nextGraph, oldRefs: oldRefs}, nil
}

func handleRemovedBundleAliases(g inventory.Graph, prevNode, nextNode inventory.Node) error {
	removed := diffRemovedAliases(prevNode.Aliases(), nextNode.Aliases(), nextNode.ID())
	if len(removed) == 0 {
		return nil
	}
	aliasRefs := g.FindAliasReferences(prevNode.ID(), removed)
	if len(aliasRefs) == 0 {
		return nil
	}
	return domi18n.EF(
		engine.ErrStillReferenced, domi18n.KeyUCInvAssetRefDetail,
		domi18n.Str("kind", "node"), domi18n.BoundStr("id", prevNode.ID().String()),
		domi18n.BoundStr("refs", formatAssetRefs(aliasRefs)),
	)
}

func diffRemovedAliases(prevAliases, nextAliases []inventory.Alias, canonID inventory.NodeID) []inventory.Alias {
	if len(prevAliases) == 0 {
		return nil
	}
	keep := make(map[string]bool, len(nextAliases))
	for _, a := range nextAliases {
		keep[a.String()] = true
	}
	var removed []inventory.Alias
	for _, a := range prevAliases {
		s := a.String()
		if !keep[s] && s != canonID.String() {
			removed = append(removed, a)
		}
	}
	return removed
}

func formatAssetRefs(refs []inventory.AssetReference) string {
	parts := make([]string, 0, len(refs))
	for _, r := range refs {
		parts = append(parts, r.FromNode.String()+":"+r.Location.String())
	}
	return strings.Join(parts, ", ")
}

func mergeUpdateEntitiesAndPruneOrphans(
	g inventory.Graph,
	prevNode inventory.Node,
	host inventory.Host,
	ident inventory.Identity,
	nextNode inventory.Node,
	nextNodes []inventory.Node,
	nextProfiles []inventory.Profile,
	gcOldPriv bool,
) ([]inventory.Host, []inventory.Identity, []secret.Ref) {
	hosts := upsertHostSlice(g.Hosts(), host)
	idents := g.Identities()
	var oldRefs []secret.Ref
	if gcOldPriv {
		if prevPriv, ok := prevNode.PrivilegePasswordRef().Get(); ok && prevPriv.IsValid() {
			if nextPriv, hasNext := nextNode.PrivilegePasswordRef().Get(); !hasNext || !prevPriv.Equal(nextPriv) {
				oldRefs = append(oldRefs, prevPriv)
			}
		}
	}
	if iIdx := slices.IndexFunc(idents, func(it inventory.Identity) bool { return it.ID().Equal(ident.ID()) }); iIdx >= 0 {
		idents[iIdx] = ident
		oldRefs = appendIdentitySecretRefs(oldRefs, g, ident.ID())
	} else {
		idents = append(idents, ident)
	}
	if !prevNode.HostRef().Equal(host.ID()) && !anyNodeUsesHost(nextNodes, prevNode.HostRef()) {
		hosts = slices.DeleteFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(prevNode.HostRef()) })
	}
	if prevIdentID, hadPrev := prevNode.IdentityRef().Get(); hadPrev && !prevIdentID.Equal(ident.ID()) &&
		!isIdentityInUse(prevIdentID, nextNodes, nextProfiles, g.DefaultIdentity()) {
		oldRefs = appendIdentitySecretRefs(oldRefs, g, prevIdentID)
		idents = slices.DeleteFunc(idents, func(it inventory.Identity) bool { return it.ID().Equal(prevIdentID) })
	}
	return hosts, idents, dedupSortedSecretRefs(oldRefs)
}

func appendIdentitySecretRefs(dst []secret.Ref, g inventory.Graph, id inventory.IdentityID) []secret.Ref {
	prim, extra := ResolveIdentitySecretRefs(g, id)
	if p, ok := prim.Get(); ok {
		dst = append(dst, p)
	}
	return append(dst, extra...)
}

func anyNodeUsesHost(nodes []inventory.Node, hostID inventory.HostID) bool {
	return slices.ContainsFunc(nodes, func(n inventory.Node) bool { return n.HostRef().Equal(hostID) })
}

func isIdentityInUse(id inventory.IdentityID, nodes []inventory.Node, profiles []inventory.Profile, defIdent algebraic.Option[inventory.IdentityID]) bool {
	if def, ok := defIdent.Get(); ok && def.Equal(id) {
		return true
	}
	if slices.ContainsFunc(nodes, func(n inventory.Node) bool {
		nid, ok := n.IdentityRef().Get()
		return ok && nid.Equal(id)
	}) {
		return true
	}
	return slices.ContainsFunc(profiles, func(p inventory.Profile) bool {
		pid, ok := p.IdentityRef().Get()
		return ok && pid.Equal(id)
	})
}

func replaceNodeSliceByID(nodes []inventory.Node, target inventory.Node) {
	for i, n := range nodes {
		if n.ID().Equal(target.ID()) {
			nodes[i] = target
			return
		}
	}
}

func mergeBundleCreateHost(hosts []inventory.Host, host inventory.Host) ([]inventory.Host, error) {
	for _, existing := range hosts {
		if existing.ID().Equal(host.ID()) {
			if existing.Equal(host) {
				return hosts, nil
			}
			return nil, domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "host"), domi18n.BoundStr("value", host.ID().String()))
		}
	}
	return append(hosts, host), nil
}

// mergeBundleCreateIdentity always rejects an existing identity with the same ID
// so preflight (with AuthPasswordPrompt placeholder) never lets a duplicate slip past prompting.
func mergeBundleCreateIdentity(idents []inventory.Identity, ident inventory.Identity) ([]inventory.Identity, error) {
	if slices.ContainsFunc(idents, func(existing inventory.Identity) bool { return existing.ID().Equal(ident.ID()) }) {
		return nil, domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "identity"), domi18n.BoundStr("value", ident.ID().String()))
	}
	return append(idents, ident), nil
}

func upsertHostSlice(hosts []inventory.Host, host inventory.Host) []inventory.Host {
	if idx := slices.IndexFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(host.ID()) }); idx >= 0 {
		hosts[idx] = host
		return hosts
	}
	return append(hosts, host)
}

func renderQuickAddWithRef(rt *clikit.Runtime, draft assetresolve.NodeUpsertDraft, res engine.SagaResult, jsonOut bool) int {
	type view struct {
		OK         bool                                       `json:"ok"`
		Action     string                                     `json:"action"`
		NodeID     inventory.NodeID                           `json:"node_id"`
		HostID     inventory.HostID                           `json:"host_id"`
		IdentityID algebraic.Option[inventory.IdentityID]     `json:"identity_id,omitzero"`
		NewRef     string                                     `json:"new_ref,omitzero"`
		Profiles   []inventory.ProfileID                      `json:"profiles,omitzero"`
		Revision   algebraic.Option[engine.Revision]          `json:"revision,omitzero"`
		Durability algebraic.Option[engine.DurabilityOutcome] `json:"durability,omitzero"`
	}
	newRefStr := ""
	if res.NewRef().IsValid() {
		newRefStr = res.NewRef().String()
	}
	v := view{
		OK: true, Action: "quick_add",
		NodeID: draft.RawTargetID, HostID: draft.RawHostID,
		IdentityID: draft.IdentID, NewRef: newRefStr, Profiles: draft.Profiles,
		Revision: res.Revision(), Durability: res.Durability(),
	}
	loc := rt.Loc()
	identDisplay := loc.T(i18n.KeyCLIHostsIdentityInherited)
	if id, ok := draft.IdentID.Get(); ok {
		identDisplay = id.String()
	}
	shortRev := "-"
	if rev, ok := res.Revision().Get(); ok && rev.IsValid() {
		if s := termkit.ShortRevision(rev.String()); s != "" {
			shortRev = s
		}
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLIHostsQuickAddedWithRef,
			i18n.BoundStr("node", draft.RawTargetID.String()),
			i18n.BoundStr("host", draft.RawHostID.String()),
			i18n.BoundStr("identity", identDisplay),
			i18n.BoundStr("ref", newRefStr),
			i18n.BoundStr("revision", shortRev),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
		if dur, ok := res.Durability().Get(); ok {
			assetview.WriteDurabilityWarningIfUncertain(loc, st, w, dur)
		}
	})
}

func renderVerifyEnrollWithRef(rt *clikit.Runtime, nodeID inventory.NodeID, fp inventory.KeyFingerprint, res engine.SagaResult, jsonOut bool) int {
	fpStr := ""
	if fp.IsValid() {
		fpStr = fp.String()
	}
	newRefStr := ""
	if res.NewRef().IsValid() {
		newRefStr = res.NewRef().String()
	}
	revStr := ""
	if rev, ok := res.Revision().Get(); ok && rev.IsValid() {
		revStr = termkit.ShortRevision(rev.String())
	}
	type view struct {
		OK                 bool                              `json:"ok"`
		Action             string                            `json:"action"`
		NodeID             string                            `json:"node_id"`
		Verified           bool                              `json:"verified"`
		HostKeyFingerprint string                            `json:"host_key_fingerprint,omitzero"`
		NewRef             string                            `json:"new_ref,omitzero"`
		NewRevision        algebraic.Option[engine.Revision] `json:"new_revision,omitzero"`
	}
	v := view{
		OK: true, Action: "verify_enroll_node", NodeID: nodeID.String(),
		Verified: true, HostKeyFingerprint: fpStr, NewRef: newRefStr, NewRevision: res.Revision(),
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIHostsVerifyEnrolledWithRef,
			i18n.BoundStr("node", v.NodeID),
			i18n.BoundStr("fingerprint", fpStr),
			i18n.BoundStr("ref", newRefStr),
			i18n.BoundStr("rev", revStr),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}

func renderNodeEnrollMutationResult(rt *clikit.Runtime, action string, nodeID inventory.NodeID, res engine.SagaResult, jsonOut bool) int {
	type view struct {
		OK         bool                                       `json:"ok"`
		Action     string                                     `json:"action"`
		ID         string                                     `json:"id"`
		NewRef     string                                     `json:"new_ref,omitzero"`
		OldDeleted bool                                       `json:"old_deleted,omitzero"`
		Revision   algebraic.Option[engine.Revision]          `json:"revision,omitzero"`
		Durability algebraic.Option[engine.DurabilityOutcome] `json:"durability,omitzero"`
	}
	newRefStr := ""
	if res.NewRef().IsValid() {
		newRefStr = res.NewRef().String()
	}
	v := view{
		OK: true, Action: action, ID: nodeID.String(), NewRef: newRefStr,
		OldDeleted: res.OldDeleted(), Revision: res.Revision(), Durability: res.Durability(),
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLIVaultSagaResult,
			i18n.BoundStr("action", loc.T(i18n.KeyCLIVaultActEnrollPassword)),
			i18n.Str("state", res.StateKind().String()),
			i18n.BoundStr("new_ref", newRefStr),
			i18n.BoundStr("old_deleted", loc.T(boolLabelKey(res.OldDeleted()))),
			i18n.BoundStr("compensated", loc.T(boolLabelKey(res.Compensated()))),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
		if dur, ok := res.Durability().Get(); ok {
			assetview.WriteDurabilityWarningIfUncertain(loc, st, w, dur)
		}
	})
}

func boolLabelKey(v bool) domi18n.MessageID {
	if v {
		return i18n.KeyCLIHostsValYes
	}
	return i18n.KeyCLIHostsValNo
}
