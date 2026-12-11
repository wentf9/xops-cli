package assembly

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func scopeOverriddenErr(action string) error {
	return domi18n.EF(engineutil.ErrInvalidRequest, domi18n.KeyCommonStateForbidden,
		domi18n.Str("action", action), domi18n.Str("state", "scope_overridden"))
}

func (o *RememberOrchestrator) handleVerifiedAdHoc(
	ctx context.Context,
	mode inventory.RememberPromptedMode,
	binding rememberOpBinding,
	meta ports.VerifiedConnectionMeta,
	//xops:borrowed
	secretBox *secret.SecretBox,
) {
	targetLabel, hasSecret := formatRememberTargetLabel(meta.User, meta.Endpoint, ""), secretBox != nil && secretBox.IsValid()
	bodyMsg := domi18n.NewMessage(domi18n.KeyUCEngineRememberNodePrompt, domi18n.BoundStr("target", targetLabel))
	if hasSecret {
		bodyMsg = domi18n.NewMessage(domi18n.KeyUCEngineRememberNodeCredPrompt, domi18n.BoundStr("target", targetLabel))
	}
	if approved, cErr := o.confirmIfAsk(ctx, mode, targetLabel, bodyMsg); cErr != nil {
		o.handleConfirmFailure(ctx, targetLabel, cErr)
		return
	} else if !approved {
		return
	}
	var savedID, summary string
	var err error
	if hasSecret {
		savedID, err = o.saveNewAdHocNodeWithSecret(ctx, binding, meta, secretBox)
		summary = rememberAuthSummary(meta.AuthKind)
	} else {
		savedID, err = o.saveNewAdHocNodeWithoutSecret(ctx, binding, meta)
		summary = "node"
	}
	if err != nil {
		o.emitWarnFailed(ctx, targetLabel, err)
		return
	}
	if binding.isLeaf {
		binding.entry.setSavedNodeID(savedID)
		o.markPlanFlag(binding.entry.resolved.Plan().PlanDigest(), planFlagSaved)
	}
	o.emitSavedNotice(ctx, savedID, summary)
}

func (o *RememberOrchestrator) handleVerifiedManagedCredential(
	ctx context.Context,
	mode inventory.RememberPromptedMode,
	entry *rememberOpEntry,
	meta ports.VerifiedConnectionMeta,
	//xops:borrowed
	secretBox *secret.SecretBox,
) {
	nodeID := strings.TrimSpace(meta.NodeID)
	if nodeID == "" {
		return
	}
	if inScope, sErr := o.checkManagedNodeScope(ctx, nodeID, meta.Endpoint, meta.User); sErr != nil {
		o.emitWarnFailed(ctx, nodeID, sErr)
		return
	} else if !inScope {
		o.emitScopeMismatchNotice(ctx, nodeID, "auto_remember_credential")
		return
	}
	targetLabel := formatRememberTargetLabel(meta.User, meta.Endpoint, nodeID)
	if approved, cErr := o.confirmIfAsk(ctx, mode, targetLabel, buildCredPromptMessage(meta.AuthKind, targetLabel)); cErr != nil {
		o.handleConfirmFailure(ctx, targetLabel, cErr)
		return
	} else if !approved {
		return
	}
	if err := o.saveManagedNodeCredential(ctx, entry, nodeID, meta, secretBox); err != nil {
		o.emitWarnFailed(ctx, nodeID, err)
		return
	}
	o.emitSavedNotice(ctx, nodeID, rememberAuthSummary(meta.AuthKind))
}

func (o *RememberOrchestrator) resolveTargetStoreAndUnlock(ctx context.Context, cred *uccred.Service, approver ports.ApprovalPort) (string, error) {
	if cred == nil {
		return "", engineutil.ErrVaultUnavailable
	}
	store, err := o.pickTargetVaultStore(ctx, cred, approver)
	if err != nil {
		return "", err
	}
	if err := o.ensureVaultUnlockedForStore(ctx, cred, store, approver); err != nil {
		return "", err
	}
	return store, nil
}

func (o *RememberOrchestrator) pickTargetVaultStore(ctx context.Context, cred *uccred.Service, approver ports.ApprovalPort) (string, error) {
	if o.defaultVaultStore != "" {
		return o.defaultVaultStore, nil
	}
	if o.requireExplicitVaultStore {
		return "", domi18n.EF(engineutil.ErrVaultUnavailable, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "DefaultVaultStore"))
	}
	union := mergeDistinctStoreNames(o.knownStores, cred.ControlledStores())
	if len(union) == 1 {
		return union[0], nil
	}
	if len(union) == 0 && o.hasSingleVaultControl {
		if st, err := cred.Status(ctx, uccred.StatusRequest{Approver: approver}); err == nil {
			if statusStores := mergeDistinctStoreNames(st.KnownStores(), nil); len(statusStores) == 1 {
				return statusStores[0], nil
			}
		}
	}
	return "", domi18n.EF(engineutil.ErrVaultUnavailable, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "DefaultVaultStore"))
}

func (o *RememberOrchestrator) ensureVaultUnlockedForStore(ctx context.Context, cred *uccred.Service, store string, approver ports.ApprovalPort) error {
	if o.hasVaultControlRouter {
		if controlled := cred.ControlledStores(); len(controlled) > 0 {
			if !slices.Contains(controlled, store) {
				return nil
			}
			return cred.EnsureVaultUnlockedInteractiveWithApprover(ctx, store, approver)
		}
		if !o.hasSingleVaultControl {
			return nil
		}
	}
	if !o.hasSingleVaultControl {
		return nil
	}
	return ensureSingleControlUnlockedForStore(ctx, cred, store, approver)
}

func (o *RememberOrchestrator) saveNewAdHocNodeWithoutSecret(ctx context.Context, binding rememberOpBinding, meta ports.VerifiedConnectionMeta) (string, error) {
	_, inv, _ := o.runtimeServices()
	if inv == nil {
		return "", engineutil.ErrEngineNotInitialized
	}
	req, err := buildAdHocRememberRequest(binding, meta)
	if err != nil {
		return "", err
	}
	res, err := inv.RememberTarget(ctx, req)
	if err != nil {
		return "", err
	}
	return res.Node().ID().String(), nil
}

func buildBaseAdHocRememberRequest(binding rememberOpBinding, meta ports.VerifiedConnectionMeta) (ucinv.RememberTargetRequest, error) {
	origin, err := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	if err != nil {
		return ucinv.RememberTargetRequest{}, err
	}
	req := ucinv.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: meta.HostKeyVerified, Origin: origin,
		Endpoint: meta.Endpoint, Approver: binding.entry.approver,
	}
	if binding.isLeaf {
		if err := populateLeafRememberFields(&req, binding.entry); err != nil {
			return ucinv.RememberTargetRequest{}, err
		}
	}
	return req, nil
}

func buildAdHocRememberRequest(binding rememberOpBinding, meta ports.VerifiedConnectionMeta) (ucinv.RememberTargetRequest, error) {
	req, err := buildBaseAdHocRememberRequest(binding, meta)
	if err != nil {
		return ucinv.RememberTargetRequest{}, err
	}
	explicitIDs := binding.isLeaf && binding.entry.cliOptions.IdentityFiles().IsSet()
	if binding.isLeaf && binding.entry.resolved.MatchedAdHocProfileProvidesIdentity() && meta.KeyPath == "" && !explicitIDs {
		return req, nil
	}
	auth, err := engineutil.BuildUnsecretAdHocAuth(meta, findBindingHopAuth(binding, meta), explicitIDs)
	if err != nil {
		return ucinv.RememberTargetRequest{}, err
	}
	req.User, req.Auth = meta.User, auth
	return req, nil
}

func populateLeafRememberFields(req *ucinv.RememberTargetRequest, entry *rememberOpEntry) error {
	if entry.alias != "" {
		nid, err := inventory.ParseNodeID(entry.alias)
		if err != nil {
			return err
		}
		req.NodeID = algebraic.Some(nid)
	}
	hasMatchedProfile := false
	if pid, ok := entry.resolved.MatchedAdHocProfile().Get(); ok {
		req.Profiles, hasMatchedProfile = []inventory.ProfileID{pid}, true
	}
	proxy, err := engineutil.ResolveRememberProxy(entry.resolved, entry.cliOptions, hasMatchedProfile)
	if err != nil {
		return err
	}
	req.Proxy, req.Options = proxy, entry.cliOptions.WithoutEntityTargetAndProxyFields()
	return nil
}

func (o *RememberOrchestrator) saveNewAdHocNodeWithSecret(
	ctx context.Context,
	binding rememberOpBinding,
	meta ports.VerifiedConnectionMeta,
	//xops:borrowed
	secretBox *secret.SecretBox,
) (string, error) {
	_, inv, cred := o.runtimeServices()
	if inv == nil {
		return "", engineutil.ErrEngineNotInitialized
	}
	targetStore, err := o.resolveTargetStoreAndUnlock(ctx, cred, binding.entry.approver)
	if err != nil {
		return "", err
	}
	var createdNodeID string
	sagaReq := uccred.VaultSagaRequest{
		TargetStore: targetStore, Action: "auto_remember_target",
		ScopeSummary: "auto remember " + meta.User.String() + "@" + meta.Endpoint.String(),
		Approver:     binding.entry.approver,
		MutateGraph: func(c context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			nextGraph, nodeID, mErr := buildAdHocSecretGraph(c, inv, snap.Graph(), binding, meta, newRef)
			if mErr == nil {
				createdNodeID = nodeID.String()
			}
			return nextGraph, mErr
		},
	}
	if _, err := cred.ExecuteVaultSaga(ctx, sagaReq, secretBox); err != nil {
		return "", err
	}
	return createdNodeID, nil
}

func buildAdHocSecretGraph(
	ctx context.Context,
	inv *ucinv.Service,
	g inventory.Graph,
	binding rememberOpBinding,
	meta ports.VerifiedConnectionMeta,
	newRef secret.Ref,
) (inventory.Graph, inventory.NodeID, error) {
	zGraph, zNode := algebraic.Zero[inventory.Graph](), algebraic.Zero[inventory.NodeID]()
	auth, err := engineutil.BuildVerifiedSecretAuth(meta, newRef)
	if err != nil {
		return zGraph, zNode, err
	}
	req, err := buildBaseAdHocRememberRequest(binding, meta)
	if err != nil {
		return zGraph, zNode, err
	}
	req.User, req.Auth = meta.User, auth
	nextGraph, built, err := inv.BuildRememberTargetGraph(ctx, g, req)
	if err != nil {
		return zGraph, zNode, err
	}
	return nextGraph, built.Node.ID(), nil
}

func (o *RememberOrchestrator) saveManagedNodeCredential(
	ctx context.Context,
	entry *rememberOpEntry,
	nodeID string,
	meta ports.VerifiedConnectionMeta,
	//xops:borrowed
	secretBox *secret.SecretBox,
) error {
	_, inv, cred := o.runtimeServices()
	if inv == nil {
		return engineutil.ErrEngineNotInitialized
	}
	targetStore, err := o.resolveTargetStoreAndUnlock(ctx, cred, entry.approver)
	if err != nil {
		return err
	}
	sagaReq := uccred.VaultSagaRequest{
		TargetStore: targetStore, Action: "auto_remember_credential", NodeID: nodeID,
		ScopeSummary: "auto remember credential for " + nodeID, Approver: entry.approver,
		ResolveOldRefs: func(_ context.Context, snap ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			return o.resolveOldManagedCredRef(snap.Graph(), nodeID, meta)
		},
		MutateGraph: func(c context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return o.mutateGraphManagedCredential(c, inv, snap.Graph(), nodeID, meta, newRef)
		},
	}
	_, err = cred.ExecuteVaultSaga(ctx, sagaReq, secretBox)
	return err
}

func (o *RememberOrchestrator) resolveOldManagedCredRef(g inventory.Graph, nodeID string, meta ports.VerifiedConnectionMeta) (algebraic.Option[secret.Ref], []secret.Ref, error) {
	node, baseIdent, inScope, err := engineutil.ManagedCredentialScopeMatches(g, nodeID, meta.Endpoint, meta.User, o.hasDNSOverride)
	if err != nil {
		return algebraic.None[secret.Ref](), nil, err
	}
	if !inScope {
		return algebraic.None[secret.Ref](), nil, scopeOverriddenErr("auto_remember_credential")
	}
	if !engineutil.CanMutateIdentityInPlace(g, node, baseIdent.ID()) {
		return algebraic.None[secret.Ref](), nil, nil
	}
	if oldRefs := engineutil.FindReplacedAuthRefs(baseIdent.Auth(), meta); len(oldRefs) > 0 {
		return algebraic.Some(oldRefs[0]), oldRefs[1:], nil
	}
	return algebraic.None[secret.Ref](), nil, nil
}

func (o *RememberOrchestrator) mutateGraphManagedCredential(
	ctx context.Context,
	inv *ucinv.Service,
	g inventory.Graph,
	nodeID string,
	meta ports.VerifiedConnectionMeta,
	newRef secret.Ref,
) (inventory.Graph, error) {
	zGraph := algebraic.Zero[inventory.Graph]()
	node, baseIdent, inScope, err := engineutil.ManagedCredentialScopeMatches(g, nodeID, meta.Endpoint, meta.User, o.hasDNSOverride)
	if err != nil {
		return zGraph, err
	}
	if !inScope {
		return zGraph, scopeOverriddenErr("auto_remember_credential")
	}
	nodes, idents := g.Nodes(), g.Identities()
	nodeIdx := engineutil.FindNodeIndex(nodes, node.ID().String())
	identIdx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(baseIdent.ID()) })
	if nodeIdx < 0 || identIdx < 0 {
		return zGraph, engineutil.ErrNotFound
	}
	nextAuth, err := engineutil.MergeVerifiedAuth(baseIdent.Auth(), meta, newRef)
	if err != nil {
		return zGraph, err
	}
	idents, nodes, err = applyManagedIdentAuthUpdate(idents, nodes, identIdx, nodeIdx, baseIdent, node, nextAuth, engineutil.CanMutateIdentityInPlace(g, node, baseIdent.ID()))
	if err != nil {
		return zGraph, err
	}
	return inv.RebuildValidatedGraph(ctx, g, g.Hosts(), idents, nodes)
}

func applyManagedIdentAuthUpdate(
	idents []inventory.Identity,
	nodes []inventory.Node,
	identIdx, nodeIdx int,
	baseIdent inventory.Identity,
	node inventory.Node,
	nextAuth inventory.AuthMethod,
	inPlace bool,
) ([]inventory.Identity, []inventory.Node, error) {
	if inPlace {
		updated, err := engineutil.RebuildIdentityWithAuth(baseIdent, baseIdent.ID(), nextAuth)
		if err != nil {
			return nil, nil, err
		}
		idents[identIdx] = updated
		return idents, nodes, nil
	}
	newIdentID, err := engineutil.AllocateDedicatedIdentityID(idents, node.ID().String())
	if err != nil {
		return nil, nil, err
	}
	dedicated, err := inventory.NewIdentity(inventory.IdentitySpec{ID: newIdentID, User: baseIdent.User(), Auth: nextAuth})
	if err != nil {
		return nil, nil, err
	}
	updatedNode, err := engineutil.RebuildNodeWithIdentityRef(node, algebraic.Some(newIdentID))
	if err != nil {
		return nil, nil, err
	}
	nodes[nodeIdx] = updatedNode
	return append(idents, dedicated), nodes, nil
}

func (o *RememberOrchestrator) saveNodePrivilegeSecret(
	ctx context.Context,
	entry *rememberOpEntry,
	nodeID string,
	method ports.PrivilegeMethod,
	//xops:borrowed
	secretBox *secret.SecretBox,
) error {
	_, inv, cred := o.runtimeServices()
	if inv == nil {
		return engineutil.ErrEngineNotInitialized
	}
	targetStore, err := o.resolveTargetStoreAndUnlock(ctx, cred, entry.approver)
	if err != nil {
		return err
	}
	sagaReq := uccred.VaultSagaRequest{
		TargetStore: targetStore, Action: "auto_remember_privilege", NodeID: nodeID,
		ScopeSummary: "auto remember privilege " + method.String() + " for " + nodeID, Approver: entry.approver,
		ResolveOldRefs: func(_ context.Context, snap ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			node, sErr := o.validatePrivilegeTargetInGraph(snap.Graph(), entry, nodeID)
			if sErr != nil {
				return algebraic.None[secret.Ref](), nil, sErr
			}
			return node.PrivilegePasswordRef(), nil, nil
		},
		MutateGraph: func(c context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return o.mutateGraphNodePrivilege(c, inv, snap.Graph(), entry, nodeID, method, newRef)
		},
	}
	_, err = cred.ExecuteVaultSaga(ctx, sagaReq, secretBox)
	return err
}

func (o *RememberOrchestrator) validatePrivilegeTargetInGraph(g inventory.Graph, entry *rememberOpEntry, nodeID string) (inventory.Node, error) {
	if entry.getSavedNodeID() == "" {
		leaf, ok := entry.resolved.Plan().Target()
		if !ok {
			return algebraic.Zero[inventory.Node](), engineutil.ErrInvalidRequest
		}
		node, _, inScope, err := engineutil.ManagedCredentialScopeMatches(g, nodeID, leaf.Endpoint(), leaf.Username(), o.hasDNSOverride)
		if err != nil {
			return algebraic.Zero[inventory.Node](), err
		}
		if !inScope {
			return algebraic.Zero[inventory.Node](), scopeOverriddenErr("auto_remember_privilege")
		}
		return node, nil
	}
	nodes := g.Nodes()
	if idx := engineutil.FindNodeIndex(nodes, nodeID); idx >= 0 {
		return nodes[idx], nil
	}
	return algebraic.Zero[inventory.Node](), domi18n.EF(engineutil.ErrNotFound, domi18n.KeyUCInvNodeNotFound, domi18n.BoundStr("node", nodeID))
}

func (o *RememberOrchestrator) mutateGraphNodePrivilege(
	ctx context.Context,
	inv *ucinv.Service,
	g inventory.Graph,
	entry *rememberOpEntry,
	nodeID string,
	method ports.PrivilegeMethod,
	newRef secret.Ref,
) (inventory.Graph, error) {
	zGraph := algebraic.Zero[inventory.Graph]()
	node, err := o.validatePrivilegeTargetInGraph(g, entry, nodeID)
	if err != nil {
		return zGraph, err
	}
	nodes := g.Nodes()
	nodeIdx := engineutil.FindNodeIndex(nodes, node.ID().String())
	if nodeIdx < 0 {
		return zGraph, engineutil.ErrNotFound
	}
	nextPriv, err := engineutil.ResolveUpdatedPrivilegePolicy(node.Privilege(), method)
	if err != nil {
		return zGraph, err
	}
	updatedNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: node.ID(), HostRef: node.HostRef(), IdentityRef: node.IdentityRef(),
		Profiles: node.Profiles(), Aliases: node.Aliases(), Tags: node.Tags(),
		Proxy: node.Proxy(), Execution: node.Execution(), Options: node.Options(),
		Privilege: algebraic.Some(nextPriv), PrivilegePasswordRef: algebraic.Some(newRef),
		Origin: node.Origin(), SyncSource: node.SyncSource(), Description: node.Description(),
	})
	if err != nil {
		return zGraph, err
	}
	nodes[nodeIdx] = updatedNode
	return inv.RebuildValidatedGraph(ctx, g, g.Hosts(), g.Identities(), nodes)
}
