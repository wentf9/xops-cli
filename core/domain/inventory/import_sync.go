package inventory

import (
	"cmp"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

type ImportPlanOptions struct {
	SyncMode                 ImportSyncMode
	SyncScope                algebraic.Option[SyncScope]
	MaxJumpDepth             int // 0 -> DefaultMaxJumpDepth; negative fails closed
	GlobalProxy              option.ProxyRoute
	ActiveEnrollNodes        map[NodeID]bool
	AdHocRules               algebraic.Option[AdHocRuleSet]
	MergePolicy              algebraic.Option[ImportMergePolicy] // None auto-selects by format (csv syncs native cols; others preserve manual)
	AllowPasswordRefRotation bool                                // Opt-in for credenrollbatch: allows replacing AuthPassword(ref) -> AuthPassword(ref) only
}

type ImportPlanResult struct {
	Report          ImportReport
	Hosts           []Host
	Identities      []Identity
	Nodes           []Node
	AffectedNodeIDs []NodeID
}

func PlanImportWithOptions(existing Graph, bundle ImportBundle, opts ImportPlanOptions) (ImportReport, error) {
	res, err := ComputeImportPlan(existing, bundle, opts)
	if err != nil {
		return ImportReport{}, err
	}
	return res.Report, nil
}

func ComputeImportPlan(existing Graph, bundle ImportBundle, opts ImportPlanOptions) (ImportPlanResult, error) {
	scope, mergePol, maxDepth, err := validateImportPlanInputs(existing, bundle, opts)
	if err != nil {
		return ImportPlanResult{}, err
	}
	bundle, err = resolvePreferProfileIdentity(existing, bundle)
	if err != nil {
		return ImportPlanResult{}, err
	}
	if opts.SyncMode == ImportSyncAddOnly {
		return computeAddOnlyImportPlan(existing, bundle, opts, maxDepth), nil
	}
	return computeSyncImportPlan(existing, bundle, opts, scope, mergePol, maxDepth), nil
}

func validateImportPlanInputs(existing Graph, bundle ImportBundle, opts ImportPlanOptions) (SyncScope, ImportMergePolicy, int, error) {
	var zeroScope SyncScope
	if err := validateImportPlanBasics(existing, bundle, opts); err != nil {
		return zeroScope, ImportMergeInvalid, 0, err
	}
	pol, okPol := opts.MergePolicy.Get()
	if okPol && !pol.IsValid() {
		return zeroScope, ImportMergeInvalid, 0, domi18n.EF(ErrInvalidImportBundle, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "merge_policy"))
	}
	if !okPol {
		pol = ImportMergePreserveManual
		if bundle.sourceFormat == "csv" || bundle.sourceFormat == "xlsx" {
			pol = ImportMergeSyncNativeMetadata
		}
	}
	scope, hasScope := opts.SyncScope.Get()
	if err := validateSyncScopeBase(opts.SyncMode, scope, hasScope, bundle); err != nil {
		return zeroScope, ImportMergeInvalid, 0, err
	}
	return scope, pol, cmp.Or(opts.MaxJumpDepth, DefaultMaxJumpDepth), nil
}

func validateImportPlanBasics(existing Graph, bundle ImportBundle, opts ImportPlanOptions) error {
	switch {
	case !existing.IsValid():
		return ErrInvalidGraph
	case !bundle.IsValid():
		return ErrInvalidImportBundle
	case !opts.SyncMode.IsValid():
		return domi18n.EF(ErrInvalidImportBundle, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "sync_mode"))
	case opts.MaxJumpDepth < 0:
		return domi18n.EF(ErrInvalidGraph, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "max_jump_depth"))
	case opts.GlobalProxy != nil && option.ValidateProxyRoute(opts.GlobalProxy) != nil:
		return ErrInvalidGraph
	}
	if rs, ok := opts.AdHocRules.Get(); ok && !rs.IsValid() {
		return ErrInvalidAdHocRule
	}
	return nil
}

func bundleSourcesMatchScope(b ImportBundle, scope SyncScope) bool {
	return !slices.ContainsFunc(b.hosts, func(h Host) bool { ss, ok := h.syncSource.Get(); return !ok || !scope.Matches(ss) }) &&
		!slices.ContainsFunc(b.identities, func(i Identity) bool { ss, ok := i.syncSource.Get(); return !ok || !scope.Matches(ss) }) &&
		!slices.ContainsFunc(b.nodes, func(n Node) bool { ss, ok := n.syncSource.Get(); return !ok || !scope.Matches(ss) })
}

func computeAddOnlyImportPlan(existing Graph, bundle ImportBundle, opts ImportPlanOptions, maxDepth int) ImportPlanResult {
	report := ImportReport{SourceFormat: bundle.sourceFormat, Warnings: bundle.Warnings()}
	addedH, addedI, addedN := make(map[string]bool), make(map[string]bool), make(map[string]bool)
	emit := func(e ImportEntry) {
		appendImportEntry(&report, e)
		if e.Action != ImportActionAdd {
			return
		}
		switch e.AssetKind {
		case "host":
			addedH[e.AssetID] = true
		case "identity":
			addedI[e.AssetID] = true
		case "node":
			addedN[e.AssetID] = true
		}
	}
	availH := classifyHostImport(existing.hosts, bundle.hosts, Host.ID, HostID.String, func(h Host) []string { return aliasStrings(h.aliases) }, Host.Equal, emit)
	availI := classifyAssetSlice("identity", existing.identities, bundle.identities, Identity.ID, IdentityID.String, Identity.Equal, emit)
	mergedNodes := classifyNodeImport(existing.nodes, bundle.nodes, Node.ID, NodeID.String, func(n Node) []string { return aliasStrings(n.aliases) },
		func(n Node) string {
			return nodeRefConflictReason(n, func(h HostID) bool { return availH[h] }, func(i IdentityID) bool { return availI[i] }, existing)
		}, Node.Equal, emit)
	hosts := appendAddedSorted(existing.hosts, bundle.hosts, func(h Host) bool { return addedH[h.id.String()] }, func(a, b Host) int { return a.id.Compare(b.id) })
	idents := appendAddedSorted(existing.identities, bundle.identities, func(i Identity) bool { return addedI[i.id.String()] }, func(a, b Identity) int { return a.id.Compare(b.id) })
	finalizeImportReport(existing, bundle, opts, hosts, idents, mergedNodes, maxDepth, &report)
	slices.SortFunc(mergedNodes, func(a, b Node) int { return a.id.Compare(b.id) })
	aff := collectMatchingKeys(bundle.nodes, Node.ID, func(n Node) bool { return addedN[n.id.String()] }, NodeID.Compare)
	return ImportPlanResult{Report: report, Hosts: hosts, Identities: idents, Nodes: mergedNodes, AffectedNodeIDs: aff}
}

type syncPlanState struct {
	existing Graph
	opts     ImportPlanOptions
	scope    SyncScope
	pol      ImportMergePolicy
	report   ImportReport
	hIdx     *syncIndex[Host, HostID]
	iIdx     *syncIndex[Identity, IdentityID]
	nIdx     *syncIndex[Node, NodeID]
	hosts    map[HostID]Host
	idents   map[IdentityID]Identity
	nodes    map[NodeID]Node
	updH     map[HostID]bool
	updI     map[IdentityID]bool
	updN     map[NodeID]bool
	hPend    []pendingSyncOp[Host, HostID]
	nPend    []pendingSyncOp[Node, NodeID]
}

func (s *syncPlanState) emit(e ImportEntry) {
	appendImportEntry(&s.report, e)
}

func computeSyncImportPlan(existing Graph, bundle ImportBundle, opts ImportPlanOptions, scope SyncScope, pol ImportMergePolicy, maxDepth int) ImportPlanResult {
	st := &syncPlanState{
		existing: existing,
		opts:     opts,
		scope:    scope,
		pol:      pol,
		report:   ImportReport{SourceFormat: bundle.sourceFormat, Warnings: bundle.Warnings()},
		hosts:    indexByKey(existing.hosts, len(bundle.hosts), Host.ID),
		idents:   indexByKey(existing.identities, len(bundle.identities), Identity.ID),
		nodes:    indexByKey(existing.nodes, len(bundle.nodes), Node.ID),
	}
	st.hIdx = newSyncIndex(
		existing.hosts, Host.ID,
		func(h Host) (syncOriginKey, bool) { return originKeyOf(h.syncSource) },
		func(h Host) bool { return inScope(h.syncSource, st.scope) },
	)
	st.iIdx = newSyncIndex(
		existing.identities, Identity.ID,
		func(i Identity) (syncOriginKey, bool) { return originKeyOf(i.syncSource) },
		func(i Identity) bool { return inScope(i.syncSource, st.scope) },
	)
	st.nIdx = newSyncIndex(
		existing.nodes, Node.ID,
		func(n Node) (syncOriginKey, bool) { return originKeyOf(n.syncSource) },
		func(n Node) bool { return inScope(n.syncSource, st.scope) },
	)
	defID, hasDef := existing.defaultIdentity.Get()
	manH, manI := collectManualSharedRefs(
		existing.nodes, existing.profiles, defID, hasDef, func(n Node) bool { return inScope(n.syncSource, st.scope) },
		Node.HostRef, func(n Node) (IdentityID, bool) { return n.identityRef.Get() }, existing.EffectiveNodeIdentity, func(p Profile) (IdentityID, bool) { return p.IdentityRef().Get() },
	)
	var hRemap map[HostID]HostID
	var iRemap map[IdentityID]IdentityID
	hRemap, st.updH, st.hPend = runEntitySync(bundle.hosts, st.hIdx, st.hosts, syncEntityOps[Host, HostID]{
		assetKind: "host", keyOf: Host.ID, strOf: HostID.String, originOf: func(h Host) (syncOriginKey, bool) { return originKeyOf(h.syncSource) },
		hasSource: func(h Host) bool { return h.syncSource.IsSome() }, deferAliases: true, equal: Host.Equal,
		merge: func(p, c Host) (Host, error) { return mergeSyncedHost(p, c, st.pol) }, isManualShared: func(k HostID) bool { return manH[k] }, emit: st.emit,
	})
	iRemap, st.updI, _ = runEntitySync(bundle.identities, st.iIdx, st.idents, syncEntityOps[Identity, IdentityID]{
		assetKind: "identity", keyOf: Identity.ID, strOf: IdentityID.String, originOf: func(i Identity) (syncOriginKey, bool) { return originKeyOf(i.syncSource) },
		hasSource: func(i Identity) bool { return i.syncSource.IsSome() }, equal: Identity.Equal,
		merge:          func(p, c Identity) (Identity, error) { return mergeSyncedIdentity(p, c, st.pol) },
		isManualShared: func(k IdentityID) bool { return manI[k] },
		dropsVault: func(prev, next Identity) bool {
			return dropsIdentityVaultSecretsForPlan(prev, next, st.opts.AllowPasswordRefRotation)
		},
		emit: st.emit,
	})
	st.updN, st.nPend = runNodeSync(bundle.nodes, st.nIdx, st.nodes, syncNodeOps[Node, NodeID]{
		keyOf: Node.ID, strOf: NodeID.String, originOf: func(n Node) (syncOriginKey, bool) { return originKeyOf(n.syncSource) },
		hasSource: func(n Node) bool { return n.syncSource.IsSome() }, equal: Node.Equal,
		remapNew: func(c Node, nr map[string]string) (Node, error) { return remapNewNode(c, hRemap, iRemap, nr) },
		merge: func(p, c Node, nr map[string]string) (Node, error) {
			return mergeSyncedNode(p, c, st.pol, hRemap, iRemap, nr, st.iIdx.inScopeMap())
		},
		refCheck: func(n Node) string {
			return nodeRefConflictReason(n, func(h HostID) bool { _, ok := st.hosts[h]; return ok }, func(i IdentityID) bool { _, ok := st.idents[i]; return ok }, st.existing)
		},
		dropsVault: dropsNodePrivilegeSecret, emit: st.emit,
	})
	prunedN := st.finalizePruneAndAliases()
	fHosts := mapValuesSorted(st.hosts, func(a, b Host) int { return a.id.Compare(b.id) })
	fIdents := mapValuesSorted(st.idents, func(a, b Identity) int { return a.id.Compare(b.id) })
	fNodes := mapValuesSorted(st.nodes, func(a, b Node) int { return a.id.Compare(b.id) })
	finalizeImportReport(st.existing, bundle, st.opts, fHosts, fIdents, fNodes, maxDepth, &st.report)
	aff := st.collectAffectedNodeIDs(prunedN)
	return ImportPlanResult{Report: st.report, Hosts: fHosts, Identities: fIdents, Nodes: fNodes, AffectedNodeIDs: aff}
}

func (s *syncPlanState) finalizePruneAndAliases() map[NodeID]bool {
	var (
		allNodes []Node
		prunedN  map[NodeID]bool
		blockedN map[NodeID]string
	)
	for {
		var prunedH map[HostID]bool
		if s.opts.SyncMode == ImportSyncPrune {
			allNodes, prunedN, blockedN = s.speculativePruneNodes()
		}
		if resolveFinalAliasesExcluding(s.nodes, prunedN, s.nPend, s.updN, NodeID.String, func(n Node) []string { return aliasStrings(n.aliases) }, "node_id", "alias") {
			continue
		}
		if s.opts.SyncMode == ImportSyncPrune {
			prunedH = s.speculativePruneHosts(prunedN)
		}
		hostRolled := resolveFinalAliasesExcluding(s.hosts, prunedH, s.hPend, s.updH, HostID.String, func(h Host) []string { return aliasStrings(h.aliases) }, "host_id", "host_alias")
		nodeHostRolled := rollbackPendingIfMissingHost(s.nodes, s.nPend, s.updN, Node.HostRef, func(h HostID) bool {
			_, ok := s.hosts[h]
			return ok && !prunedH[h]
		})
		if hostRolled || nodeHostRolled {
			continue
		}
		break
	}
	if s.opts.SyncMode == ImportSyncPrune {
		commitPhaseOneNodePrune(allNodes, prunedN, blockedN, s.nodes, Node.ID, NodeID.String, s.emit)
		s.prunePhaseTwoAssets()
	}
	emitPendingSyncOps("host", s.hPend, HostID.String, s.emit)
	emitPendingSyncOps("node", s.nPend, NodeID.String, s.emit)
	return prunedN
}

func finalizeImportReport(existing Graph, bundle ImportBundle, opts ImportPlanOptions, hosts []Host, idents []Identity, nodes []Node, maxDepth int, report *ImportReport) {
	checkFinalImportAssetRefs(existing, hosts, idents, nodes, report)
	if _, err := ValidateProxyDAG(nodes, existing.profiles, maxDepth); err != nil {
		appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "proxy_dag", Action: ImportActionConflict, Reason: err.Error()})
	}
	if err := validateAdHocParentRefs(nodes, Node.ID, NodeID.String, adHocParentOf, ErrInvalidNodeOrigin, ErrMissingAssetRef); err != nil {
		appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "adhoc_parent", Action: ImportActionConflict, Reason: err.Error()})
	}
	for _, hop := range findMissingGlobalProxyHops(
		routeHopHosts(opts.GlobalProxy), nodes, func(n Node) string { return n.id.String() }, func(n Node) []string { return aliasStrings(n.aliases) },
	) {
		appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "global_proxy", Action: ImportActionConflict, Reason: "global_proxy_hop_missing:" + hop})
	}
	checkImportSecretStores(existing.knownStores, bundle, report)
}

func checkFinalImportAssetRefs(existing Graph, hosts []Host, idents []Identity, nodes []Node, report *ImportReport) {
	hostSet := make(map[HostID]bool, len(hosts))
	for _, h := range hosts {
		hostSet[h.id] = true
	}
	identSet := make(map[IdentityID]bool, len(idents))
	for _, id := range idents {
		identSet[id.id] = true
	}
	hasHost := func(h HostID) bool { return hostSet[h] }
	hasIdent := func(i IdentityID) bool { return identSet[i] }
	for _, n := range nodes {
		if reason := nodeRefConflictReason(n, hasHost, hasIdent, existing); reason != "" {
			appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "asset_refs", Action: ImportActionConflict, Reason: n.id.String() + ":" + reason})
		}
	}
	for _, p := range existing.profiles {
		if iid, ok := p.IdentityRef().Get(); ok && !identSet[iid] {
			appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "asset_refs", Action: ImportActionConflict, Reason: "profile:" + p.ID().String() + ":missing_identity:" + iid.String()})
		}
	}
	if defID, ok := existing.defaultIdentity.Get(); ok && !identSet[defID] {
		appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "asset_refs", Action: ImportActionConflict, Reason: "default_identity:missing_identity:" + defID.String()})
	}
}

func (s *syncPlanState) speculativePruneNodes() ([]Node, map[NodeID]bool, map[NodeID]string) {
	gHops, pHops := routeHopSet(s.opts.GlobalProxy), collectProfileJumpHopSet(s.existing.profiles)
	allNodes := mapValuesSorted(s.nodes, func(a, b Node) int { return a.id.Compare(b.id) })
	infos := make([]pruneNodeInfo[NodeID], len(allNodes))
	for i, n := range allNodes {
		cand := s.nIdx.inScopeMap()[n.id] && !s.nIdx.matchedMap()[n.id]
		pid, hasP := adHocParentOf(n)
		alStrs := aliasStrings(n.aliases)
		intrinsicReason := ""
		if cand {
			intrinsicReason = nodeIntrinsicPruneBlocker(n.privilegePasswordRef.IsSome(), s.opts.ActiveEnrollNodes[n.id], n.id.String(), alStrs, gHops, pHops)
		}
		infos[i] = pruneNodeInfo[NodeID]{
			id: n.id, name: n.id.String(), aliases: alStrs, jumpHops: routeHopHosts(n.Proxy()),
			parentNode: pid, hasParent: hasP, pruneCandidate: cand,
			intrinsicReason: intrinsicReason,
		}
	}
	pruned, blocked := resolvePruneNodesFixedPoint(infos)
	return allNodes, pruned, blocked
}

func (s *syncPlanState) speculativePruneHosts(prunedN map[NodeID]bool) map[HostID]bool {
	usedH := make(map[HostID]bool, len(s.nodes))
	for id, n := range s.nodes {
		if !prunedN[id] {
			usedH[n.hostRef] = true
		}
	}
	prunedH := make(map[HostID]bool)
	for _, h := range s.existing.hosts {
		if s.hIdx.inScopeMap()[h.id] && !s.hIdx.matchedMap()[h.id] && !usedH[h.id] {
			prunedH[h.id] = true
		}
	}
	return prunedH
}

func (s *syncPlanState) prunePhaseTwoAssets() {
	usedH, usedI, profI := collectSurvivingHostAndIdentRefs(s.nodes, s.existing.profiles, Node.HostRef,
		func(n Node) (IdentityID, bool) { return n.identityRef.Get() }, func(p Profile) (IdentityID, bool) { return p.IdentityRef().Get() })
	defID, hasDef := s.existing.defaultIdentity.Get()
	pruneUnmatchedEntities("host", s.existing.hosts, s.hIdx, s.hosts, Host.ID, HostID.String, func(h Host) string {
		if usedH[h.id] {
			return "referenced_by_node"
		}
		return ""
	}, s.emit)
	pruneUnmatchedEntities("identity", s.existing.identities, s.iIdx, s.idents, Identity.ID, IdentityID.String, func(id Identity) string {
		return identPruneBlocker(len(collectIdentitySecretSet(id)) > 0, usedI[id.id], profI[id.id], hasDef && defID.Equal(id.id))
	}, s.emit)
}

func (s *syncPlanState) collectAffectedNodeIDs(prunedN map[NodeID]bool) []NodeID {
	addedN := collectCommittedAddKeys(s.nPend)
	aff := make(map[NodeID]bool, len(addedN)+len(s.updN)+len(prunedN))
	addTrueKeys(aff, addedN, s.updN, prunedN)
	for _, n := range s.existing.nodes {
		if s.updH[n.hostRef] {
			aff[n.id] = true
		}
		if iid, ok := n.identityRef.Get(); ok && s.updI[iid] {
			aff[n.id] = true
		} else if effID, ok := s.existing.EffectiveNodeIdentity(n); ok && s.updI[effID] {
			aff[n.id] = true
		}
	}
	s.expandAffectedDownstreamProxyJumps(aff)
	if len(aff) == 0 {
		return nil
	}
	out := make([]NodeID, 0, len(aff))
	for id := range aff {
		out = append(out, id)
	}
	slices.SortFunc(out, NodeID.Compare)
	return out
}

func (s *syncPlanState) expandAffectedDownstreamProxyJumps(aff map[NodeID]bool) {
	if len(aff) == 0 {
		return
	}
	existingNameToID := make(map[string]NodeID, len(s.existing.nodes)*2)
	for _, n := range s.existing.nodes {
		existingNameToID[n.id.String()] = n.id
		for _, a := range n.aliases {
			existingNameToID[a.String()] = n.id
		}
	}
	finalNameToID := make(map[string]NodeID, len(s.nodes)*2)
	for _, n := range s.nodes {
		finalNameToID[n.id.String()] = n.id
		for _, a := range n.aliases {
			finalNameToID[a.String()] = n.id
		}
	}
	rev := make(map[NodeID][]NodeID)
	addEdges := func(n Node, nameToID map[string]NodeID) {
		for _, hop := range routeHopHosts(s.existing.EffectiveNodeProxy(n)) {
			if tgt, ok := nameToID[hop]; ok {
				rev[tgt] = append(rev[tgt], n.id)
			}
		}
	}
	for _, n := range s.existing.nodes {
		addEdges(n, existingNameToID)
	}
	for _, n := range s.nodes {
		addEdges(n, finalNameToID)
	}
	queue := make([]NodeID, 0, len(aff))
	for id := range aff {
		queue = append(queue, id)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, downstream := range rev[cur] {
			if !aff[downstream] {
				aff[downstream] = true
				queue = append(queue, downstream)
			}
		}
	}
}

func preferSyncSource(inc, prev algebraic.Option[SyncSource]) algebraic.Option[SyncSource] {
	if inc.IsSome() {
		return inc
	}
	return prev
}

func remapHostID(hRemap map[HostID]HostID, id HostID) HostID {
	if mapped := hRemap[id]; mapped.IsValid() {
		return mapped
	}
	return id
}

func mergeSyncedHost(prev, inc Host, pol ImportMergePolicy) (Host, error) {
	spec := HostSpec{
		ID:          prev.id,
		Endpoint:    inc.endpoint,
		Aliases:     prev.aliases,
		Tags:        prev.tags,
		Description: prev.description,
		SyncSource:  preferSyncSource(inc.syncSource, prev.syncSource),
	}
	if pol == ImportMergeSyncNativeMetadata {
		spec.Aliases, spec.Tags, spec.Description = inc.aliases, inc.tags, inc.description
	}
	return NewHost(spec)
}
func mergeSyncedIdentity(prev, inc Identity, pol ImportMergePolicy) (Identity, error) {
	spec := IdentitySpec{
		ID:          prev.id,
		User:        inc.user,
		Auth:        inc.auth,
		Tags:        prev.tags,
		Description: prev.description,
		SyncSource:  preferSyncSource(inc.syncSource, prev.syncSource),
	}
	if pol == ImportMergeSyncNativeMetadata {
		spec.Tags, spec.Description = inc.tags, inc.description
	}
	return NewIdentity(spec)
}
func remapNewNode(inc Node, hRemap map[HostID]HostID, iRemap map[IdentityID]IdentityID, nRemap map[string]string) (Node, error) {
	proxy, err := rewriteProxyMap(inc.Proxy(), nRemap)
	if err != nil {
		return Node{}, err
	}
	origin, err := remapNodeOrigin(inc.origin, nRemap)
	if err != nil {
		return Node{}, err
	}
	return NewNode(NodeSpec{
		ID: inc.id, HostRef: remapHostID(hRemap, inc.hostRef),
		IdentityRef: remapOptIdent(inc.identityRef, iRemap), Profiles: inc.profiles, Aliases: inc.aliases, Tags: inc.tags,
		Proxy: proxy, Execution: inc.execution, Options: inc.options, Privilege: inc.privilege,
		PrivilegePasswordRef: inc.privilegePasswordRef, Origin: origin, SyncSource: inc.syncSource, Description: inc.description,
	})
}
func mergeSyncedNode(prev, inc Node, pol ImportMergePolicy, hRemap map[HostID]HostID, iRemap map[IdentityID]IdentityID, nRemap map[string]string, inScopeI map[IdentityID]bool) (Node, error) {
	if prev.OriginKind() != inc.OriginKind() {
		return Node{}, ErrInvalidNodeOrigin
	}
	proxy, err := rewriteProxyMap(inc.Proxy(), nRemap)
	if err != nil {
		return Node{}, err
	}
	origin, err := remapNodeOrigin(inc.origin, nRemap)
	if err != nil {
		return Node{}, err
	}
	spec := NodeSpec{
		ID: prev.id, HostRef: remapHostID(hRemap, inc.hostRef),
		IdentityRef: prev.identityRef, Profiles: prev.profiles, Aliases: prev.aliases, Tags: prev.tags,
		Proxy: proxy, Execution: prev.execution, Options: inc.options, Privilege: prev.privilege,
		PrivilegePasswordRef: prev.privilegePasswordRef, Origin: origin,
		SyncSource: preferSyncSource(inc.syncSource, prev.syncSource), Description: prev.description,
	}
	if prevIID, has := prev.identityRef.Get(); has && inScopeI[prevIID] {
		spec.IdentityRef = remapOptIdent(inc.identityRef, iRemap)
	}
	if pol == ImportMergeSyncNativeMetadata {
		spec.Aliases, spec.Tags, spec.Description = inc.aliases, inc.tags, inc.description
		if len(inc.profiles) > 0 {
			spec.Profiles = inc.profiles
		}
	}
	return NewNode(spec)
}
func remapNodeOrigin(origin NodeOrigin, nRemap map[string]string) (NodeOrigin, error) {
	switch v := origin.(type) {
	case *OriginManaged:
		return origin, nil
	case *OriginAdHoc:
		if pid, has := v.ParentNode().Get(); has && len(nRemap) > 0 {
			if mapped, ok := nRemap[pid.String()]; ok {
				nextPID, err := ParseNodeID(mapped)
				if err != nil {
					return nil, err
				}
				return NewOriginAdHoc(algebraic.Some(nextPID))
			}
		}
		return origin, nil
	default:
		return nil, ErrInvalidNodeOrigin
	}
}
func nodeRefConflictReason(n Node, hasHost func(HostID) bool, hasIdent func(IdentityID) bool, g Graph) string {
	if !hasHost(n.hostRef) {
		return "dangling_host_or_identity_ref"
	}
	if iid, ok := n.identityRef.Get(); ok && !hasIdent(iid) {
		return "missing_identity:" + iid.String()
	}
	for _, pid := range n.profiles {
		if _, ok := g.profileIndex[pid]; !ok {
			return "missing_profile:" + pid.String()
		}
	}
	effID, ok := resolveEffectiveIdentityFromSlices(n, g.profiles, g.profileIndex, g.defaultIdentity)
	if !ok {
		return "no_effective_identity"
	}
	if !hasIdent(effID) {
		return "missing_identity:" + effID.String()
	}
	return ""
}
func originKeyOf(opt algebraic.Option[SyncSource]) (syncOriginKey, bool) {
	ss, ok := opt.Get()
	if !ok || !ss.IsValid() {
		return syncOriginKey{}, false
	}
	return syncOriginKey{format: ss.Format(), sourceKey: ss.SourceKey(), externalID: ss.ExternalID()}, true
}
func inScope(opt algebraic.Option[SyncSource], scope SyncScope) bool {
	ss, ok := opt.Get()
	return ok && scope.Matches(ss)
}
func remapOptIdent(opt algebraic.Option[IdentityID], m map[IdentityID]IdentityID) algebraic.Option[IdentityID] {
	if id, ok := opt.Get(); ok && m[id].IsValid() {
		return algebraic.Some(m[id])
	}
	return opt
}
func rewriteProxyMap(route option.ProxyRoute, nRemap map[string]string) (option.ProxyRoute, error) {
	if len(nRemap) == 0 {
		return route, nil
	}
	out, _, err := option.RewriteProxyJumpHops(route, func(h string) (string, bool) { m, ok := nRemap[h]; return m, ok })
	return out, err
}
func dropsIdentityVaultSecrets(prev, next Identity) bool {
	pRefs := collectIdentitySecretSet(prev)
	return len(pRefs) > 0 && dropsAnyKey(pRefs, collectIdentitySecretSet(next))
}
func dropsIdentityVaultSecretsForPlan(prev, next Identity, allowPasswordRotation bool) bool {
	if allowPasswordRotation && isPasswordRefRotation(prev.auth, next.auth) {
		return false
	}
	return dropsIdentityVaultSecrets(prev, next)
}
func isPasswordRefRotation(prevAuth, nextAuth AuthMethod) bool {
	prevPW, okP := prevAuth.(*AuthPassword)
	nextPW, okN := nextAuth.(*AuthPassword)
	if !okP || !okN {
		return false
	}
	pRef, hasP := prevPW.PasswordRef().Get()
	nRef, hasN := nextPW.PasswordRef().Get()
	return hasP && hasN && pRef.IsValid() && nRef.IsValid()
}
func collectIdentitySecretSet(id Identity) map[secret.Ref]bool {
	var refs []SecretReference
	if !collectAuthSecretRefs(id.id.String(), id.auth, &refs) || len(refs) == 0 {
		return nil
	}
	out := make(map[secret.Ref]bool, len(refs))
	for _, sr := range refs {
		out[sr.Ref] = true
	}
	return out
}
func dropsNodePrivilegeSecret(prev, next Node) bool {
	pRef, okP := prev.privilegePasswordRef.Get()
	nRef, okN := next.privilegePasswordRef.Get()
	return okP && (!okN || !nRef.Equal(pRef))
}
func collectProfileJumpHopSet(profiles []Profile) map[string]bool {
	out := make(map[string]bool)
	for _, p := range profiles {
		for _, h := range routeHopHosts(p.Proxy()) {
			out[h] = true
		}
	}
	return out
}
func routeHopHosts(route option.ProxyRoute) []string {
	jc, ok := route.(*option.ProxyJumpChain)
	if !ok || !jc.IsValid() {
		return nil
	}
	return mapSlice(jc.Hops().Slice(), option.HopTarget.Host)
}
func routeHopSet(route option.ProxyRoute) map[string]bool {
	hops := routeHopHosts(route)
	out := make(map[string]bool, len(hops))
	for _, h := range hops {
		out[h] = true
	}
	return out
}
func adHocParentOf(n Node) (NodeID, bool) {
	if adHoc, ok := n.origin.(*OriginAdHoc); ok {
		return adHoc.ParentNode().Get()
	}
	var zeroID NodeID
	return zeroID, false
}
