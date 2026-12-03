package inventory

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// ImportPlanOptions 承载声明式幂等同步规划（PlanImportWithOptions / ComputeImportPlan）的策略与外部受保护引用（ADR-021 R-B5/R-B8）。
type ImportPlanOptions struct {
	SyncMode          ImportSyncMode                      // 同步模式（必填；零值 ImportSyncInvalid 失败关闭）
	SyncScope         algebraic.Option[SyncScope]         // 规范根同步作用域 (Format, SourceKey)；Upsert/Prune 必填
	MaxJumpDepth      int                                 // 合并后 ProxyJump DAG 最大跳数；0 采用 DefaultMaxJumpDepth，负数失败关闭
	GlobalProxy       option.ProxyRoute                   // 可选顶层全局 options.proxy，防裁剪且终态校验全跳板可达
	ActiveEnrollNodes map[NodeID]bool                     // 可选活跃首连租约节点集合，防止 Prune 裁剪在途节点
	AdHocRules        algebraic.Option[AdHocRuleSet]      // 可选顶层只读 adhoc_rules（供合法性核验与引用保护）
	MergePolicy       algebraic.Option[ImportMergePolicy] // 可选显式合并策略；None 时按格式自动选择（csv 同步原生列，其余保留人工字段）
}

// ImportPlanResult 承载 ComputeImportPlan 产出的确定性报告、合并后资产切片及全部受影响节点列表（含新增、更新、裁剪及间接引用节点，供 ApplyImport 门控校验）。
type ImportPlanResult struct {
	Report          ImportReport
	Hosts           []Host
	Identities      []Identity
	Nodes           []Node
	AffectedNodeIDs []NodeID
}

// PlanImportWithOptions 对现有资产图 existing 与导入包 bundle 执行声明式幂等导入/同步/两阶段安全裁剪预检（ADR-021 R-B5/R-B8）。
func PlanImportWithOptions(existing Graph, bundle ImportBundle, opts ImportPlanOptions) (ImportReport, error) {
	res, err := ComputeImportPlan(existing, bundle, opts)
	if err != nil {
		return ImportReport{}, err
	}
	return res.Report, nil
}

// ComputeImportPlan 执行与 PlanImportWithOptions 同源的声明式合并规划，同时产出合并后资产切片与完整受影响节点闭包（新增/更新/裁剪/间接引用）。
func ComputeImportPlan(existing Graph, bundle ImportBundle, opts ImportPlanOptions) (ImportPlanResult, error) {
	scope, mergePol, maxDepth, err := validateImportPlanInputs(existing, bundle, opts)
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
		pol = pickIf(bundle.sourceFormat == "csv", ImportMergeSyncNativeMetadata, ImportMergePreserveManual)
	}
	scope, hasScope := opts.SyncScope.Get()
	empty := len(bundle.hosts) == 0 && len(bundle.identities) == 0 && len(bundle.nodes) == 0
	if err := invgraph.ValidateSyncScopeBase(
		opts.SyncMode == ImportSyncAddOnly, hasScope, scope.IsValid(), scope.Format(), bundle.sourceFormat,
		opts.SyncMode.String(), empty, bundleSourcesMatchScope(bundle, scope), ErrInvalidSyncSource, ErrInvalidImportBundle,
	); err != nil {
		return zeroScope, ImportMergeInvalid, 0, err
	}
	return scope, pol, pickIf(opts.MaxJumpDepth == 0, DefaultMaxJumpDepth, opts.MaxJumpDepth), nil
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

// bundleSourcesMatchScope 严格校验 Upsert/Prune 入站包中全部实体均携带匹配 scope 的有效 SyncSource（缺省或异源均 fail-closed）。
func bundleSourcesMatchScope(b ImportBundle, scope SyncScope) bool {
	return !slices.ContainsFunc(b.hosts, func(h Host) bool { ss, ok := h.syncSource.Get(); return !ok || !scope.Matches(ss) }) &&
		!slices.ContainsFunc(b.identities, func(i Identity) bool { ss, ok := i.syncSource.Get(); return !ok || !scope.Matches(ss) }) &&
		!slices.ContainsFunc(b.nodes, func(n Node) bool { ss, ok := n.syncSource.Get(); return !ok || !scope.Matches(ss) })
}

func computeAddOnlyImportPlan(existing Graph, bundle ImportBundle, opts ImportPlanOptions, maxDepth int) ImportPlanResult {
	report := ImportReport{SourceFormat: bundle.sourceFormat, Warnings: bundle.Warnings()}
	addedH, addedI, addedN := make(map[string]bool), make(map[string]bool), make(map[string]bool)
	emit := func(d invgraph.ImportEntryData) {
		act := mapImportAction(d.Action)
		appendImportEntry(&report, ImportEntry{AssetKind: d.AssetKind, AssetID: d.AssetID, Action: act, Reason: d.Reason})
		if act != ImportActionAdd {
			return
		}
		switch d.AssetKind {
		case "host":
			addedH[d.AssetID] = true
		case "identity":
			addedI[d.AssetID] = true
		case "node":
			addedN[d.AssetID] = true
		}
	}
	availH := invgraph.ClassifyHostImport(existing.hosts, bundle.hosts, Host.ID, HostID.String, func(h Host) []string { return aliasStrings(h.aliases) }, Host.Equal, emit)
	availI := invgraph.ClassifyAssetSlice("identity", existing.identities, bundle.identities, Identity.ID, IdentityID.String, Identity.Equal, emit)
	mergedNodes := invgraph.ClassifyNodeImport(existing.nodes, bundle.nodes, Node.ID, NodeID.String, func(n Node) []string { return aliasStrings(n.aliases) },
		func(n Node) bool {
			return nodeRefsAvail(n, func(h HostID) bool { return availH[h] }, func(i IdentityID) bool { return availI[i] }, existing)
		}, Node.Equal, emit)
	finalizeImportReport(existing, bundle, opts, mergedNodes, maxDepth, &report)
	hosts := invgraph.AppendAddedSorted(existing.hosts, bundle.hosts, func(h Host) bool { return addedH[h.id.String()] }, func(a, b Host) int { return a.id.Compare(b.id) })
	idents := invgraph.AppendAddedSorted(existing.identities, bundle.identities, func(i Identity) bool { return addedI[i.id.String()] }, func(a, b Identity) int { return a.id.Compare(b.id) })
	slices.SortFunc(mergedNodes, func(a, b Node) int { return a.id.Compare(b.id) })
	aff := invgraph.CollectMatchingKeys(bundle.nodes, Node.ID, func(n Node) bool { return addedN[n.id.String()] }, NodeID.Compare)
	return ImportPlanResult{Report: report, Hosts: hosts, Identities: idents, Nodes: mergedNodes, AffectedNodeIDs: aff}
}

func computeSyncImportPlan(existing Graph, bundle ImportBundle, opts ImportPlanOptions, scope SyncScope, pol ImportMergePolicy, maxDepth int) ImportPlanResult {
	report := ImportReport{SourceFormat: bundle.sourceFormat, Warnings: bundle.Warnings()}
	emit := func(d invgraph.ImportEntryData) {
		appendImportEntry(&report, ImportEntry{AssetKind: d.AssetKind, AssetID: d.AssetID, Action: mapImportAction(d.Action), Reason: d.Reason})
	}
	hosts := invgraph.IndexByKey(existing.hosts, len(bundle.hosts), Host.ID)
	idents := invgraph.IndexByKey(existing.identities, len(bundle.identities), Identity.ID)
	nodes := invgraph.IndexByKey(existing.nodes, len(bundle.nodes), Node.ID)
	hIdx := invgraph.NewSyncIndex(existing.hosts, Host.ID, func(h Host) (invgraph.SyncOriginKey, bool) { return originKeyOf(h.syncSource) }, func(h Host) bool { return inScope(h.syncSource, scope) })
	iIdx := invgraph.NewSyncIndex(existing.identities, Identity.ID, func(i Identity) (invgraph.SyncOriginKey, bool) { return originKeyOf(i.syncSource) }, func(i Identity) bool { return inScope(i.syncSource, scope) })
	nIdx := invgraph.NewSyncIndex(existing.nodes, Node.ID, func(n Node) (invgraph.SyncOriginKey, bool) { return originKeyOf(n.syncSource) }, func(n Node) bool { return inScope(n.syncSource, scope) })
	defID, hasDef := existing.defaultIdentity.Get()
	manH, manI := invgraph.CollectManualSharedRefs(
		existing.nodes, existing.profiles, defID, hasDef, func(n Node) bool { return inScope(n.syncSource, scope) },
		Node.HostRef, func(n Node) (IdentityID, bool) { return n.identityRef.Get() }, existing.EffectiveNodeIdentity, func(p Profile) (IdentityID, bool) { return p.IdentityRef().Get() },
	)
	hRemap, updH, hPend := invgraph.RunEntitySync(bundle.hosts, hIdx, hosts, invgraph.SyncEntityOps[Host, HostID]{
		AssetKind: "host", KeyOf: Host.ID, StrOf: HostID.String, OriginOf: func(h Host) (invgraph.SyncOriginKey, bool) { return originKeyOf(h.syncSource) },
		HasSource: func(h Host) bool { return h.syncSource.IsSome() }, DeferAliases: true, Equal: Host.Equal,
		Merge: func(p, c Host) (Host, error) { return mergeSyncedHost(p, c, pol) }, IsManualShared: func(k HostID) bool { return manH[k] }, Emit: emit,
	})
	iRemap, updI, _ := invgraph.RunEntitySync(bundle.identities, iIdx, idents, invgraph.SyncEntityOps[Identity, IdentityID]{
		AssetKind: "identity", KeyOf: Identity.ID, StrOf: IdentityID.String, OriginOf: func(i Identity) (invgraph.SyncOriginKey, bool) { return originKeyOf(i.syncSource) },
		HasSource: func(i Identity) bool { return i.syncSource.IsSome() }, Equal: Identity.Equal,
		Merge:          func(p, c Identity) (Identity, error) { return mergeSyncedIdentity(p, c, pol) },
		IsManualShared: func(k IdentityID) bool { return manI[k] }, DropsVault: dropsIdentityVaultSecrets, Emit: emit,
	})
	updN, nPend := invgraph.RunNodeSync(bundle.nodes, nIdx, nodes, invgraph.SyncNodeOps[Node, NodeID]{
		KeyOf: Node.ID, StrOf: NodeID.String, OriginOf: func(n Node) (invgraph.SyncOriginKey, bool) { return originKeyOf(n.syncSource) },
		HasSource: func(n Node) bool { return n.syncSource.IsSome() }, Equal: Node.Equal,
		RemapNew: func(c Node, nr map[string]string) (Node, error) { return remapNewNode(c, hRemap, iRemap, nr) },
		Merge: func(p, c Node, nr map[string]string) (Node, error) {
			return mergeSyncedNode(p, c, pol, hRemap, iRemap, nr, iIdx.InScope())
		},
		RefsAvail: func(n Node) bool {
			return nodeRefsAvail(n, func(h HostID) bool { _, ok := hosts[h]; return ok }, func(i IdentityID) bool { _, ok := idents[i]; return ok }, existing)
		},
		DropsVault: dropsNodePrivilegeSecret, Emit: emit,
	})
	prunedN := finalizeSyncPruneAndAliases(existing, opts, hIdx, iIdx, nIdx, hosts, idents, nodes, updH, updN, hPend, nPend, emit)
	fHosts := invgraph.MapValuesSorted(hosts, func(a, b Host) int { return a.id.Compare(b.id) })
	fIdents := invgraph.MapValuesSorted(idents, func(a, b Identity) int { return a.id.Compare(b.id) })
	fNodes := invgraph.MapValuesSorted(nodes, func(a, b Node) int { return a.id.Compare(b.id) })
	finalizeImportReport(existing, bundle, opts, fNodes, maxDepth, &report)
	addedN := invgraph.CollectCommittedAddKeys(nPend)
	aff := invgraph.CollectAffectedNodeKeys(existing.nodes, Node.ID, Node.HostRef,
		func(n Node) (IdentityID, bool) { return n.identityRef.Get() }, existing.EffectiveNodeIdentity, NodeID.Compare, updH, updI, addedN, updN, prunedN)
	return ImportPlanResult{Report: report, Hosts: fHosts, Identities: fIdents, Nodes: fNodes, AffectedNodeIDs: aff}
}

func finalizeSyncPruneAndAliases(
	existing Graph, opts ImportPlanOptions,
	hIdx *invgraph.SyncIndex[Host, HostID], iIdx *invgraph.SyncIndex[Identity, IdentityID], nIdx *invgraph.SyncIndex[Node, NodeID],
	hosts map[HostID]Host, idents map[IdentityID]Identity, nodes map[NodeID]Node,
	updH map[HostID]bool, updN map[NodeID]bool,
	hPend []invgraph.PendingSyncOp[Host, HostID], nPend []invgraph.PendingSyncOp[Node, NodeID],
	emit func(invgraph.ImportEntryData),
) map[NodeID]bool {
	var prunedN map[NodeID]bool
	if opts.SyncMode == ImportSyncPrune {
		prunedN = prunePhaseOneNodes(existing, opts, nIdx, nodes, emit)
	}
	invgraph.ResolveFinalAliases(nodes, nPend, updN, NodeID.String, func(n Node) []string { return aliasStrings(n.aliases) }, "node_id", "alias")
	if opts.SyncMode == ImportSyncPrune {
		prunePhaseTwoAssets(existing, hIdx, iIdx, hosts, idents, nodes, emit)
	}
	invgraph.ResolveFinalAliases(hosts, hPend, updH, HostID.String, func(h Host) []string { return aliasStrings(h.aliases) }, "host_id", "host_alias")
	invgraph.EmitPendingSyncOps("host", hPend, HostID.String, emit)
	if invgraph.RollbackPendingIfMissingHost(nodes, nPend, updN, Node.HostRef, func(h HostID) bool { _, ok := hosts[h]; return ok }) {
		invgraph.ResolveFinalAliases(nodes, nPend, updN, NodeID.String, func(n Node) []string { return aliasStrings(n.aliases) }, "node_id", "alias")
	}
	invgraph.EmitPendingSyncOps("node", nPend, NodeID.String, emit)
	return prunedN
}

func finalizeImportReport(existing Graph, bundle ImportBundle, opts ImportPlanOptions, nodes []Node, maxDepth int, report *ImportReport) {
	if _, err := ValidateProxyDAG(nodes, existing.profiles, maxDepth); err != nil {
		appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "proxy_dag", Action: ImportActionConflict, Reason: err.Error()})
	}
	if err := invgraph.ValidateAdHocParentRefs(nodes, Node.ID, NodeID.String, adHocParentOf, ErrInvalidNodeOrigin, ErrMissingAssetRef); err != nil {
		appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "adhoc_parent", Action: ImportActionConflict, Reason: err.Error()})
	}
	for _, hop := range invgraph.FindMissingGlobalProxyHops(
		routeHopHosts(opts.GlobalProxy), nodes, func(n Node) string { return n.id.String() }, func(n Node) []string { return aliasStrings(n.aliases) },
	) {
		appendImportEntry(report, ImportEntry{AssetKind: "graph", AssetID: "global_proxy", Action: ImportActionConflict, Reason: "global_proxy_hop_missing:" + hop})
	}
	checkImportSecretStores(existing.knownStores, bundle, report)
}

func prunePhaseOneNodes(existing Graph, opts ImportPlanOptions, nIdx *invgraph.SyncIndex[Node, NodeID], nodes map[NodeID]Node, emit func(invgraph.ImportEntryData)) map[NodeID]bool {
	gHops, pHops := routeHopSet(opts.GlobalProxy), collectProfileJumpHopSet(existing.profiles)
	allNodes := invgraph.MapValuesSorted(nodes, func(a, b Node) int { return a.id.Compare(b.id) })
	infos := make([]invgraph.PruneNodeInfo[NodeID], len(allNodes))
	for i, n := range allNodes {
		cand := nIdx.InScope()[n.id] && !nIdx.Matched()[n.id]
		pid, hasP := adHocParentOf(n)
		alStrs := aliasStrings(n.aliases)
		infos[i] = invgraph.PruneNodeInfo[NodeID]{
			ID: n.id, Name: n.id.String(), Aliases: alStrs, JumpHops: routeHopHosts(n.Proxy()),
			ParentNode: pid, HasParent: hasP, PruneCandidate: cand,
			IntrinsicReason: pickIf(cand, invgraph.NodeIntrinsicPruneBlocker(n.privilegePasswordRef.IsSome(), opts.ActiveEnrollNodes[n.id], n.id.String(), alStrs, gHops, pHops), ""),
		}
	}
	return invgraph.ExecutePhaseOneNodePrune(allNodes, infos, nodes, Node.ID, NodeID.String, emit)
}

func prunePhaseTwoAssets(
	existing Graph, hIdx *invgraph.SyncIndex[Host, HostID], iIdx *invgraph.SyncIndex[Identity, IdentityID],
	hosts map[HostID]Host, idents map[IdentityID]Identity, nodes map[NodeID]Node, emit func(invgraph.ImportEntryData),
) {
	usedH, usedI, profI := invgraph.CollectSurvivingHostAndIdentRefs(nodes, existing.profiles, Node.HostRef,
		func(n Node) (IdentityID, bool) { return n.identityRef.Get() }, func(p Profile) (IdentityID, bool) { return p.IdentityRef().Get() })
	defID, hasDef := existing.defaultIdentity.Get()
	invgraph.PruneUnmatchedEntities("host", existing.hosts, hIdx, hosts, Host.ID, HostID.String, func(h Host) string { return pickIf(usedH[h.id], "referenced_by_node", "") }, emit)
	invgraph.PruneUnmatchedEntities("identity", existing.identities, iIdx, idents, Identity.ID, IdentityID.String, func(id Identity) string {
		return invgraph.IdentPruneBlocker(len(collectIdentitySecretSet(id)) > 0, usedI[id.id], profI[id.id], hasDef && defID.Equal(id.id))
	}, emit)
}

func mergeSyncedHost(prev, inc Host, pol ImportMergePolicy) (Host, error) {
	spec := HostSpec{ID: prev.id, Endpoint: inc.endpoint, Aliases: prev.aliases, Tags: prev.tags, Description: prev.description, SyncSource: pickIf(inc.syncSource.IsSome(), inc.syncSource, prev.syncSource)}
	if pol == ImportMergeSyncNativeMetadata {
		spec.Aliases, spec.Tags, spec.Description = inc.aliases, inc.tags, inc.description
	}
	return NewHost(spec)
}
func mergeSyncedIdentity(prev, inc Identity, pol ImportMergePolicy) (Identity, error) {
	spec := IdentitySpec{ID: prev.id, User: inc.user, Auth: inc.auth, Tags: prev.tags, Description: prev.description, SyncSource: pickIf(inc.syncSource.IsSome(), inc.syncSource, prev.syncSource)}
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
		ID: inc.id, HostRef: pickIf(hRemap[inc.hostRef].IsValid(), hRemap[inc.hostRef], inc.hostRef),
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
		ID: prev.id, HostRef: pickIf(hRemap[inc.hostRef].IsValid(), hRemap[inc.hostRef], inc.hostRef),
		IdentityRef: prev.identityRef, Profiles: prev.profiles, Aliases: prev.aliases, Tags: prev.tags,
		Proxy: proxy, Execution: prev.execution, Options: inc.options, Privilege: prev.privilege,
		PrivilegePasswordRef: prev.privilegePasswordRef, Origin: origin,
		SyncSource: pickIf(inc.syncSource.IsSome(), inc.syncSource, prev.syncSource), Description: prev.description,
	}
	if prevIID, has := prev.identityRef.Get(); has && inScopeI[prevIID] {
		spec.IdentityRef = remapOptIdent(inc.identityRef, iRemap)
	}
	if pol == ImportMergeSyncNativeMetadata {
		spec.Aliases, spec.Tags, spec.Description = inc.aliases, inc.tags, inc.description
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
func nodeRefsAvail(n Node, hasHost func(HostID) bool, hasIdent func(IdentityID) bool, g Graph) bool {
	if !hasHost(n.hostRef) {
		return false
	}
	if iid, ok := n.identityRef.Get(); ok && !hasIdent(iid) {
		return false
	}
	if slices.ContainsFunc(n.profiles, func(pid ProfileID) bool { _, ok := g.profileIndex[pid]; return !ok }) {
		return false
	}
	effID, ok := resolveEffectiveIdentityFromSlices(n, g.profiles, g.profileIndex, g.defaultIdentity)
	return ok && hasIdent(effID)
}
func originKeyOf(opt algebraic.Option[SyncSource]) (invgraph.SyncOriginKey, bool) {
	ss, ok := opt.Get()
	return pickIf(ok && ss.IsValid(), invgraph.SyncOriginKey{Format: ss.Format(), SourceKey: ss.SourceKey(), ExternalID: ss.ExternalID()}, invgraph.SyncOriginKey{}), ok && ss.IsValid()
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
	return len(pRefs) > 0 && invgraph.DropsAnyKey(pRefs, collectIdentitySecretSet(next))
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
	return invgraph.MapSlice(jc.Hops().Slice(), option.HopTarget.Host)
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
