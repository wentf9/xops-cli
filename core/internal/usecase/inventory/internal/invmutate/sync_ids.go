package invmutate

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

// ApplyHostUpdateWithDerivedSync 在更新 Host 时执行受影响引用节点护栏复核与派生 NodeID 同步/失配提示检测：
//   - 无论是否开启 syncEnabled 或端点是否变更，先对全部引用该 Host 的节点执行 CheckAffectedNodesMutationGuard（失败关闭）；
//   - syncEnabled == true：收集所有引用该 Host 且匹配旧端点派生模板的节点，构建同时重命名计划并级联重写全部下游引用；
//   - syncEnabled == false：绝不静默改名，返回结构化 StaleNodeIDWarning 提醒用户重命名或使用 --sync-node-ids。
func ApplyHostUpdateWithDerivedSync(
	g inventory.Graph,
	nextHost inventory.Host,
	syncEnabled bool,
	guard GuardInput,
) ([]inventory.Host, []inventory.Node, []NodeRenameRecord, []MutationWarning, error) {
	hosts, prevHost, err := invresolve.UpsertAsset(g.Hosts(), nextHost, true, "host", nextHost.ID().String(), func(h inventory.Host) bool {
		return h.ID().Equal(nextHost.ID())
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := CheckAffectedNodesMutationGuard(nodesReferencingHost(g.Nodes(), nextHost.ID()), guard); err != nil {
		return nil, nil, nil, nil, err
	}
	if prevHost.Endpoint().Equal(nextHost.Endpoint()) {
		return hosts, g.Nodes(), nil, nil, nil
	}
	identMap := indexIdentities(g.Identities())
	pairs, syncableWarnings, unsyncedWarnings := collectDerivedHostChanges(g.Nodes(), identMap, prevHost, nextHost)
	if !syncEnabled || len(pairs) == 0 {
		allWarnings := append(syncableWarnings, unsyncedWarnings...)
		return hosts, g.Nodes(), nil, allWarnings, nil
	}
	nodes, records, err := ApplyBatchNodeRename(g, BatchRenameSpec{
		Pairs:             pairs,
		KeepOldIDAsAlias:  false,
		CascadeReferences: true,
		IndirectSync:      true,
		Guard:             guard,
	})
	return hosts, nodes, records, unsyncedWarnings, err
}

func collectDerivedHostChanges(
	nodes []inventory.Node,
	identMap map[inventory.IdentityID]inventory.Identity,
	prevHost, nextHost inventory.Host,
) (pairs []RenamePair, syncableWarnings, unsyncedWarnings []MutationWarning) {
	for _, n := range nodes {
		if !n.HostRef().Equal(nextHost.ID()) {
			continue
		}
		ident := identMap[n.IdentityRef()]
		if nextID, ok := inventory.DeriveSyncedNodeID(n.ID(), ident.User(), prevHost.Endpoint(), ident.User(), nextHost.Endpoint()); ok {
			pairs = append(pairs, RenamePair{OldID: n.ID(), NewID: nextID})
			syncableWarnings = append(syncableWarnings, newStaleNodeIDWarning(n.ID(), nextID.String(), nextHost.Endpoint().String()))
			continue
		}
		if _, mismatch := inventory.DetectNodeIDEndpointMismatch(n.ID(), ident.User(), nextHost.Endpoint()); mismatch {
			unsyncedWarnings = append(unsyncedWarnings, newStaleNodeIDWarning(n.ID(), "", nextHost.Endpoint().String()))
		}
	}
	return pairs, syncableWarnings, unsyncedWarnings
}

// ApplyIdentityUpdateWithDerivedSync 在更新 Identity 时执行受影响引用节点护栏复核与对称的派生 NodeID 同步/失配告警检测。
func ApplyIdentityUpdateWithDerivedSync(
	g inventory.Graph,
	nextIdent inventory.Identity,
	syncEnabled bool,
	guard GuardInput,
) ([]inventory.Identity, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	idents, prevIdent, err := invresolve.UpsertAsset(g.Identities(), nextIdent, true, "identity", nextIdent.ID().String(), func(i inventory.Identity) bool {
		return i.ID().Equal(nextIdent.ID())
	})
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if err := CheckAffectedNodesMutationGuard(nodesReferencingIdentity(g.Nodes(), nextIdent.ID()), guard); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	oldRefs := invresolve.SecretRefsForIdentity(g, prevIdent.ID())
	if prevIdent.User().Equal(nextIdent.User()) {
		return idents, g.Nodes(), oldRefs, nil, nil, nil
	}
	hostMap := indexHosts(g.Hosts())
	pairs, syncableWarnings, unsyncedWarnings := collectDerivedIdentityChanges(g.Nodes(), hostMap, prevIdent, nextIdent)
	if !syncEnabled || len(pairs) == 0 {
		allWarnings := append(syncableWarnings, unsyncedWarnings...)
		return idents, g.Nodes(), oldRefs, nil, allWarnings, nil
	}
	nodes, records, err := ApplyBatchNodeRename(g, BatchRenameSpec{
		Pairs:             pairs,
		KeepOldIDAsAlias:  false,
		CascadeReferences: true,
		IndirectSync:      true,
		Guard:             guard,
	})
	return idents, nodes, oldRefs, records, unsyncedWarnings, err
}

func collectDerivedIdentityChanges(
	nodes []inventory.Node,
	hostMap map[inventory.HostID]inventory.Host,
	prevIdent, nextIdent inventory.Identity,
) (pairs []RenamePair, syncableWarnings, unsyncedWarnings []MutationWarning) {
	for _, n := range nodes {
		if !n.IdentityRef().Equal(nextIdent.ID()) {
			continue
		}
		h := hostMap[n.HostRef()]
		if nextID, ok := inventory.DeriveSyncedNodeID(n.ID(), prevIdent.User(), h.Endpoint(), nextIdent.User(), h.Endpoint()); ok {
			pairs = append(pairs, RenamePair{OldID: n.ID(), NewID: nextID})
			syncableWarnings = append(syncableWarnings, newStaleNodeIDWarning(n.ID(), nextID.String(), nextIdent.User().String()+"@"+h.Endpoint().String()))
			continue
		}
		if _, mismatch := inventory.DetectNodeIDEndpointMismatch(n.ID(), nextIdent.User(), h.Endpoint()); mismatch {
			unsyncedWarnings = append(unsyncedWarnings, newStaleNodeIDWarning(n.ID(), "", nextIdent.User().String()+"@"+h.Endpoint().String()))
		}
	}
	return pairs, syncableWarnings, unsyncedWarnings
}

// ApplyManagedNodeBundleWithRename 在单次 CAS 内原子处理三实体包 Upsert（含可选显式 RenameFrom 或自动 SyncDerivedID、
// 下游 ProxyJump/ParentNode 级联重写、护栏单调性检验、在途租约防线、旧凭据安全 GC 汇总及受控孤儿独占实体清理）。
func ApplyManagedNodeBundleWithRename(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
	guard GuardInput,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	if err := invresolve.ValidateManagedNodeBundle(req.Host, req.Identity, req.Node); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	renameFrom, hasRename, nextNode, warnings, err := resolveBundleRenameTarget(g, req)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if !hasRename {
		return applyBundleInPlaceCAS(g, req, nextNode, warnings, guard)
	}
	return applyBundleRenameCAS(g, req, renameFrom, nextNode, guard)
}

func applyBundleInPlaceCAS(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
	nextNode inventory.Node,
	warnings []MutationWarning,
	guard GuardInput,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	if err := CheckActiveEnrollConflict(guard.ActiveEnrollNodes, nextNode.ID()); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if err := checkBundleSharedAffectedNodes(g, req.Host, req.Identity, nextNode.ID(), guard); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	prevNode, existed := findNode(g.Nodes(), nextNode.ID())
	if !existed {
		hosts, idents, nodes, refs, aErr := invresolve.ApplyManagedNodeBundle(g, req.Host, req.Identity, nextNode)
		return hosts, idents, nodes, refs, nil, warnings, aErr
	}
	nodes := g.Nodes()
	replaceNodeByID(nodes, nextNode)
	var err error
	nodes, err = cascadeRemovedAliasesOnBundleRename(g, nodes, prevNode, nextNode, req.CascadeReferences, guard)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	hosts, idents, oldRefs := mergeBundleEntitiesAndPruneOrphans(g, prevNode, req.Host, req.Identity, nodes, req.PruneOrphanedEntities)
	return hosts, idents, nodes, oldRefs, nil, warnings, nil
}

func resolveBundleRenameTarget(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
) (inventory.NodeID, bool, inventory.Node, []MutationWarning, error) {
	if from, ok := req.RenameFrom.Get(); ok {
		if !from.IsValid() {
			return invresolve.ZeroVal[inventory.NodeID](), false, invresolve.ZeroVal[inventory.Node](), nil,
				domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RenameFrom"))
		}
		if !from.Equal(req.Node.ID()) {
			return from, true, req.Node, nil, nil
		}
	}
	prevNode, found := findNode(g.Nodes(), req.Node.ID())
	if !found {
		return invresolve.ZeroVal[inventory.NodeID](), false, req.Node, nil, nil
	}
	hostMap, identMap := indexHosts(g.Hosts()), indexIdentities(g.Identities())
	oldHost, oldIdent := hostMap[prevNode.HostRef()], identMap[prevNode.IdentityRef()]
	syncedID, canSync := inventory.DeriveSyncedNodeID(prevNode.ID(), oldIdent.User(), oldHost.Endpoint(), req.Identity.User(), req.Host.Endpoint())
	if req.SyncDerivedID && canSync {
		filteredAliases := excludeAliasMatchingID(req.Node.Aliases(), syncedID)
		rebuilt, err := rebuildNodeWith(req.Node, syncedID, req.Node.HostRef(), req.Node.IdentityRef(), filteredAliases, req.Node.Proxy(), req.Node.Origin())
		if err != nil {
			return invresolve.ZeroVal[inventory.NodeID](), false, invresolve.ZeroVal[inventory.Node](), nil, err
		}
		return prevNode.ID(), true, rebuilt, nil, nil
	}
	var warnings []MutationWarning
	coordChanged := !oldHost.Endpoint().Equal(req.Host.Endpoint()) || !oldIdent.User().Equal(req.Identity.User())
	if canSync {
		warnings = append(warnings, newStaleNodeIDWarning(prevNode.ID(), syncedID.String(), req.Host.Endpoint().String()))
	} else if coordChanged {
		if _, mm := inventory.DetectNodeIDEndpointMismatch(prevNode.ID(), req.Identity.User(), req.Host.Endpoint()); mm {
			warnings = append(warnings, newStaleNodeIDWarning(prevNode.ID(), "", req.Host.Endpoint().String()))
		}
	}
	return invresolve.ZeroVal[inventory.NodeID](), false, req.Node, warnings, nil
}

func excludeAliasMatchingID(aliases []inventory.Alias, id inventory.NodeID) []inventory.Alias {
	if len(aliases) == 0 {
		return nil
	}
	out := make([]inventory.Alias, 0, len(aliases))
	for _, a := range aliases {
		if a.String() != id.String() {
			out = append(out, a)
		}
	}
	return out
}

func applyBundleRenameCAS(
	g inventory.Graph,
	req invresolve.UpsertManagedNodeBundleRequest,
	oldID inventory.NodeID,
	nextNode inventory.Node,
	guard GuardInput,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	prevNode, found := findNode(g.Nodes(), oldID)
	if !found {
		return nil, nil, nil, nil, nil, nil, domi18n.WrapSentinelDetail(invresolve.ErrAssetNotFound, nil, "node "+oldID.String())
	}
	if err := checkBundleSharedAffectedNodes(g, req.Host, req.Identity, oldID, guard); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	renamedNodes, records, err := ApplyBatchNodeRename(g, BatchRenameSpec{
		Pairs:             []RenamePair{{OldID: oldID, NewID: nextNode.ID()}},
		KeepOldIDAsAlias:  req.KeepOldIDAsAlias,
		CascadeReferences: req.CascadeReferences,
		StrictPolicyDrift: req.StrictPolicyDrift,
		Guard:             guard,
	})
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	// 用新节点实体内容（合并保留旧别名开关后的最终别名）替换刚完成改名的节点槽位。
	finalAliases, err := adjustRenamedNodeAliases(nextNode.Aliases(), oldID, nextNode.ID(), req.KeepOldIDAsAlias)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	finalNode, err := rebuildNodeWith(nextNode, nextNode.ID(), req.Host.ID(), req.Identity.ID(), finalAliases, nextNode.Proxy(), nextNode.Origin())
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	replaceNodeByID(renamedNodes, finalNode)
	renamedNodes, err = cascadeRemovedAliasesOnBundleRename(g, renamedNodes, prevNode, finalNode, req.CascadeReferences, guard)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	hosts, idents, oldRefs := mergeBundleEntitiesAndPruneOrphans(g, prevNode, req.Host, req.Identity, renamedNodes, req.PruneOrphanedEntities)
	return hosts, idents, renamedNodes, oldRefs, records, nil, nil
}

func replaceNodeByID(nodes []inventory.Node, target inventory.Node) {
	for i, n := range nodes {
		if n.ID().Equal(target.ID()) {
			nodes[i] = target
			return
		}
	}
}

func cascadeRemovedAliasesOnBundleRename(
	g inventory.Graph,
	nodes []inventory.Node,
	prevNode, finalNode inventory.Node,
	cascadeRefs bool,
	guard GuardInput,
) ([]inventory.Node, error) {
	// 自别名转正（oldID -> 原有别名）后该名称仍作为 finalNode.ID() 有效存在，绝不视作被移除的别名。
	removed := excludeAliasMatchingID(DiffRemovedAliases(prevNode.Aliases(), finalNode.Aliases()), finalNode.ID())
	if len(removed) == 0 {
		return nodes, nil
	}
	removedSet := make(map[string]bool, len(removed))
	for _, a := range removed {
		removedSet[a.String()] = true
	}
	if err := CheckExternalNodeReferences(finalNode.ID(), removedSet, guard.GlobalProxy, guard.OpenSSHNodes); err != nil {
		return nil, err
	}
	aliasRefs := g.FindAliasReferences(prevNode.ID(), removed)
	if len(aliasRefs) == 0 {
		return nodes, nil
	}
	if !cascadeRefs {
		return nil, invresolve.NewAssetReferencedError("node", prevNode.ID().String(), aliasRefs)
	}
	return rewriteAliasHopsToCanonical(nodes, removedSet, finalNode.ID())
}

func mergeBundleEntitiesAndPruneOrphans(
	g inventory.Graph,
	prevNode inventory.Node,
	nextHost inventory.Host,
	nextIdent inventory.Identity,
	nextNodes []inventory.Node,
	pruneOrphans bool,
) ([]inventory.Host, []inventory.Identity, []secret.Ref) {
	hosts := upsertOrAppendHost(g.Hosts(), nextHost)
	idents, replacedIdent := upsertOrAppendIdentity(g.Identities(), nextIdent)
	var oldRefs []secret.Ref
	oldRefs = append(oldRefs, invresolve.NodePrivSecretRefs(prevNode)...)
	if replacedIdent {
		oldRefs = append(oldRefs, invresolve.SecretRefsForIdentity(g, nextIdent.ID())...)
	}
	// 仅在调用方显式请求（如 TUI 表单派生同步）时同笔 CAS 清理已被替换且无剩余引用的旧独占 Host/Identity，
	// 避免 CLI `update-node --new-id --host h2 --identity id2` 误删独立未派生旧实体。
	if pruneOrphans && !prevNode.HostRef().Equal(nextHost.ID()) && !anyNodeUsesHost(nextNodes, prevNode.HostRef()) {
		hosts = slices.DeleteFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(prevNode.HostRef()) })
	}
	if pruneOrphans && !prevNode.IdentityRef().Equal(nextIdent.ID()) && !anyNodeUsesIdentity(nextNodes, prevNode.IdentityRef()) {
		oldRefs = append(oldRefs, invresolve.SecretRefsForIdentity(g, prevNode.IdentityRef())...)
		idents = slices.DeleteFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(prevNode.IdentityRef()) })
	}
	return hosts, idents, invresolve.DedupSortedRefs(oldRefs)
}

func upsertOrAppendHost(items []inventory.Host, h inventory.Host) []inventory.Host {
	if idx := slices.IndexFunc(items, func(x inventory.Host) bool { return x.ID().Equal(h.ID()) }); idx >= 0 {
		items[idx] = h
		return items
	}
	return append(items, h)
}

func upsertOrAppendIdentity(items []inventory.Identity, id inventory.Identity) ([]inventory.Identity, bool) {
	if idx := slices.IndexFunc(items, func(x inventory.Identity) bool { return x.ID().Equal(id.ID()) }); idx >= 0 {
		items[idx] = id
		return items, true
	}
	return append(items, id), false
}

func anyNodeUsesHost(nodes []inventory.Node, id inventory.HostID) bool {
	return slices.ContainsFunc(nodes, func(n inventory.Node) bool { return n.HostRef().Equal(id) })
}

func anyNodeUsesIdentity(nodes []inventory.Node, id inventory.IdentityID) bool {
	return slices.ContainsFunc(nodes, func(n inventory.Node) bool { return n.IdentityRef().Equal(id) })
}

func findNode(nodes []inventory.Node, id inventory.NodeID) (inventory.Node, bool) {
	if idx := slices.IndexFunc(nodes, func(n inventory.Node) bool { return n.ID().Equal(id) }); idx >= 0 {
		return nodes[idx], true
	}
	return invresolve.ZeroVal[inventory.Node](), false
}

func nodesReferencingHost(nodes []inventory.Node, hostID inventory.HostID) []inventory.Node {
	var out []inventory.Node
	for _, n := range nodes {
		if n.HostRef().Equal(hostID) {
			out = append(out, n)
		}
	}
	return out
}

func nodesReferencingIdentity(nodes []inventory.Node, identID inventory.IdentityID) []inventory.Node {
	var out []inventory.Node
	for _, n := range nodes {
		if n.IdentityRef().Equal(identID) {
			out = append(out, n)
		}
	}
	return out
}

func checkBundleSharedAffectedNodes(
	g inventory.Graph,
	nextHost inventory.Host,
	nextIdent inventory.Identity,
	selfNodeID inventory.NodeID,
	guard GuardInput,
) error {
	var affected []inventory.Node
	if idx := slices.IndexFunc(g.Hosts(), func(h inventory.Host) bool { return h.ID().Equal(nextHost.ID()) }); idx >= 0 {
		same, err := sameCanonicalPayload(g.Hosts()[idx], nextHost)
		if err != nil {
			return err
		}
		if !same {
			affected = appendOtherReferencingNodes(affected, nodesReferencingHost(g.Nodes(), nextHost.ID()), selfNodeID)
		}
	}
	if idx := slices.IndexFunc(g.Identities(), func(i inventory.Identity) bool { return i.ID().Equal(nextIdent.ID()) }); idx >= 0 {
		same, err := sameCanonicalPayload(g.Identities()[idx], nextIdent)
		if err != nil {
			return err
		}
		if !same {
			affected = appendOtherReferencingNodes(affected, nodesReferencingIdentity(g.Nodes(), nextIdent.ID()), selfNodeID)
		}
	}
	return CheckAffectedNodesMutationGuard(affected, guard)
}

func appendOtherReferencingNodes(dst, src []inventory.Node, excludeID inventory.NodeID) []inventory.Node {
	for _, n := range src {
		if !excludeID.IsValid() || !n.ID().Equal(excludeID) {
			dst = append(dst, n)
		}
	}
	return dst
}

func sameCanonicalPayload(a, b any) (bool, error) {
	da, err := CanonicalPayloadDigest(a)
	if err != nil {
		return false, err
	}
	db, err := CanonicalPayloadDigest(b)
	if err != nil {
		return false, err
	}
	return da == db, nil
}

func indexHosts(hosts []inventory.Host) map[inventory.HostID]inventory.Host {
	out := make(map[inventory.HostID]inventory.Host, len(hosts))
	for _, h := range hosts {
		out[h.ID()] = h
	}
	return out
}

func indexIdentities(idents []inventory.Identity) map[inventory.IdentityID]inventory.Identity {
	out := make(map[inventory.IdentityID]inventory.Identity, len(idents))
	for _, id := range idents {
		out[id.ID()] = id
	}
	return out
}

func newStaleNodeIDWarning(nodeID inventory.NodeID, suggestedID, endpoint string) MutationWarning {
	sug := suggestedID
	if sug == "" {
		sug = "new-node-id"
	}
	return MutationWarning{
		Code:        "stale_node_id",
		Subject:     nodeID.String(),
		SuggestedID: suggestedID,
		Endpoint:    endpoint,
		Message: domi18n.NewMessage(
			domi18n.KeyUCInvStaleNodeIDHint,
			domi18n.BoundStr("node", nodeID.String()),
			domi18n.BoundStr("endpoint", endpoint),
			domi18n.BoundStr("suggested", sug),
		),
	}
}
