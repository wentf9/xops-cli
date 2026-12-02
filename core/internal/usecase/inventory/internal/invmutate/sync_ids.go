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
//   - syncEnabled == true：收集所有引用该 Host 且匹配旧端点派生模板的节点，构建同时重命名计划并级联重写全部下游引用（含 Profile.Proxy）；
//   - syncEnabled == false：绝不静默改名，返回结构化 StaleNodeIDWarning 提醒用户重命名或使用 --sync-node-ids。
func ApplyHostUpdateWithDerivedSync(
	g inventory.Graph,
	nextHost inventory.Host,
	syncEnabled bool,
	guard GuardInput,
) ([]inventory.Host, []inventory.Profile, []inventory.Node, []NodeRenameRecord, []MutationWarning, error) {
	hosts, prevHost, err := invresolve.UpsertAsset(g.Hosts(), nextHost, true, "host", nextHost.ID().String(), func(h inventory.Host) bool {
		return h.ID().Equal(nextHost.ID())
	})
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if err := CheckAffectedNodesMutationGuard(nodesReferencingHost(g.Nodes(), nextHost.ID()), guard); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if prevHost.Endpoint().Equal(nextHost.Endpoint()) {
		return hosts, g.Profiles(), g.Nodes(), nil, nil, nil
	}
	identMap := indexIdentities(g.Identities())
	pairs, syncableWarnings, unsyncedWarnings := collectDerivedHostChanges(g, identMap, prevHost, nextHost)
	if !syncEnabled || len(pairs) == 0 {
		allWarnings := append(syncableWarnings, unsyncedWarnings...)
		return hosts, g.Profiles(), g.Nodes(), nil, allWarnings, nil
	}
	nodes, profiles, records, err := ApplyBatchNodeRename(g, BatchRenameSpec{
		Pairs:             pairs,
		KeepOldIDAsAlias:  false,
		CascadeReferences: true,
		IndirectSync:      true,
		Guard:             guard,
	})
	return hosts, profiles, nodes, records, unsyncedWarnings, err
}

func collectDerivedHostChanges(
	g inventory.Graph,
	identMap map[inventory.IdentityID]inventory.Identity,
	prevHost, nextHost inventory.Host,
) (pairs []RenamePair, syncableWarnings, unsyncedWarnings []MutationWarning) {
	for _, n := range g.Nodes() {
		if !n.HostRef().Equal(nextHost.ID()) {
			continue
		}
		effID, ok := g.EffectiveNodeIdentity(n)
		if !ok {
			continue
		}
		ident := identMap[effID]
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

// ApplyIdentityUpdateWithDerivedSync 在更新 Identity 时按 EffectiveNodeIdentity 执行全量受影响节点护栏复核与派生 NodeID 同步/失配告警检测。
func ApplyIdentityUpdateWithDerivedSync(
	g inventory.Graph,
	nextIdent inventory.Identity,
	syncEnabled bool,
	guard GuardInput,
) ([]inventory.Identity, []inventory.Profile, []inventory.Node, []secret.Ref, []NodeRenameRecord, []MutationWarning, error) {
	idents, prevIdent, err := invresolve.UpsertAsset(g.Identities(), nextIdent, true, "identity", nextIdent.ID().String(), func(i inventory.Identity) bool {
		return i.ID().Equal(nextIdent.ID())
	})
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if err := CheckIdentityMutationGuards(g, nextIdent.ID(), guard); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	oldRefs := invresolve.SecretRefsForIdentity(g, prevIdent.ID())
	if prevIdent.User().Equal(nextIdent.User()) {
		return idents, g.Profiles(), g.Nodes(), oldRefs, nil, nil, nil
	}
	hostMap := indexHosts(g.Hosts())
	pairs, syncableWarnings, unsyncedWarnings := collectDerivedIdentityChanges(g, hostMap, prevIdent, nextIdent)
	if !syncEnabled || len(pairs) == 0 {
		allWarnings := append(syncableWarnings, unsyncedWarnings...)
		return idents, g.Profiles(), g.Nodes(), oldRefs, nil, allWarnings, nil
	}
	nodes, profiles, records, err := ApplyBatchNodeRename(g, BatchRenameSpec{
		Pairs:             pairs,
		KeepOldIDAsAlias:  false,
		CascadeReferences: true,
		IndirectSync:      true,
		Guard:             guard,
	})
	return idents, profiles, nodes, oldRefs, records, unsyncedWarnings, err
}

func collectDerivedIdentityChanges(
	g inventory.Graph,
	hostMap map[inventory.HostID]inventory.Host,
	prevIdent, nextIdent inventory.Identity,
) (pairs []RenamePair, syncableWarnings, unsyncedWarnings []MutationWarning) {
	for _, n := range g.Nodes() {
		effID, ok := g.EffectiveNodeIdentity(n)
		if !ok || !effID.Equal(nextIdent.ID()) {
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

func nodesReferencingIdentity(g inventory.Graph, identID inventory.IdentityID) []inventory.Node {
	var out []inventory.Node
	for _, n := range g.Nodes() {
		if effID, ok := g.EffectiveNodeIdentity(n); ok && effID.Equal(identID) {
			out = append(out, n)
		}
	}
	return out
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
