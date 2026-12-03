package tuiform

import (
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

// MergeEditedNodeBundle 在编辑已有托管节点时，将表单修改无损归并到实时资产图中的既有 Host / 可选 Identity / Node 实体上：
//   - 完整保留未编辑的 Host.{Aliases,Tags,Description,SyncSource}、Identity.{Tags,Description,SyncSource}
//     与完整 AuthMethod（含 AuthPrivateKey.Passphrase INV-F1、CertPaths、KeyPaths[1:]、
//     AuthKeyboardInteractive TOTP/Challenge 规则、AuthComposite 及 AuthAgent.AgentSpec）；
//   - 完整保留 Node.{Proxy,Execution,Options,PrivilegePasswordRef,Privilege.PromptPattern,SyncSource}，
//     并按表单变更无损处理 Node.Profiles 与可选 Node.IdentityRef（留空即省略直接 Identity 以继承模板/默认身份）；
//   - 共享实体隔离（ADR-021 R-B6）：同时检查兄弟节点、所有 Profile.IdentityRef 与 Graph.DefaultIdentity，
//     若目标实体被共享且对应字段被修改，自动分叉为节点专属新 ID（不复制原 SyncSource/Aliases），严禁污染共享实体。
func MergeEditedNodeBundle(edited NodeBundle, g inventory.Graph) (NodeBundle, error) {
	if !edited.IsEdit || !g.IsValid() {
		return edited, nil
	}
	lookupID := edited.OrigNodeID.OrElse(edited.Node.ID())
	origNode, ok := findNodeByID(g.Nodes(), lookupID)
	if !ok {
		return edited, nil
	}
	origHost, hasOrigHost := findHostByID(g.Hosts(), origNode.HostRef())
	origIdent, hasOrigIdent := findOptionalIdentityByID(g.Identities(), origNode.IdentityRef())

	hostShared, identShared := detectSharedRefs(g, origNode)
	mergedHost, err := mergeEditedHost(edited, origNode, origHost, hasOrigHost, hostShared, g.Hosts())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedIdentOpt, err := mergeEditedIdentity(edited, origNode, origHost, origIdent, hasOrigIdent, identShared, g.Identities())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedPriv, err := mergeEditedPrivilege(edited, origNode.Privilege())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedIdentRef := algebraic.None[inventory.IdentityID]()
	if mergedIdent, hasIdent := mergedIdentOpt.Get(); hasIdent {
		mergedIdentRef = algebraic.Some(mergedIdent.ID())
	}
	mergedProfiles := origNode.Profiles()
	if edited.ProfilesTouched {
		mergedProfiles = edited.Node.Profiles()
	}
	mergedNode, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   edited.Node.ID(),
		HostRef:              mergedHost.ID(),
		IdentityRef:          mergedIdentRef,
		Profiles:             mergedProfiles,
		Aliases:              edited.Node.Aliases(),
		Tags:                 edited.Node.Tags(),
		Proxy:                origNode.Proxy(),
		Execution:            origNode.Execution(),
		Options:              origNode.Options(),
		Privilege:            mergedPriv,
		PrivilegePasswordRef: origNode.PrivilegePasswordRef(),
		Origin:               origNode.Origin(),
		SyncSource:           origNode.SyncSource(),
		Description:          edited.Node.Description(),
	})
	if err != nil {
		return NodeBundle{}, err
	}
	return NodeBundle{
		Host:            mergedHost,
		Identity:        mergedIdentOpt,
		Node:            mergedNode,
		OrigNodeID:      algebraic.Some(origNode.ID()),
		IsEdit:          true,
		AuthTouched:     edited.AuthTouched,
		PrivTouched:     edited.PrivTouched,
		HostChanged:     edited.HostChanged,
		IdentityChanged: edited.IdentityChanged,
		ProfilesTouched: edited.ProfilesTouched,
	}, nil
}

func mergeEditedHost(
	edited NodeBundle,
	origNode inventory.Node,
	origHost inventory.Host,
	hasOrigHost, hostShared bool,
	allHosts []inventory.Host,
) (inventory.Host, error) {
	if !hasOrigHost {
		return edited.Host, nil
	}
	if hostShared && !edited.HostChanged {
		return origHost, nil
	}
	nextID := origHost.ID()
	aliases := origHost.Aliases()
	syncSource := origHost.SyncSource()
	if hostShared && edited.HostChanged {
		var zeroHost inventory.Host
		forkedID, err := allocateForkedHostID(edited.Node.ID().String(), allHosts)
		if err != nil {
			return zeroHost, err
		}
		nextID = forkedID
		// 分叉后的新 Host 不复制原 Host.Aliases 与 SyncSource，防止在 NewGraph/Sync 中触发重复冲突。
		aliases = nil
		syncSource = algebraic.None[inventory.SyncSource]()
	} else if !hostShared {
		if syncedID, ok := inventory.DeriveSyncedHostID(origHost.ID(), origNode.ID(), edited.Node.ID(), origHost.Endpoint(), edited.Host.Endpoint()); ok && !hostKeyTakenByOther(allHosts, origHost.ID(), syncedID) {
			nextID = syncedID
			aliases = filterHostAliasesNotMatching(aliases, syncedID)
		}
	}
	return inventory.NewHost(inventory.HostSpec{
		ID:          nextID,
		Endpoint:    edited.Host.Endpoint(),
		Aliases:     aliases,
		Tags:        origHost.Tags(),
		SyncSource:  syncSource,
		Description: origHost.Description(),
	})
}

func mergeEditedIdentity(
	edited NodeBundle,
	origNode inventory.Node,
	origHost inventory.Host,
	origIdent inventory.Identity,
	hasOrigIdent, identShared bool,
	allIdents []inventory.Identity,
) (algebraic.Option[inventory.Identity], error) {
	editedIdent, hasEditedIdent := edited.Identity.Get()
	if !hasEditedIdent {
		return algebraic.None[inventory.Identity](), nil
	}
	if !hasOrigIdent {
		return ensureUniqueNewIdentity(editedIdent, edited.Node.ID().String(), allIdents)
	}
	if identShared && !edited.IdentityChanged {
		return algebraic.Some(origIdent), nil
	}
	nextID, syncSource, err := resolveEditedIdentityIDAndSync(edited, origNode, origHost, origIdent, editedIdent, identShared, allIdents)
	if err != nil {
		return algebraic.None[inventory.Identity](), err
	}
	nextAuth := editedIdent.Auth()
	if !edited.AuthTouched {
		nextAuth = origIdent.Auth()
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID:          nextID,
		User:        editedIdent.User(),
		Auth:        nextAuth,
		Tags:        origIdent.Tags(),
		SyncSource:  syncSource,
		Description: origIdent.Description(),
	})
	if err != nil {
		return algebraic.None[inventory.Identity](), err
	}
	return algebraic.Some(ident), nil
}

func ensureUniqueNewIdentity(
	editedIdent inventory.Identity,
	nodeID string,
	allIdents []inventory.Identity,
) (algebraic.Option[inventory.Identity], error) {
	if !identityIDTaken(allIdents, editedIdent.ID()) {
		return algebraic.Some(editedIdent), nil
	}
	forkedID, err := allocateForkedIdentityID(nodeID, allIdents)
	if err != nil {
		return algebraic.None[inventory.Identity](), err
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID:          forkedID,
		User:        editedIdent.User(),
		Auth:        editedIdent.Auth(),
		Tags:        editedIdent.Tags(),
		Description: editedIdent.Description(),
	})
	if err != nil {
		return algebraic.None[inventory.Identity](), err
	}
	return algebraic.Some(ident), nil
}

func resolveEditedIdentityIDAndSync(
	edited NodeBundle,
	origNode inventory.Node,
	origHost inventory.Host,
	origIdent inventory.Identity,
	editedIdent inventory.Identity,
	identShared bool,
	allIdents []inventory.Identity,
) (inventory.IdentityID, algebraic.Option[inventory.SyncSource], error) {
	if identShared && edited.IdentityChanged {
		forkedID, err := allocateForkedIdentityID(edited.Node.ID().String(), allIdents)
		if err != nil {
			var zeroIdentID inventory.IdentityID
			return zeroIdentID, algebraic.None[inventory.SyncSource](), err
		}
		// 分叉后的新 Identity 不复制原 SyncSource，避免后续声明式同步触发 duplicate_sync_match。
		return forkedID, algebraic.None[inventory.SyncSource](), nil
	}
	nextID := origIdent.ID()
	if !identShared {
		if syncedID, ok := inventory.DeriveSyncedIdentityID(origIdent.ID(), origNode.ID(), edited.Node.ID(), origIdent.User(), origHost.Endpoint(), editedIdent.User(), edited.Host.Endpoint()); ok && !identityIDTaken(allIdents, syncedID) {
			nextID = syncedID
		}
	}
	return nextID, origIdent.SyncSource(), nil
}

func hostKeyTakenByOther(hosts []inventory.Host, selfID, candID inventory.HostID) bool {
	cand := candID.String()
	for _, h := range hosts {
		if h.ID().Equal(selfID) {
			continue
		}
		if h.ID().String() == cand {
			return true
		}
		for _, a := range h.Aliases() {
			if a.String() == cand {
				return true
			}
		}
	}
	return false
}

func filterHostAliasesNotMatching(aliases []inventory.Alias, id inventory.HostID) []inventory.Alias {
	if len(aliases) == 0 {
		return nil
	}
	var out []inventory.Alias
	for _, a := range aliases {
		if a.String() != id.String() {
			out = append(out, a)
		}
	}
	return out
}

func identityIDTaken(idents []inventory.Identity, id inventory.IdentityID) bool {
	for _, it := range idents {
		if it.ID().Equal(id) {
			return true
		}
	}
	return false
}

func mergeEditedPrivilege(
	edited NodeBundle,
	origPriv algebraic.Option[inventory.PrivilegePolicy],
) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if !edited.PrivTouched {
		return origPriv, nil
	}
	nextPol, hasNext := edited.Node.Privilege().Get()
	origPol, hasOrig := origPriv.Get()
	if !hasNext || !hasOrig {
		return edited.Node.Privilege(), nil
	}
	if nextPol.Method().AllowsPromptPattern() && origPol.PromptPattern().IsSome() {
		pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
			Method:         nextPol.Method(),
			NonInteractive: nextPol.NonInteractive(),
			PromptPattern:  origPol.PromptPattern(),
		})
		if err != nil {
			return algebraic.None[inventory.PrivilegePolicy](), err
		}
		return algebraic.Some(pol), nil
	}
	return edited.Node.Privilege(), nil
}

// detectSharedRefs 检测目标节点的 HostRef 与直接 IdentityRef 是否被资产图中的其他实体共享；
// 除兄弟节点外，同步检查全部 Profile.IdentityRef 与 Graph.DefaultIdentity，防止编辑节点时误改共享身份（ADR-021 R-B6）。
func detectSharedRefs(g inventory.Graph, target inventory.Node) (hostShared, identShared bool) {
	for _, n := range g.Nodes() {
		if n.ID().Equal(target.ID()) {
			continue
		}
		if n.HostRef().Equal(target.HostRef()) {
			hostShared = true
			break
		}
	}
	return hostShared, detectSharedIdentityRef(g, target)
}

func detectSharedIdentityRef(g inventory.Graph, target inventory.Node) bool {
	targetIdent, hasTargetIdent := target.IdentityRef().Get()
	if !hasTargetIdent {
		return false
	}
	for _, n := range g.Nodes() {
		if n.ID().Equal(target.ID()) {
			continue
		}
		if nID, ok := n.IdentityRef().Get(); ok && nID.Equal(targetIdent) {
			return true
		}
	}
	for _, p := range g.Profiles() {
		if pID, ok := p.IdentityRef().Get(); ok && pID.Equal(targetIdent) {
			return true
		}
	}
	if defID, ok := g.DefaultIdentity().Get(); ok && defID.Equal(targetIdent) {
		return true
	}
	return false
}

func allocateForkedHostID(nodeID string, hosts []inventory.Host) (inventory.HostID, error) {
	used := make(map[string]bool, len(hosts)*2)
	for _, h := range hosts {
		used[h.ID().String()] = true
		for _, a := range h.Aliases() {
			used[a.String()] = true
		}
	}
	base := "host-" + nodeID
	cand := base
	for suffix := 2; used[cand]; suffix++ {
		cand = base + "-" + strconv.Itoa(suffix)
	}
	return inventory.ParseHostID(cand)
}

func allocateForkedIdentityID(nodeID string, idents []inventory.Identity) (inventory.IdentityID, error) {
	used := make(map[string]bool, len(idents))
	for _, id := range idents {
		used[id.ID().String()] = true
	}
	base := "id-" + nodeID
	cand := base
	for suffix := 2; used[cand]; suffix++ {
		cand = base + "-" + strconv.Itoa(suffix)
	}
	return inventory.ParseIdentityID(cand)
}

func findNodeByID(nodes []inventory.Node, id inventory.NodeID) (out inventory.Node, ok bool) {
	for _, n := range nodes {
		if n.ID().Equal(id) {
			return n, true
		}
	}
	return out, false
}

func findHostByID(hosts []inventory.Host, id inventory.HostID) (out inventory.Host, ok bool) {
	for _, h := range hosts {
		if h.ID().Equal(id) {
			return h, true
		}
	}
	return out, false
}

func findOptionalIdentityByID(idents []inventory.Identity, idOpt algebraic.Option[inventory.IdentityID]) (out inventory.Identity, ok bool) {
	id, has := idOpt.Get()
	if !has {
		return out, false
	}
	for _, it := range idents {
		if it.ID().Equal(id) {
			return it, true
		}
	}
	return out, false
}
