package tuiform

import (
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

// MergeEditedNodeBundle 在编辑已有托管节点时，将表单修改无损归并到实时资产图中的既有 Host / Identity / Node 实体上：
//   - 保留未编辑的 Host.{Aliases,Tags,Description}、Identity.{Tags,Description} 与完整 AuthMethod
//     （含 AuthPrivateKey.Passphrase INV-F1、CertPaths、KeyPaths[1:]、AuthKeyboardInteractive TOTP/Challenge 规则、
//     AuthComposite 及 AuthAgent.AgentSpec）；
//   - 保留未编辑的 Node.{Proxy,Execution,Options,PrivilegePasswordRef,Privilege.PromptPattern}；
//   - 共享实体隔离：若其他节点同样引用了当前 HostID 或 IdentityID 且对应字段被修改，自动分叉为节点专属新 ID，
//     严禁静默污染兄弟节点。
func MergeEditedNodeBundle(edited NodeBundle, g inventory.Graph) (NodeBundle, error) {
	if !edited.IsEdit || !g.IsValid() {
		return edited, nil
	}
	origNode, ok := findNodeByID(g.Nodes(), edited.Node.ID())
	if !ok {
		return edited, nil
	}
	origHost, hasOrigHost := findHostByID(g.Hosts(), origNode.HostRef())
	origIdent, hasOrigIdent := findIdentityByID(g.Identities(), origNode.IdentityRef())

	hostShared, identShared := detectSharedRefs(g.Nodes(), origNode)
	mergedHost, err := mergeEditedHost(edited, origNode, origHost, hasOrigHost, hostShared, g.Hosts())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedIdent, err := mergeEditedIdentity(edited, origNode, origIdent, hasOrigIdent, identShared, g.Identities())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedPriv, err := mergeEditedPrivilege(edited, origNode.Privilege())
	if err != nil {
		return NodeBundle{}, err
	}
	mergedNode, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   origNode.ID(),
		HostRef:              mergedHost.ID(),
		IdentityRef:          mergedIdent.ID(),
		Aliases:              edited.Node.Aliases(),
		Tags:                 edited.Node.Tags(),
		Proxy:                origNode.Proxy(),
		Execution:            origNode.Execution(),
		Options:              origNode.Options(),
		Privilege:            mergedPriv,
		PrivilegePasswordRef: origNode.PrivilegePasswordRef(),
		Origin:               origNode.Origin(),
		Description:          edited.Node.Description(),
	})
	if err != nil {
		return NodeBundle{}, err
	}
	return NodeBundle{
		Host:            mergedHost,
		Identity:        mergedIdent,
		Node:            mergedNode,
		IsEdit:          true,
		AuthTouched:     edited.AuthTouched,
		PrivTouched:     edited.PrivTouched,
		HostChanged:     edited.HostChanged,
		IdentityChanged: edited.IdentityChanged,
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
	if hostShared && edited.HostChanged {
		var zeroHost inventory.Host
		forkedID, err := allocateForkedHostID(origNode.ID().String(), allHosts)
		if err != nil {
			return zeroHost, err
		}
		nextID = forkedID
		// 分叉后的新 Host 不复制原 Host.Aliases，防止在 NewGraph 中触发 ErrDuplicateAssetID。
		aliases = nil
	}
	return inventory.NewHost(inventory.HostSpec{
		ID:          nextID,
		Endpoint:    edited.Host.Endpoint(),
		Aliases:     aliases,
		Tags:        origHost.Tags(),
		Description: origHost.Description(),
	})
}

func mergeEditedIdentity(
	edited NodeBundle,
	origNode inventory.Node,
	origIdent inventory.Identity,
	hasOrigIdent, identShared bool,
	allIdents []inventory.Identity,
) (inventory.Identity, error) {
	if !hasOrigIdent {
		return edited.Identity, nil
	}
	if identShared && !edited.IdentityChanged {
		return origIdent, nil
	}
	nextID := origIdent.ID()
	if identShared && edited.IdentityChanged {
		var zeroIdent inventory.Identity
		forkedID, err := allocateForkedIdentityID(origNode.ID().String(), allIdents)
		if err != nil {
			return zeroIdent, err
		}
		nextID = forkedID
	}
	nextAuth := edited.Identity.Auth()
	if !edited.AuthTouched {
		nextAuth = origIdent.Auth()
	}
	return inventory.NewIdentity(inventory.IdentitySpec{
		ID:          nextID,
		User:        edited.Identity.User(),
		Auth:        nextAuth,
		Tags:        origIdent.Tags(),
		Description: origIdent.Description(),
	})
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

func detectSharedRefs(nodes []inventory.Node, target inventory.Node) (hostShared, identShared bool) {
	for _, n := range nodes {
		if n.ID().Equal(target.ID()) {
			continue
		}
		if n.HostRef().Equal(target.HostRef()) {
			hostShared = true
		}
		if n.IdentityRef().Equal(target.IdentityRef()) {
			identShared = true
		}
	}
	return hostShared, identShared
}

func allocateForkedHostID(nodeID string, hosts []inventory.Host) (inventory.HostID, error) {
	used := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		used[h.ID().String()] = true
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

func findIdentityByID(idents []inventory.Identity, id inventory.IdentityID) (out inventory.Identity, ok bool) {
	for _, it := range idents {
		if it.ID().Equal(id) {
			return it, true
		}
	}
	return out, false
}
