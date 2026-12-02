package credutil

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// RebuildGraphWithKnownStores 以指定的 knownStores 重建已校验资产图，完整保留全部 Hosts、Identities、
// Profiles、DefaultIdentity、Nodes（含各实体 SyncSource）与原图合法跳板深度
// （避免自定义 MaxJumpDepth > DefaultMaxJumpDepth 的合法图被误拒）。
func RebuildGraphWithKnownStores(g inventory.Graph, knownStores []string) (z inventory.Graph, err error) {
	if !g.IsValid() {
		return z, inventory.ErrInvalidGraph
	}
	nodes := g.Nodes()
	profiles := g.Profiles()
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      g.Identities(),
		Profiles:        profiles,
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     knownStores,
		MaxJumpDepth:    effectiveRebuildMaxJumpDepth(nodes, profiles),
	})
}

// RebuildGraphWithIdentities 以替换后的身份列表与权威 knownStores 重建已校验资产图，
// 完整保留全部 Hosts、Profiles、DefaultIdentity、Nodes（含各实体 SyncSource）与合法最大跳板深度。
func RebuildGraphWithIdentities(g inventory.Graph, idents []inventory.Identity, knownStores []string) (z inventory.Graph, err error) {
	if !g.IsValid() {
		return z, inventory.ErrInvalidGraph
	}
	nodes := g.Nodes()
	profiles := g.Profiles()
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      idents,
		Profiles:        profiles,
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     knownStores,
		MaxJumpDepth:    effectiveRebuildMaxJumpDepth(nodes, profiles),
	})
}

// EnforceGraphKnownStores 对 VaultSaga 产出的下一版资产图强制执行权威 KnownStores 校验与归一化：
//  1. 无效图直接 fail-closed 返回 inventory.ErrInvalidGraph；
//  2. 调用 g.ValidateSecretStores(knownStores) 校验全部 6 位置引用（空 knownStores 下含任一凭据引用必返 ErrUnknownSecretStore）；
//  3. 若 g.KnownStores() 与权威 knownStores 不一致，以权威 knownStores 重建图，防止抹空白名单或残留已下线存储。
func EnforceGraphKnownStores(g inventory.Graph, knownStores []string) (z inventory.Graph, err error) {
	if !g.IsValid() {
		return z, inventory.ErrInvalidGraph
	}
	if err := g.ValidateSecretStores(knownStores); err != nil {
		return z, err
	}
	if !slices.Equal(g.KnownStores(), knownStores) {
		return RebuildGraphWithKnownStores(g, knownStores)
	}
	return g, nil
}

// PrepareMutateSnapshot 在调用 VaultSagaRequest.MutateGraph 前将权威 knownStores 同步注入快照视图：
//   - 若快照现有凭据引用全部落于 knownStores，直接以权威 knownStores 重建快照供 MutateGraph 读取（避免沿用陈旧 snap.Graph().KnownStores() 误拒混合多库新仓）；
//   - 若快照中尚残留已下线旧存储引用（如轮换迁离场景），回退为「历史 KnownStores ∪ 权威 knownStores」以便 MutateGraph 替换旧引用，
//     最终仍由提交前的 EnforceGraphKnownStores 严格收口校验。
func PrepareMutateSnapshot(snap ports.InventorySnapshot, knownStores []string) ports.InventorySnapshot {
	if !snap.IsValid() {
		return snap
	}
	g := snap.Graph()
	if slices.Equal(g.KnownStores(), knownStores) {
		return snap
	}
	if rebuilt, err := RebuildGraphWithKnownStores(g, knownStores); err == nil {
		if nextSnap, sErr := ports.NewInventorySnapshot(snap.Revision(), rebuilt); sErr == nil {
			return nextSnap
		}
	}
	if len(g.KnownStores()) > 0 {
		merged := MergeSortedUniqueStrings(g.KnownStores(), knownStores)
		if rebuilt, err := RebuildGraphWithKnownStores(g, merged); err == nil {
			if nextSnap, sErr := ports.NewInventorySnapshot(snap.Revision(), rebuilt); sErr == nil {
				return nextSnap
			}
		}
	}
	return snap
}

// ReplaceSecretRefInGraph 以纯函数方式将资产图全部 6 位置（含 Profile.PrivilegePasswordRef）中等于 oldRef 的凭据引用替换为 newRef，
// 完整保留私钥指纹绑定、AuthComposite 嵌套结构、Profiles、DefaultIdentity、各实体 SyncSource 与原图合法跳板深度，返回新图与替换计数。
func ReplaceSecretRefInGraph(g inventory.Graph, oldRef, newRef secret.Ref, invalidErr error) (z inventory.Graph, count int, err error) {
	if !g.IsValid() || !oldRef.IsValid() || !newRef.IsValid() || oldRef.Equal(newRef) {
		return z, 0, domi18n.EF(invalidErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "graph/oldRef/newRef"))
	}
	nextIdents, identCount, err := replaceSecretInIdentities(g.Identities(), oldRef, newRef)
	if err != nil {
		return z, 0, err
	}
	nextProfiles, profCount, err := replaceSecretInProfiles(g.Profiles(), oldRef, newRef)
	if err != nil {
		return z, 0, err
	}
	nextNodes, nodeCount, err := replaceSecretInNodes(g.Nodes(), oldRef, newRef)
	if err != nil {
		return z, 0, err
	}
	knownStores := g.KnownStores()
	if len(knownStores) > 0 && !slices.Contains(knownStores, newRef.Store()) {
		return z, 0, domi18n.EF(inventory.ErrUnknownSecretStore, domi18n.KeyUCCredStoreUnknown, domi18n.BoundStr("store", newRef.Store()))
	}
	nextGraph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      nextIdents,
		Profiles:        nextProfiles,
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nextNodes,
		KnownStores:     knownStores,
		MaxJumpDepth:    effectiveRebuildMaxJumpDepth(nextNodes, nextProfiles),
	})
	if err != nil {
		return z, 0, err
	}
	return nextGraph, identCount + profCount + nodeCount, nil
}

func effectiveRebuildMaxJumpDepth(nodes []inventory.Node, profiles []inventory.Profile) int {
	return max(inventory.DefaultMaxJumpDepth, len(nodes)+len(profiles))
}

func replaceSecretInIdentities(idents []inventory.Identity, oldRef, newRef secret.Ref) ([]inventory.Identity, int, error) {
	out := make([]inventory.Identity, len(idents))
	replaced := 0
	for i, id := range idents {
		nextAuth, n, err := replaceSecretInAuth(id.Auth(), oldRef, newRef)
		if err != nil {
			return nil, 0, err
		}
		if n == 0 {
			out[i] = id
			continue
		}
		updated, err := inventory.NewIdentity(inventory.IdentitySpec{
			ID: id.ID(), User: id.User(), Auth: nextAuth, Description: id.Description(),
			Tags: id.Tags(), SyncSource: id.SyncSource(),
		})
		if err != nil {
			return nil, 0, err
		}
		out[i] = updated
		replaced += n
	}
	return out, replaced, nil
}

func replaceSecretInAuth(auth inventory.AuthMethod, oldRef, newRef secret.Ref) (inventory.AuthMethod, int, error) {
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		ref, ok := v.PasswordRef().Get()
		if !ok || !ref.Equal(oldRef) {
			return v, 0, nil
		}
		next, err := inventory.NewAuthPassword(newRef)
		return next, 1, err
	case *inventory.AuthPrivateKey:
		return replaceSecretInPrivateKey(v, oldRef, newRef)
	case *inventory.AuthAgent:
		return v, 0, nil
	case *inventory.AuthKeyboardInteractive:
		return replaceSecretInKI(v, oldRef, newRef)
	case *inventory.AuthComposite:
		return replaceSecretInComposite(v, oldRef, newRef)
	default:
		return nil, 0, inventory.ErrInvalidAuthMethod
	}
}

func replaceSecretInPrivateKey(v *inventory.AuthPrivateKey, oldRef, newRef secret.Ref) (inventory.AuthMethod, int, error) {
	pb, ok := v.Passphrase().Get()
	if !ok || !pb.PassphraseRef().Equal(oldRef) {
		return v, 0, nil
	}
	nextBind, err := inventory.NewKeyPassphraseBinding(newRef, pb.KeyFingerprint())
	if err != nil {
		return nil, 0, err
	}
	next, err := inventory.NewAuthPrivateKey(v.KeyPaths(), algebraic.Some(nextBind), v.CertPaths())
	return next, 1, err
}

func replaceSecretInKI(v *inventory.AuthKeyboardInteractive, oldRef, newRef secret.Ref) (inventory.AuthMethod, int, error) {
	rules := v.Rules()
	nextRules := make([]inventory.ChallengeRule, len(rules))
	replaced := 0
	for i, r := range rules {
		nr, n, err := replaceSecretInRule(r, oldRef, newRef)
		if err != nil {
			return nil, 0, err
		}
		nextRules[i] = nr
		replaced += n
	}
	if replaced == 0 {
		return v, 0, nil
	}
	ne, err := algebraic.NonEmptyFromSlice(nextRules)
	if err != nil {
		return nil, 0, err
	}
	next, err := inventory.NewAuthKeyboardInteractive(ne)
	return next, replaced, err
}

func replaceSecretInRule(r inventory.ChallengeRule, oldRef, newRef secret.Ref) (inventory.ChallengeRule, int, error) {
	meta := inventory.ChallengeRuleMeta{
		Name: r.Name(), PromptPattern: r.PromptPattern(), InstructionPattern: r.InstructionPattern(),
	}
	switch v := r.(type) {
	case *inventory.RuleTOTP:
		if !v.TOTPSecretRef().Equal(oldRef) {
			return v, 0, nil
		}
		next, err := inventory.NewRuleTOTP(meta, newRef)
		return next, 1, err
	case *inventory.RuleSecretRef:
		if !v.SecretRef().Equal(oldRef) {
			return v, 0, nil
		}
		next, err := inventory.NewRuleSecretRef(meta, newRef)
		return next, 1, err
	case *inventory.RuleCommand, *inventory.RuleLoginPassword:
		return v, 0, nil
	default:
		return nil, 0, inventory.ErrInvalidChallengeRule
	}
}

func replaceSecretInComposite(v *inventory.AuthComposite, oldRef, newRef secret.Ref) (inventory.AuthMethod, int, error) {
	subs := v.Methods()
	nextSubs := make([]inventory.AuthMethod, len(subs))
	replaced := 0
	for i, sub := range subs {
		ns, n, err := replaceSecretInAuth(sub, oldRef, newRef)
		if err != nil {
			return nil, 0, err
		}
		nextSubs[i] = ns
		replaced += n
	}
	if replaced == 0 {
		return v, 0, nil
	}
	ne, err := algebraic.NonEmptyFromSlice(nextSubs)
	if err != nil {
		return nil, 0, err
	}
	next, err := inventory.NewAuthComposite(ne)
	return next, replaced, err
}

func replaceSecretInProfiles(profiles []inventory.Profile, oldRef, newRef secret.Ref) ([]inventory.Profile, int, error) {
	out := make([]inventory.Profile, len(profiles))
	replaced := 0
	for i, p := range profiles {
		ref, ok := p.PrivilegePasswordRef().Get()
		if !ok || !ref.Equal(oldRef) {
			out[i] = p
			continue
		}
		updated, err := inventory.NewProfile(inventory.ProfileSpec{
			ID: p.ID(), IdentityRef: p.IdentityRef(), Proxy: p.Proxy(), Options: p.Options(),
			Execution: p.Execution(), Privilege: p.Privilege(), PrivilegePasswordRef: algebraic.Some(newRef),
			Tags: p.Tags(), Description: p.Description(),
		})
		if err != nil {
			return nil, 0, err
		}
		out[i] = updated
		replaced++
	}
	return out, replaced, nil
}

func replaceSecretInNodes(nodes []inventory.Node, oldRef, newRef secret.Ref) ([]inventory.Node, int, error) {
	out := make([]inventory.Node, len(nodes))
	replaced := 0
	for i, n := range nodes {
		ref, ok := n.PrivilegePasswordRef().Get()
		if !ok || !ref.Equal(oldRef) {
			out[i] = n
			continue
		}
		updated, err := inventory.NewNode(inventory.NodeSpec{
			ID: n.ID(), HostRef: n.HostRef(), IdentityRef: n.IdentityRef(), Profiles: n.Profiles(),
			Aliases: n.Aliases(), Tags: n.Tags(), Proxy: n.Proxy(), Execution: n.Execution(),
			Options: n.Options(), Privilege: n.Privilege(), PrivilegePasswordRef: algebraic.Some(newRef),
			Origin: n.Origin(), SyncSource: n.SyncSource(), Description: n.Description(),
		})
		if err != nil {
			return nil, 0, err
		}
		out[i] = updated
		replaced++
	}
	return out, replaced, nil
}
