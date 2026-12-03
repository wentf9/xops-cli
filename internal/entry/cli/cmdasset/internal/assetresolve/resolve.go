package assetresolve

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ResolveCanonicalHost 将主机 ID 或别名解析为完整既有 Host 与规范 HostID；
// 当 allowNotFound 为 true（如内联 update-node 显式指定全新 --host）时，未命中返回零值 Host 并原样回退至 raw。
func ResolveCanonicalHost(ctx context.Context, runner clikit.SessionRunner, raw inventory.HostID, allowNotFound bool) (zero inventory.Host, canonID inventory.HostID, matched bool, err error) {
	if urc, ok := runner.(clikit.UnifiedResolverClient); ok {
		return resolveHostViaUnified(ctx, urc, raw, allowNotFound)
	}
	if mgr, ok := runner.(clikit.InventoryNodeManageClient); ok {
		return resolveHostViaLegacyMgr(ctx, mgr, raw, allowNotFound)
	}
	return zero, raw, false, nil
}

// ResolveCanonicalHostID 将主机 ID 或别名解析为规范 HostID；
// 当 allowNotFound 为 true（如内联 update-node 显式指定全新 --host）时，未命中原样回退至 raw。
func ResolveCanonicalHostID(ctx context.Context, runner clikit.SessionRunner, raw inventory.HostID, allowNotFound bool) (inventory.HostID, bool, error) {
	_, canonID, matched, err := ResolveCanonicalHost(ctx, runner, raw, allowNotFound)
	return canonID, matched, err
}

func resolveHostViaUnified(ctx context.Context, urc clikit.UnifiedResolverClient, raw inventory.HostID, allowNotFound bool) (zero inventory.Host, canonID inventory.HostID, matched bool, err error) {
	resolved, _, rErr := urc.ResolveAssetRef(ctx, engine.AssetKindHost, raw.String(), engine.InventoryQueryRequest{})
	if rErr != nil {
		return fallbackHostNotFound(raw, allowNotFound, rErr)
	}
	if h, valid := resolved.Host().Get(); valid && h.IsValid() {
		return h, h.ID(), true, nil
	}
	return zero, raw, false, nil
}

func resolveHostViaLegacyMgr(ctx context.Context, mgr clikit.InventoryNodeManageClient, raw inventory.HostID, allowNotFound bool) (zero inventory.Host, canonID inventory.HostID, matched bool, err error) {
	h, _, lErr := mgr.LookupHost(ctx, raw.String(), engine.InventoryQueryRequest{})
	if lErr != nil {
		return fallbackHostNotFound(raw, allowNotFound, lErr)
	}
	if h.IsValid() {
		return h, h.ID(), true, nil
	}
	return zero, raw, false, nil
}

func fallbackHostNotFound(raw inventory.HostID, allowNotFound bool, err error) (zero inventory.Host, canonID inventory.HostID, matched bool, retErr error) {
	if allowNotFound && errors.Is(err, engine.ErrNotFound) {
		return zero, raw, false, nil
	}
	return zero, raw, false, err
}

// ResolveCanonicalNode 将节点 ID 或别名解析为完整既有 Node 与规范 NodeID，供先定位目标再构造实体使用。
func ResolveCanonicalNode(ctx context.Context, runner clikit.SessionRunner, raw inventory.NodeID) (zero inventory.Node, canonID inventory.NodeID, matched bool, err error) {
	if urc, ok := runner.(clikit.UnifiedResolverClient); ok {
		resolved, _, rErr := urc.ResolveAssetRef(ctx, engine.AssetKindNode, raw.String(), engine.InventoryQueryRequest{})
		if rErr != nil {
			return zero, raw, false, rErr
		}
		if n, valid := resolved.Node().Get(); valid && n.IsValid() {
			return n, n.ID(), true, nil
		}
		return zero, raw, false, nil
	}
	mgr, ok := runner.(clikit.InventoryNodeManageClient)
	if !ok {
		return zero, raw, false, nil
	}
	n, _, lErr := mgr.LookupNode(ctx, raw.String(), engine.InventoryQueryRequest{})
	if lErr != nil {
		return zero, raw, false, lErr
	}
	if n.IsValid() {
		return n, n.ID(), true, nil
	}
	return zero, raw, false, nil
}

// FilterCanonicalAlias 当目标系经由别名解析至规范 ID 时，剔除别名列表中与规范 ID 重合的项并保留原别名；
// 若用户直接以规范 ID 更新且传入同名自引用别名，保持原样交由领域构造器按非法自引用拒绝。
func FilterCanonicalAlias(aliases []inventory.Alias, canonicalID string, resolvedFromAlias bool) []inventory.Alias {
	if !resolvedFromAlias || len(aliases) == 0 {
		return aliases
	}
	out := make([]inventory.Alias, 0, len(aliases))
	for _, a := range aliases {
		if a.String() != canonicalID {
			out = append(out, a)
		}
	}
	return out
}

// NodeHasAlias 报告托管节点是否声明了指定精确别名。
func NodeHasAlias(n inventory.Node, raw string) bool {
	return slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == raw })
}

// FindNodeByIDOrAlias 优先按规范 NodeID，其次按 Node.Aliases 在节点列表中定位目标节点。
func FindNodeByIDOrAlias(nodes []inventory.Node, target inventory.NodeID) (inventory.Node, bool) {
	for _, n := range nodes {
		if n.ID().Equal(target) {
			return n, true
		}
	}
	raw := target.String()
	for _, n := range nodes {
		if NodeHasAlias(n, raw) {
			return n, true
		}
	}
	var zero inventory.Node
	return zero, false
}

// CheckInlineSharedRefConflict 校验内联更新模式下目标 Host/Identity 是否被其他节点共享（零静默污染兄弟节点）。
func CheckInlineSharedRefConflict(
	nodes []inventory.Node,
	selfID inventory.NodeID,
	hostID inventory.HostID,
	identID algebraic.Option[inventory.IdentityID],
) error {
	wantIdent, hasIdent := identID.Get()
	for _, n := range nodes {
		if n.ID().Equal(selfID) {
			continue
		}
		if n.HostRef().Equal(hostID) {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "host"), i18n.BoundStr("id", hostID.String()))
		}
		if hasIdent {
			if nIdent, ok := n.IdentityRef().Get(); ok && nIdent.Equal(wantIdent) {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "identity"), i18n.BoundStr("id", wantIdent.String()))
			}
		}
	}
	return nil
}

// CheckInlineSharedRefConflictInGraph 在完整资产图可用时同步检查其他节点直接引用、Profile.IdentityRef 与 Graph.DefaultIdentity 共享冲突。
func CheckInlineSharedRefConflictInGraph(
	g inventory.Graph,
	selfID inventory.NodeID,
	hostID inventory.HostID,
	identID algebraic.Option[inventory.IdentityID],
) error {
	if err := CheckInlineSharedRefConflict(g.Nodes(), selfID, hostID, identID); err != nil {
		return err
	}
	wantIdent, hasIdent := identID.Get()
	if !hasIdent || !g.IsValid() {
		return nil
	}
	if defID, ok := g.DefaultIdentity().Get(); ok && defID.Equal(wantIdent) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "identity"), i18n.BoundStr("id", wantIdent.String()))
	}
	for _, p := range g.Profiles() {
		if pIdent, ok := p.IdentityRef().Get(); ok && pIdent.Equal(wantIdent) {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "identity"), i18n.BoundStr("id", wantIdent.String()))
		}
	}
	return nil
}

// HasInlineTargetOverride 报告目标输入是否携带内联 `user@` 或 `:port` 覆写（先剥离可选 managed: 前缀）。
func HasInlineTargetOverride(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(s, "managed:"); ok {
		s = rest
	}
	if strings.Contains(s, "@") {
		return true
	}
	if strings.HasPrefix(s, "[") {
		_, after, ok := strings.Cut(s, "]")
		return ok && strings.HasPrefix(after, ":") && len(after) > 1
	}
	return strings.Count(s, ":") == 1
}
