package assetresolve

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ResolveCanonicalHostID 将主机 ID 或别名解析为规范 HostID；
// 当 allowNotFound 为 true（如内联 update-node 显式指定全新 --host）时，未命中原样回退至 raw。
func ResolveCanonicalHostID(ctx context.Context, runner clikit.SessionRunner, raw inventory.HostID, allowNotFound bool) (inventory.HostID, bool, error) {
	if urc, ok := runner.(clikit.UnifiedResolverClient); ok {
		return resolveHostViaUnified(ctx, urc, raw, allowNotFound)
	}
	mgr, ok := runner.(clikit.InventoryNodeManageClient)
	if !ok {
		return raw, false, nil
	}
	return resolveHostViaLegacyMgr(ctx, mgr, raw, allowNotFound)
}

func resolveHostViaUnified(ctx context.Context, urc clikit.UnifiedResolverClient, raw inventory.HostID, allowNotFound bool) (inventory.HostID, bool, error) {
	resolved, _, err := urc.ResolveAssetRef(ctx, engine.AssetKindHost, raw.String(), engine.InventoryQueryRequest{})
	if err != nil {
		return fallbackHostNotFound(raw, allowNotFound, err)
	}
	if h, valid := resolved.Host().Get(); valid && h.IsValid() {
		return h.ID(), true, nil
	}
	return raw, false, nil
}

func resolveHostViaLegacyMgr(ctx context.Context, mgr clikit.InventoryNodeManageClient, raw inventory.HostID, allowNotFound bool) (inventory.HostID, bool, error) {
	h, _, err := mgr.LookupHost(ctx, raw.String(), engine.InventoryQueryRequest{})
	if err != nil {
		return fallbackHostNotFound(raw, allowNotFound, err)
	}
	if h.IsValid() {
		return h.ID(), true, nil
	}
	return raw, false, nil
}

func fallbackHostNotFound(raw inventory.HostID, allowNotFound bool, err error) (inventory.HostID, bool, error) {
	if allowNotFound && errors.Is(err, engine.ErrNotFound) {
		return raw, false, nil
	}
	return raw, false, err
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
func CheckInlineSharedRefConflict(nodes []inventory.Node, selfID inventory.NodeID, hostID inventory.HostID, identID inventory.IdentityID) error {
	for _, n := range nodes {
		if n.ID().Equal(selfID) {
			continue
		}
		if n.HostRef().Equal(hostID) {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "host"), i18n.BoundStr("id", hostID.String()))
		}
		if n.IdentityRef().Equal(identID) {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsUpdateSharedRefConflict, i18n.Str("kind", "identity"), i18n.BoundStr("id", identID.String()))
		}
	}
	return nil
}

// HasInlineTargetOverride 报告目标输入是否携带内联 `user@` 或 `:port` 覆写（先剥离可选 managed:/openssh: 前缀）。
func HasInlineTargetOverride(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(s, "managed:"); ok {
		s = rest
	} else if rest, ok := strings.CutPrefix(s, "openssh:"); ok {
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
