package assetfmt

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

// ResolveCLIRenameOldID 在 CLI `hosts rename-node <old-id-or-alias> <new-id>` 中将节点别名解析为规范旧 NodeID。
func ResolveCLIRenameOldID(ctx context.Context, mgr clikit.InventoryNodeManageClient, rawOld inventory.NodeID) (inventory.NodeID, error) {
	existing, _, err := mgr.LookupNode(ctx, rawOld.String(), engine.InventoryQueryRequest{})
	if err != nil {
		return rawOld, err
	}
	return existing.ID(), nil
}

// ResolveVaultTargetNodeID 在 CLI `vault set-node-privilege --node <id-or-alias>` 中将节点别名解析为规范 NodeID，
// 供 VaultSagaRequest.NodeID 绑定以完整触发节点级 guardrail.node_overrides。
func ResolveVaultTargetNodeID(ctx context.Context, runner clikit.SessionRunner, raw inventory.NodeID) (inventory.NodeID, error) {
	mgr, ok := runner.(clikit.InventoryNodeManageClient)
	if !ok {
		return raw, nil
	}
	existing, _, err := mgr.LookupNode(ctx, raw.String(), engine.InventoryQueryRequest{})
	if err != nil {
		return raw, err
	}
	return existing.ID(), nil
}

// IsPersistedManagedOrigin 报告来源类别是否为持久化存储于 config.yaml 的受管节点（统一委托 option.OriginKind.IsPersistedInventory）。
func IsPersistedManagedOrigin(kind option.OriginKind) bool {
	return kind.IsPersistedInventory()
}

// ProbeSaveScopeMatches 在 `hosts probe --save` 写回受管节点前校验 INV-E2 作用域不变量：
// 若 CLI `-o HostName` / `-p` / `-l` / `-J` / `-o ProxyJump` / `-o ProxyCommand` / `-o Canonicalize*`
// 重定向探测路径或偏离持久化 Host/Identity 的端点/用户，严格失败关闭阻断覆写原托管节点元数据。
func ProbeSaveScopeMatches(resolved engine.ResolvedTarget, host inventory.Host, ident inventory.Identity, cliOpts option.OptionLayer) bool {
	if !resolved.IsValid() || !host.IsValid() || !ident.IsValid() {
		return false
	}
	if hasCLIProxyOverride(cliOpts.Proxy()) {
		return false
	}
	pol := resolved.Policy()
	if pol.Endpoint().Port() != host.Endpoint().Port() {
		return false
	}
	effUser, hasUser := pol.User().Get()
	if !hasUser || !effUser.Equal(ident.User()) {
		return false
	}
	if pol.Endpoint().Host().Equal(host.Endpoint().Host()) {
		return true
	}
	if resolved.OriginKind() != option.OriginOpenSSHDerived {
		return false
	}
	return cliOpts.HostName().IsNone() &&
		cliOpts.CanonicalizeHostname().IsNone() &&
		cliOpts.CanonicalDomains().IsUnset() &&
		cliOpts.CanonicalizeMaxDots().IsNone() &&
		cliOpts.CanonicalizePermittedCNAMEs().IsUnset()
}

func hasCLIProxyOverride(route option.ProxyRoute) bool {
	if route == nil {
		return false
	}
	_, isUnset := route.(*option.ProxyUnset)
	return !isUnset
}
