package inventory

import (
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// IsBareIPLiteral 报告原始文本是否为裸 IPv4/IPv6 或点分纯数字/十六进制伪 IPv4 字面量（INV-ID1 唯一判定源）。
func IsBareIPLiteral(raw string) bool {
	return invgraph.IsBareIPLiteral(raw)
}

// DeriveNodeIDFromTemplate 检测当前 NodeID 是否精确匹配旧 (user, endpoint) 派生模板，
// 命中时生成新候选 NodeID（即使与 current 相同也返回 true，供 TUI 表单实时预览回退）；非派生语义名返回 (_, false)。
func DeriveNodeIDFromTemplate(current NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (NodeID, bool) {
	if !current.IsValid() || !oldEP.IsValid() || !newEP.IsValid() {
		return NodeID{}, false
	}
	cand, ok := invgraph.DeriveNodeIDFromTemplateRaw(
		current.String(), oldUser.String(), oldEP.Host().String(), oldEP.Port(),
		newUser.String(), newEP.Host().String(), newEP.Port(),
	)
	if !ok || !invgraph.IsValidAssetIdent(cand, true) {
		return NodeID{}, false
	}
	return NodeID{assetIDToken{cand}}, true
}

// DeriveSyncedNodeID 在当前 NodeID 精确匹配旧 (user, endpoint) 派生模板且结果变化时，生成对应新 (user, endpoint) 的合法 NodeID；
// 业务语义名（如 prod-vm39）与无位置 ID（如 node-7a3c9e1b）一律返回 (_, false) 绝不误改。
func DeriveSyncedNodeID(current NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (NodeID, bool) {
	next, ok := DeriveNodeIDFromTemplate(current, oldUser, oldEP, newUser, newEP)
	if !ok || next.Equal(current) {
		return NodeID{}, false
	}
	return next, true
}

// DeriveSyncedHostID 在独占 HostID 精确匹配旧 NodeID 或旧端点派生模板时，返回同步后的新 HostID。
func DeriveSyncedHostID(current HostID, oldNodeID, newNodeID NodeID, oldEP, newEP netaddr.Endpoint) (HostID, bool) {
	if !current.IsValid() {
		return HostID{}, false
	}
	oldH, oldP := "", uint16(0)
	if oldEP.IsValid() {
		oldH, oldP = oldEP.Host().String(), oldEP.Port()
	}
	newH, newP := "", uint16(0)
	if newEP.IsValid() {
		newH, newP = newEP.Host().String(), newEP.Port()
	}
	cand, ok := invgraph.DeriveSyncedHostIDRaw(current.String(), oldNodeID.String(), newNodeID.String(), oldH, oldP, newH, newP)
	if !ok || cand == current.String() || !invgraph.IsValidAssetIdent(cand, true) {
		return HostID{}, false
	}
	return HostID{assetIDToken{cand}}, true
}

// DeriveSyncedIdentityID 在独占 IdentityID 精确匹配旧 NodeID 或旧 (user, endpoint) 派生模板时，返回同步后的新 IdentityID。
func DeriveSyncedIdentityID(current IdentityID, oldNodeID, newNodeID NodeID, oldUser option.Username, oldEP netaddr.Endpoint, newUser option.Username, newEP netaddr.Endpoint) (IdentityID, bool) {
	if !current.IsValid() {
		return IdentityID{}, false
	}
	oldH, oldP := "", uint16(0)
	if oldEP.IsValid() {
		oldH, oldP = oldEP.Host().String(), oldEP.Port()
	}
	newH, newP := "", uint16(0)
	if newEP.IsValid() {
		newH, newP = newEP.Host().String(), newEP.Port()
	}
	cand, ok := invgraph.DeriveSyncedIdentityIDRaw(
		current.String(), oldNodeID.String(), newNodeID.String(),
		oldUser.String(), oldH, oldP, newUser.String(), newH, newP,
	)
	if !ok || cand == current.String() || !invgraph.IsValidAssetIdent(cand, true) {
		return IdentityID{}, false
	}
	return IdentityID{assetIDToken{cand}}, true
}

// DetectNodeIDEndpointMismatch 检测 NodeID 中是否包含与当前 (user, endpoint) 不符的过期 IPv4、过期端口后缀或过期用户名前缀。
func DetectNodeIDEndpointMismatch(id NodeID, user option.Username, ep netaddr.Endpoint) (string, bool) {
	if !id.IsValid() || !ep.IsValid() {
		return "", false
	}
	return invgraph.DetectNodeIDEndpointMismatchRaw(id.String(), user.String(), ep.Host().String(), ep.Port())
}
