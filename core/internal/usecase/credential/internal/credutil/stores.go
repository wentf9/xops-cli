// Package credutil 提供供 core/internal/usecase/credential 内部复用的无包级状态辅助，
// 覆盖凭据存储白名单归一化、引用去重排序、资产图 6 位置替换与权威 KnownStores 校验重建、
// VaultSaga 错误分类、配置 CAS 持久化分类、实时 Vault 存储名聚合、强类型门控请求装配、
// OpEmitter 操作事件发射以及基于 conc.RunScoped 的有界交互式口令提示；
// 本包零包级可变状态、零仓内循环依赖，仅依赖领域、端口、事件、并发原语与能力门控契约。
package credutil

import (
	"cmp"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// NormalizeKnownStores 校验并归一化凭据存储名称列表（去首尾空白、依 secret.Ref 存储段规则验真、按字典序排序去重）：
//   - raw == nil 表示未显式配置，返回 (nil, nil)；
//   - raw != nil && len(raw) == 0 表示显式配置空权威白名单，返回非 nil 空切片 ([]string{}, nil) 以保留权威语义；
//   - 空项或非法存储名严格失败关闭，返回包装 baseErr 的结构化错误。
func NormalizeKnownStores(raw []string, baseErr error) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		t := strings.TrimSpace(s)
		if t == "" {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "known_stores_entry"))
		}
		if _, err := secret.NewRef(t, "item"); err != nil {
			return nil, domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "known_stores_entry"))
		}
		out = append(out, t)
	}
	return MergeSortedUniqueStrings(out, nil), nil
}

// MergeSortedUniqueStrings 合并两个字符串切片并按字典序排序去重；合并结果为空时返回 nil。
func MergeSortedUniqueStrings(a, b []string) []string {
	out := slices.Concat(a, b)
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, cmp.Compare[string])
	return slices.Compact(out)
}

// CollectDistinctRefs 提取资产引用切片中的唯一 secret.Ref，并按规范全序排列去重。
func CollectDistinctRefs(all []inventory.SecretReference) []secret.Ref {
	if len(all) == 0 {
		return nil
	}
	out := make([]secret.Ref, 0, len(all))
	for _, sr := range all {
		out = append(out, sr.Ref)
	}
	slices.SortFunc(out, secret.Ref.Compare)
	return slices.CompactFunc(out, secret.Ref.Equal)
}

// PendingToSecretRefs 将活跃 Pending 暂存凭据列表转换为 SecretLocPending 位置的诊断引用视图。
func PendingToSecretRefs(pending []inventory.PendingSecretRef) []inventory.SecretReference {
	if len(pending) == 0 {
		return nil
	}
	out := make([]inventory.SecretReference, 0, len(pending))
	for _, p := range pending {
		out = append(out, inventory.SecretReference{Location: inventory.SecretLocPending, OwnerID: p.OwnerID, Ref: p.Ref})
	}
	return out
}

// FilterUnlockedSecretRefs 过滤掉归属于已锁定/不可探活存储的凭据引用，仅保留可探活条目。
func FilterUnlockedSecretRefs(refs []secret.Ref, lockedStores map[string]bool) []secret.Ref {
	if len(lockedStores) == 0 || len(refs) == 0 {
		return refs
	}
	out := make([]secret.Ref, 0, len(refs))
	for _, ref := range refs {
		if !lockedStores[ref.Store()] {
			out = append(out, ref)
		}
	}
	return out
}

// CanonicalizeSecretRefs 校验候选凭据引用切片有效性并按规范顺序排序去重；发现无效项时包装 invalidErr 失败关闭。
func CanonicalizeSecretRefs(raw []secret.Ref, invalidErr error) ([]secret.Ref, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := slices.Clone(raw)
	for i, r := range out {
		if !r.IsValid() {
			return nil, domi18n.EF(invalidErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Candidates"), domi18n.Int("index", i))
		}
	}
	slices.SortFunc(out, secret.Ref.Compare)
	return slices.CompactFunc(out, secret.Ref.Equal), nil
}

// SanitizeASCIICode 校验动作码为非空且不超过 64 字节的可打印 ASCII 标识符，非法时回退 fallback。
func SanitizeASCIICode(raw, fallback string) string {
	if raw == "" || len(raw) > 64 {
		return fallback
	}
	for i := range len(raw) {
		if raw[i] < 0x21 || raw[i] > 0x7E {
			return fallback
		}
	}
	return raw
}
