// Package credutil 提供凭据用例内部复用的无状态存储路由与转换辅助。
package credutil

import (
	"cmp"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
)

func NormalizeKnownStores(raw []string, baseErr error) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) == 0 {
		return []string{}, nil
	}
	trimmed := make([]string, 0, len(raw))
	for _, s := range raw {
		t := strings.TrimSpace(s)
		if t == "" {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "known_stores_entry"))
		}
		trimmed = append(trimmed, t)
	}
	norm, err := secret.NormalizeStoreNames(trimmed)
	if err != nil {
		return nil, domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "known_stores_entry"))
	}
	return norm, nil
}

func MergeSortedUniqueStrings(a, b []string) []string {
	out := slices.Concat(a, b)
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, cmp.Compare[string])
	return slices.Compact(out)
}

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

func SanitizeASCIICode(raw, fallback string) string {
	return opstream.SanitizeEventCode(raw, fallback)
}
