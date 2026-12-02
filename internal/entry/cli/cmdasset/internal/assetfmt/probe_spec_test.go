package assetfmt

import (
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

// TestProbeSpecFromSelectionItem_PreservesInlineOverrides 验证 `hosts probe` 从统一选择器构造目标规格时：
//   - 持久化受管/派生节点若 RawInput 携带内联 `user@` 或 `:port` 覆盖（如 `root@web-1`、`web-1:2222`、`managed:root@web-1`），
//     保留 RawInput 以确保探测真实目标并触发 INV-E2 `--save` 越界写回守卫；
//   - 纯节点 ID、别名或裸 IPv6（无内联覆盖）归约为规范 NodeID；
//   - 非持久化目标优先保留 RawInput，其次 NodeLabel。
func TestProbeSpecFromSelectionItem_PreservesInlineOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)

	nid, err := inventory.ParseNodeID("web-1")
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}
	cases := []struct {
		name   string
		origin option.OriginKind
		raw    string
		label  string
		want   string
	}{
		{"managed_inline_user", option.OriginManaged, "root@web-1", "web-1", "root@web-1"},
		{"managed_ns_inline_user", option.OriginManaged, "managed:root@web-1", "web-1", "managed:root@web-1"},
		{"managed_inline_port", option.OriginManaged, "web-1:2222", "web-1", "web-1:2222"},
		{"managed_ns_inline_port", option.OriginManaged, "managed:web-1:2222", "web-1", "managed:web-1:2222"},
		{"managed_ipv6_port", option.OriginManaged, "[::1]:2222", "web-1", "[::1]:2222"},
		{"derived_inline_user", option.OriginOpenSSHDerived, "root@web-alias", "web-1", "root@web-alias"},
		{"managed_plain_id", option.OriginManaged, "web-1", "web-1", "web-1"},
		{"managed_plain_alias", option.OriginManaged, "web-alias", "web-1", "web-1"},
		{"managed_plain_ns", option.OriginManaged, "managed:web-alias", "web-1", "web-1"},
		{"managed_bare_ipv6", option.OriginManaged, "fe80::1", "web-1", "web-1"},
		{"managed_empty_raw", option.OriginManaged, "", "web-1", "web-1"},
		{"adhoc_raw", option.OriginAdHoc, "ops@10.0.0.9:2222", "10.0.0.9", "ops@10.0.0.9:2222"},
		{"openssh_virtual_label", option.OriginOpenSSHVirtual, "", "prod-bastion", "prod-bastion"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var item engine.SelectionItem
			item.NodeID = nid
			item.Summary.OriginKind = tc.origin
			item.Summary.RawInput = tc.raw
			item.Summary.NodeLabel = tc.label
			if got := probeSpecFromSelectionItem(item); got != tc.want {
				t.Fatalf("probeSpecFromSelectionItem(%+v)=%q, want %q", tc, got, tc.want)
			}
		})
	}
}
