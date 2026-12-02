package invval

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
)

func TestTryParseAssetIDsFailClosed(t *testing.T) {
	assertValidTryParseAssetIDs(t)
	for _, bad := range []string{"", "none", "10.0.0.1", "openssh:gw", ".bad", "bad."} {
		assertInvalidTryParseAssetID(t, bad)
	}
}

func assertValidTryParseAssetIDs(t *testing.T) {
	t.Helper()
	if hid, ok := TryParseHostID("host-01"); !ok || hid.String() != "host-01" {
		t.Fatalf("TryParseHostID 合法输入失败: hid=%q ok=%v", hid, ok)
	}
	if iid, ok := TryParseIdentityID("ident-01"); !ok || iid.String() != "ident-01" {
		t.Fatalf("TryParseIdentityID 合法输入失败: iid=%q ok=%v", iid, ok)
	}
	if nid, ok := TryParseNodeID("node-01"); !ok || nid.String() != "node-01" {
		t.Fatalf("TryParseNodeID 合法输入失败: nid=%q ok=%v", nid, ok)
	}
}

func assertInvalidTryParseAssetID(t *testing.T, bad string) {
	t.Helper()
	if h, ok := TryParseHostID(bad); ok || h.IsValid() {
		t.Fatalf("TryParseHostID(%q) 应失败关闭", bad)
	}
	if id, ok := TryParseIdentityID(bad); ok || id.IsValid() {
		t.Fatalf("TryParseIdentityID(%q) 应失败关闭", bad)
	}
	if n, ok := TryParseNodeID(bad); ok || n.IsValid() {
		t.Fatalf("TryParseNodeID(%q) 应失败关闭", bad)
	}
}

func TestPrivilegePolicyOutOfRangeEnumFailClosed(t *testing.T) {
	badKind := PrivilegePolicyKind(99)
	if badKind.IsValid() || badKind.AllowsPromptPattern() || badKind.String() != "invalid" {
		t.Fatalf("越界 PrivilegePolicyKind(99) 必须失败关闭: valid=%v str=%q", badKind.IsValid(), badKind.String())
	}
	if _, err := NewPrivilegePolicy(PrivilegePolicySpec{Method: badKind}); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("越界 PrivilegePolicyKind 期望 ErrInvalidNode，实际=%v", err)
	}
	pol, err := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicySudo, NonInteractive: true})
	if err != nil || !pol.IsValid() {
		t.Fatalf("NewPrivilegePolicy(sudo) 失败: %v", err)
	}
	var buf bytes.Buffer
	if err := pol.WriteCanonical(&buf); err != nil || buf.Len() == 0 {
		t.Fatalf("WriteCanonical 失败: err=%v len=%d", err, buf.Len())
	}
}

func TestImportActionAndWarningCodecs(t *testing.T) {
	for _, raw := range []string{"add", "unchanged", "conflict"} {
		k, err := ParseImportActionKind(raw)
		if err != nil || !k.IsValid() || k.String() != raw {
			t.Fatalf("ParseImportActionKind(%q) 失败: k=%v err=%v", raw, k, err)
		}
		txt, err := k.MarshalText()
		var rt ImportActionKind
		if err != nil || rt.UnmarshalText(txt) != nil || rt != k {
			t.Fatalf("ImportActionKind(%q) 文本往返失败", raw)
		}
	}
	if _, err := ParseImportActionKind("unknown"); !errors.Is(err, ErrInvalidImportBundle) {
		t.Fatalf("非法 ImportActionKind 期望 ErrInvalidImportBundle，实际=%v", err)
	}
	w, err := NewImportWarning("warn_code", "web-1", "single line warning")
	if err != nil || !w.IsValid() {
		t.Fatalf("NewImportWarning 失败: %v", err)
	}
	raw, err := jsonv2.Marshal(w, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal ImportWarning 失败: %v", err)
	}
	var rt ImportWarning
	if err := jsonv2.Unmarshal(raw, &rt); err != nil || !rt.Equal(w) {
		t.Fatalf("ImportWarning JSON 往返失败: err=%v", err)
	}
	rep := ImportReport{ConflictCount: 1}
	if !rep.HasConflicts() {
		t.Fatal("HasConflicts 应为 true")
	}
}
