package inventory

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

func TestTryParseAssetIDsFailClosed(t *testing.T) {
	assertValidTryParseAssetIDs(t)
	for _, bad := range []string{"", "none", "10.0.0.1", "openssh:gw", ".bad", "bad."} {
		assertInvalidTryParseAssetID(t, bad)
	}
}

func assertValidTryParseAssetIDs(t *testing.T) {
	t.Helper()
	if hid, ok := tryParseHostID("host-01"); !ok || hid.String() != "host-01" {
		t.Fatalf("tryParseHostID 合法输入失败: hid=%q ok=%v", hid, ok)
	}
	if iid, ok := tryParseIdentityID("ident-01"); !ok || iid.String() != "ident-01" {
		t.Fatalf("tryParseIdentityID 合法输入失败: iid=%q ok=%v", iid, ok)
	}
	if nid, ok := tryParseNodeID("node-01"); !ok || nid.String() != "node-01" {
		t.Fatalf("tryParseNodeID 合法输入失败: nid=%q ok=%v", nid, ok)
	}
}

func assertInvalidTryParseAssetID(t *testing.T, bad string) {
	t.Helper()
	if h, ok := tryParseHostID(bad); ok || h.IsValid() {
		t.Fatalf("tryParseHostID(%q) 应失败关闭", bad)
	}
	if id, ok := tryParseIdentityID(bad); ok || id.IsValid() {
		t.Fatalf("tryParseIdentityID(%q) 应失败关闭", bad)
	}
	if n, ok := tryParseNodeID(bad); ok || n.IsValid() {
		t.Fatalf("tryParseNodeID(%q) 应失败关闭", bad)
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

func TestResolveNodeOrAutoPrivilegePolicy_PreservesSuNonInteractive(t *testing.T) {
	suInteractive, err := NewPrivilegePolicy(PrivilegePolicySpec{
		Method:        PrivilegePolicySu,
		PromptPattern: algebraic.Some("^Pass:"),
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(su): %v", err)
	}
	suNI, err := NewPrivilegePolicy(PrivilegePolicySpec{
		Method:         PrivilegePolicySu,
		NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(su NI): %v", err)
	}
	cliAutoNI, err := NewPrivilegePolicy(PrivilegePolicySpec{
		Method:         PrivilegePolicyAuto,
		NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(auto NI): %v", err)
	}
	cliAuto, err := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicyAuto})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(auto): %v", err)
	}

	got1, ok1 := ResolveNodeOrAutoPrivilegePolicy(algebraic.Some(cliAutoNI), true, algebraic.Some(suInteractive)).Get()
	if !ok1 || got1.Method() != PrivilegePolicySu || !got1.NonInteractive() || got1.PromptPattern().OrElse("") != "^Pass:" {
		t.Fatalf("节点 su 叠加 CLI NonInteractive 失配: ok=%v got=%+v", ok1, got1)
	}

	got2, ok2 := ResolveNodeOrAutoPrivilegePolicy(algebraic.Some(cliAuto), true, algebraic.Some(suNI)).Get()
	if !ok2 || got2.Method() != PrivilegePolicySu || !got2.NonInteractive() {
		t.Fatalf("节点 su(NI) 叠加普通 CLI --priv 必须保留 NonInteractive=true: ok=%v got=%+v", ok2, got2)
	}

	if got3 := ResolveNodeOrAutoPrivilegePolicy(algebraic.None[PrivilegePolicy](), false, algebraic.Some(suNI)); got3.IsSome() {
		t.Fatalf("useNodeDefault=false 不得隐式继承节点策略: %+v", got3)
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

func TestSecretRefLocation_IsIdentityAuthLocation(t *testing.T) {
	cases := []struct {
		loc  SecretRefLocation
		want bool
	}{
		{SecretLocInvalid, false},
		{SecretLocAuthPassword, true},
		{SecretLocPrivateKeyPassphrase, true},
		{SecretLocChallengeTOTP, true},
		{SecretLocChallengeSecret, true},
		{SecretLocNodePrivilege, false},
		{SecretLocProfilePrivilege, false},
		{SecretLocPending, false},
		{SecretRefLocation(99), false},
	}
	for _, tc := range cases {
		if got := tc.loc.IsIdentityAuthLocation(); got != tc.want {
			t.Fatalf("SecretRefLocation(%v).IsIdentityAuthLocation() = %v, want %v", tc.loc, got, tc.want)
		}
	}
}
