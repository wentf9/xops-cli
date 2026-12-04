package portval

import (
	jsonv2 "encoding/json/v2"
	"testing"
)

func assertOutOfRangePortvalEnum[T interface {
	IsValid() bool
	String() string
	AppendText([]byte) ([]byte, error)
	MarshalText() ([]byte, error)
}](t *testing.T, name string, vals ...T) {
	t.Helper()
	for _, v := range vals {
		if v.IsValid() || v.String() != "invalid" {
			t.Fatalf("%s 越界值须返回 invalid: valid=%v str=%q", name, v.IsValid(), v.String())
		}
		if _, err := v.AppendText(nil); err == nil {
			t.Fatalf("%s 越界值 AppendText 必须失败关闭", name)
		}
		if _, err := v.MarshalText(); err == nil {
			t.Fatalf("%s 越界值 MarshalText 必须失败关闭", name)
		}
		if _, err := jsonv2.Marshal(v); err == nil {
			t.Fatalf("%s 越界值 jsonv2.Marshal 必须失败关闭", name)
		}
	}
}

// TestOutOfRangePortvalEnumsFailClosedWithoutPanic 验证 portval 枚举越界值严格失败关闭且零 panic。
func TestOutOfRangePortvalEnumsFailClosedWithoutPanic(t *testing.T) {
	assertOutOfRangePortvalEnum(t, "VaultUnlockMode", VaultUnlockMode(99), VaultUnlockMode(255))
	assertOutOfRangePortvalEnum(t, "PrivilegeMethod", PrivilegeMethod(99), PrivilegeMethod(255))
	assertOutOfRangePortvalEnum(t, "PrivilegeStreamMode", PrivilegeStreamMode(99), PrivilegeStreamMode(255))
	assertOutOfRangePortvalEnum(t, "PrivilegePromptMode", PrivilegePromptMode(99), PrivilegePromptMode(255))
	for _, bad := range []PrivilegePromptMode{PrivilegePromptMode(99), PrivilegePromptMode(255)} {
		if bad.IsZero() || bad.Effective() != PrivilegePromptDeny || bad.BindingString() != "deny" {
			t.Fatalf("越界 PrivilegePromptMode(%d) 须 fail-closed 为 deny: eff=%v bind=%q", bad, bad.Effective(), bad.BindingString())
		}
	}
}
