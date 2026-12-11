package ports_test

import (
	"context"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubVerifiedConnHook struct {
	called bool
	meta   ports.VerifiedConnectionMeta
	hadBox bool
}

//xops:syncclosure
//xops:borrowed
func (h *stubVerifiedConnHook) OnVerifiedConnection(
	_ context.Context,
	meta ports.VerifiedConnectionMeta,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	h.called = true
	h.meta = meta
	h.hadBox = box != nil && box.IsValid()
	return nil
}

func TestVerifiedAuthKind_SemanticsAndFailClosed(t *testing.T) {
	cases := []struct {
		kind      ports.VerifiedAuthKind
		wantStr   string
		wantZero  bool
		wantSec   bool
		wantValid bool
	}{
		{ports.VerifiedAuthNone, "none", true, false, true},
		{ports.VerifiedAuthPassword, "password", false, true, true},
		{ports.VerifiedAuthKeyPassphrase, "key_passphrase", false, true, true},
		{ports.VerifiedAuthKeyboardInteractive, "keyboard_interactive", false, true, true},
	}
	for _, tc := range cases {
		if tc.kind.String() != tc.wantStr || tc.kind.IsZero() != tc.wantZero || tc.kind.HasSecret() != tc.wantSec || tc.kind.IsValid() != tc.wantValid {
			t.Fatalf("VerifiedAuthKind(%v) 失配: str=%q zero=%v sec=%v valid=%v", tc.kind, tc.kind.String(), tc.kind.IsZero(), tc.kind.HasSecret(), tc.kind.IsValid())
		}
	}

	var hook ports.VerifiedConnectionHook = &stubVerifiedConnHook{}
	if err := secret.WithBytes([]byte("pw"), func(box *secret.SecretBox) error {
		return hook.OnVerifiedConnection(context.Background(), ports.VerifiedConnectionMeta{
			NodeID:   "n1",
			AuthKind: ports.VerifiedAuthPassword,
		}, box)
	}); err != nil {
		t.Fatalf("OnVerifiedConnection: %v", err)
	}
	st := hook.(*stubVerifiedConnHook)
	if !st.called || !st.hadBox || st.meta.AuthKind != ports.VerifiedAuthPassword {
		t.Fatalf("VerifiedConnectionHook 回调失配: %+v", st)
	}
}
