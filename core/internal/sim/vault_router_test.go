package sim

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestSimVaultControlRouterIsolationAndFaults 验证多库 VaultControlRouter 路由隔离、零值失败关闭与故障注入。
func TestSimVaultControlRouterIsolationAndFaults(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertSimVaultRouterZeroAndValidation(t)

	ctx := context.Background()
	vAlpha := NewSimVault(NewSeededRand(11))
	vBeta := NewSimVault(NewSeededRand(22))
	r, err := NewSimVaultControlRouter(map[string]ports.VaultControlPort{"beta": vBeta})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}
	if err := r.Register("alpha", vAlpha); err != nil {
		t.Fatalf("Register(alpha): %v", err)
	}
	if got := r.ControlledStores(); !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Fatalf("ControlledStores = %v, want [alpha beta]", got)
	}

	// 锁定 alpha 不得影响 beta 状态。
	cAlpha, err := r.ControlFor("alpha")
	if err != nil {
		t.Fatalf("ControlFor(alpha): %v", err)
	}
	if err := cAlpha.Lock(ctx); err != nil {
		t.Fatalf("Lock(alpha): %v", err)
	}
	if st, sErr := cAlpha.Status(ctx); sErr != nil || st.IsUnlocked() {
		t.Fatalf("alpha 锁定后 Status = (%v, %v)", st, sErr)
	}
	cBeta, err := r.ControlFor("beta")
	if err != nil {
		t.Fatalf("ControlFor(beta): %v", err)
	}
	if st, sErr := cBeta.Status(ctx); sErr != nil || !st.IsUnlocked() {
		t.Fatalf("beta 应保持解锁状态: (%v, %v)", st, sErr)
	}

	// 验证 "vault.control_for" 故障注入生效。
	r.Faults().InjectOnce("vault.control_for", ErrFaultInjected)
	if _, err := r.ControlFor("alpha"); !errors.Is(err, ErrFaultInjected) {
		t.Fatalf("注入故障后 ControlFor = %v, want ErrFaultInjected", err)
	}
}

func assertSimVaultRouterZeroAndValidation(t *testing.T) {
	t.Helper()
	var zeroRouter SimVaultControlRouter
	if got := zeroRouter.ControlledStores(); got != nil {
		t.Fatalf("零值路由器 ControlledStores = %v, want nil", got)
	}
	if _, err := zeroRouter.ControlFor("alpha"); !errors.Is(err, ErrSimNotInitialized) {
		t.Fatalf("零值路由器 ControlFor = %v, want ErrSimNotInitialized", err)
	}
	if err := zeroRouter.Register("alpha", NewSimVault(NewSeededRand(10))); !errors.Is(err, ErrSimNotInitialized) {
		t.Fatalf("零值路由器 Register = %v, want ErrSimNotInitialized", err)
	}
	r, err := NewSimVaultControlRouter(nil)
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter(nil): %v", err)
	}
	v := NewSimVault(NewSeededRand(12))
	for _, bad := range []string{"", " ", "bad store", "bad\nstore"} {
		if err := r.Register(bad, v); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("Register(%q) = %v, want ErrInvalidArgument", bad, err)
		}
	}
	if err := r.Register("alpha", nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Register(nil ctrl) = %v, want ErrInvalidArgument", err)
	}
}

// TestSimPrivilegeEscalatorPromptPattern 验证 su/doas 携带可选 PromptPattern 时提权仿真器正确透传并记录。
func TestSimPrivilegeEscalatorPromptPattern(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dialer := NewSimDialer(NewSimClock(DefaultBaseTime()), NewSeededRand(707))
	single, _ := tck.MustHopAndPlan(t)
	hop0, _ := single.HopAt(0)
	dig0, _ := single.HopDigestAt(0)
	conn, err := dialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = conn.Close() }()

	esc := NewSimPrivilegeEscalator()
	esc.SetRequiredPassword([]byte(tck.TestSecretTokenA))
	rootUser, err := option.ParseUsername("root")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}

	for _, tc := range []struct {
		name    string
		method  ports.PrivilegeMethod
		pattern string
	}{
		{"su", ports.PrivilegeMethodSu, `(?i)password:\s*$`},
		{"doas", ports.PrivilegeMethodDoas, `^doas .* password:`},
	} {
		req, rErr := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method:        tc.method,
			TargetUser:    algebraic.Some(rootUser),
			Command:       tck.MustCommandPlan(t, "id"),
			PromptPattern: algebraic.Some(tc.pattern),
		})
		if rErr != nil {
			t.Fatalf("NewPrivilegeRequest(%s): %v", tc.name, rErr)
		}
		var outBuf bytes.Buffer
		if err := secret.WithBytes([]byte(tck.TestSecretTokenA), func(pass *secret.SecretBox) error {
			out, eErr := esc.RunPrivileged(ctx, conn, req, pass, ports.ExecStreams{Stdout: &outBuf})
			if eErr != nil || out == nil || !out.IsValid() {
				t.Fatalf("RunPrivileged(%s) = (%v, %v)", tc.name, out, eErr)
			}
			return nil
		}); err != nil {
			t.Fatalf("WithBytes(%s): %v", tc.name, err)
		}
		gotPat, ok := esc.LastPromptPattern().Get()
		if !ok || gotPat != tc.pattern {
			t.Fatalf("%s LastPromptPattern = (%q, %v), want %q", tc.name, gotPat, ok, tc.pattern)
		}
	}
}
