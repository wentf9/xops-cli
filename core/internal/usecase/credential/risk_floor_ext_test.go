package credential_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

func assertCredApprovalPromptRisk(t *testing.T, err error, approver *sim.SimApprovalPort, wantRisk security.RiskLevel, label string) {
	t.Helper()
	if !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("%s 期望 gate.ErrApprovalRejected，实际=%v", label, err)
	}
	req := approver.LastRequest()
	if !req.IsValid() {
		t.Fatalf("%s 期望审批通道收到有效 ApprovalPromptRequest", label)
	}
	if req.Envelope().Risk() != wantRisk {
		t.Fatalf("%s 期望有效风险 %s，实际=%s", label, wantRisk, req.Envelope().Risk())
	}
}

func TestCredential_DoctorFixAndWithSecret_MonotonicRiskFloorBlocksSafeDowngrade(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(202612056)
	vault := sim.NewSimVault(rng.Fork())
	ref, err := secret.ParseRef("sim-aes256gcm/api-token")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	if err := secret.WithBytes([]byte("top-secret-value"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	store, err := sim.NewSimInventoryStore(inventory.EmptyGraph())
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	sink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: g, Vault: vault, VaultControl: vault, Store: store,
		Clock: clk, Entropy: rng.Fork(), KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	denyAppr := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)

	_, err = svc.DoctorFix(ctx, credential.DoctorFixRequest{
		DryRun:  true,
		Classes: []credential.DoctorFixClass{credential.DoctorFixClassAuditReconcile},
		Risk:    algebraic.Some(security.RiskSafe),
	})
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("DoctorFix(dryRun=true)+RiskSafe 无通道期望失败关闭，实际=%v", err)
	}

	for _, dryRun := range []bool{true, false} {
		_, err = svc.DoctorFix(ctx, credential.DoctorFixRequest{
			DryRun: dryRun,
			Classes: []credential.DoctorFixClass{
				credential.DoctorFixClassAuditReconcile,
			},
			Risk:     algebraic.Some(security.RiskSafe),
			Approver: denyAppr,
		})
		label := "DoctorFix(dryRun=false)+RiskSafe"
		if dryRun {
			label = "DoctorFix(dryRun=true)+RiskSafe"
		}
		assertCredApprovalPromptRisk(t, err, denyAppr, security.RiskModerate, label)
	}

	called := false
	err = svc.WithSecret(ctx, credential.WithSecretRequest{
		Ref:      ref,
		Risk:     algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	}, func(*secret.SecretBox) error {
		called = true
		return nil
	})
	assertCredApprovalPromptRisk(t, err, denyAppr, security.RiskModerate, "WithSecret+RiskSafe")
	if called {
		t.Fatalf("WithSecret 被审批拦截时绝不可执行 SecretBox 回调")
	}

	err = svc.WithSecret(ctx, credential.WithSecretRequest{
		Ref:      ref,
		Risk:     algebraic.Some(security.RiskDangerous),
		Approver: denyAppr,
	}, func(*secret.SecretBox) error {
		called = true
		return nil
	})
	assertCredApprovalPromptRisk(t, err, denyAppr, security.RiskDangerous, "WithSecret+RiskDangerous")
	if called {
		t.Fatalf("WithSecret(RiskDangerous) 被审批拦截时绝不可执行 SecretBox 回调")
	}
}
