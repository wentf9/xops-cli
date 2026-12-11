package creddoctor_test

import (
	"context"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
	"github.com/wentf9/xops-cli/core/ports"
)

type staticVaultControlRouter struct {
	stores []string
	ctrls  map[string]ports.VaultControlPort
}

func (r *staticVaultControlRouter) ControlledStores() []string { return r.stores }
func (r *staticVaultControlRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	if c, ok := r.ctrls[store]; ok {
		return c, nil
	}
	return nil, ports.ErrNotFound
}

func hasDoctorFinding(findings []creddoctor.DoctorFinding, sev creddoctor.DoctorSeverity, code string) bool {
	for _, f := range findings {
		if f.Severity == sev && f.Code == code {
			return true
		}
	}
	return false
}

func TestInspectVaultAndSecrets_LockedWarningGatedByProbeSecrets(t *testing.T) {
	ctx := context.Background()
	assertSingleVaultLockedGating(t, ctx)
	assertRoutedVaultLockedGating(t, ctx)
	assertUninitWarnUnchanged(t, ctx)
}

func assertSingleVaultLockedGating(t *testing.T, ctx context.Context) {
	t.Helper()
	vSingle := sim.NewSimVault(sim.NewSeededRand(202612051))
	if err := vSingle.Lock(ctx); err != nil {
		t.Fatalf("vSingle.Lock: %v", err)
	}
	validRef, err := secret.ParseRef("sim-aes256gcm/pw")
	if err != nil {
		t.Fatalf("ParseRef(valid): %v", err)
	}
	unknownRef, err := secret.ParseRef("ghost-store/pw")
	if err != nil {
		t.Fatalf("ParseRef(unknown): %v", err)
	}
	refs := []inventory.SecretReference{
		{Location: inventory.SecretLocAuthPassword, OwnerID: "id-ok", Ref: validRef},
		{Location: inventory.SecretLocAuthPassword, OwnerID: "id-bad", Ref: unknownRef},
	}

	resNoProbe := creddoctor.InspectVaultAndSecrets(ctx, creddoctor.VaultSecretCheckSpec{
		Vault: vSingle, VaultControl: vSingle, AllRefs: refs, ProbeSecrets: false,
	})
	if st, ok := resNoProbe.VaultStatus.Get(); !ok || st.State() != ports.VaultStateLocked {
		t.Fatalf("ProbeSecrets=false 期望 VaultStatus=locked，实际=%v", resNoProbe.VaultStatus)
	}
	if hasDoctorFinding(resNoProbe.Findings, creddoctor.DoctorSeverityWarn, "vault_locked") {
		t.Fatalf("ProbeSecrets=false 不应发射误导性的 vault_locked 跳过告警，实际=%+v", resNoProbe.Findings)
	}
	if !hasDoctorFinding(resNoProbe.Findings, creddoctor.DoctorSeverityError, "unknown_secret_store") {
		t.Fatalf("ProbeSecrets=false 仍必须检出 unknown_secret_store，实际=%+v", resNoProbe.Findings)
	}

	resProbe := creddoctor.InspectVaultAndSecrets(ctx, creddoctor.VaultSecretCheckSpec{
		Vault: vSingle, VaultControl: vSingle, AllRefs: refs[:1], ProbeSecrets: true,
	})
	assertHasLockedSkipWarn(t, resProbe.Findings)
}

func assertHasLockedSkipWarn(t *testing.T, findings []creddoctor.DoctorFinding) {
	t.Helper()
	for _, f := range findings {
		if f.Severity == creddoctor.DoctorSeverityWarn && f.Code == "vault_locked" {
			if msg, ok := f.Localized.Get(); !ok || msg.ID() != domi18n.KeyUCDoctorVaultLockedSkip {
				t.Fatalf("vault_locked Localized 失配: %+v", f)
			}
			return
		}
	}
	t.Fatalf("ProbeSecrets=true 期望发射 vault_locked 警告，实际=%+v", findings)
}

func assertRoutedVaultLockedGating(t *testing.T, ctx context.Context) {
	t.Helper()
	vAlpha := sim.NewSimVault(sim.NewSeededRand(202612052))
	vBeta := sim.NewSimVault(sim.NewSeededRand(202612053))
	if err := vBeta.Lock(ctx); err != nil {
		t.Fatalf("vBeta.Lock: %v", err)
	}
	router := &staticVaultControlRouter{
		stores: []string{"alpha", "beta"},
		ctrls:  map[string]ports.VaultControlPort{"alpha": vAlpha, "beta": vBeta},
	}
	rNoProbe := creddoctor.InspectVaultAndSecrets(ctx, creddoctor.VaultSecretCheckSpec{
		Vault: vAlpha, VaultControlRouter: router, ProbeSecrets: false,
	})
	if rNoProbe.StoreStatuses["beta"].State() != ports.VaultStateLocked {
		t.Fatalf("多库 ProbeSecrets=false 期望 StoreStatuses[beta]=locked，实际=%+v", rNoProbe.StoreStatuses)
	}
	if hasDoctorFinding(rNoProbe.Findings, creddoctor.DoctorSeverityWarn, "vault_locked") {
		t.Fatalf("多库 ProbeSecrets=false 不应发射 vault_locked 跳过告警，实际=%+v", rNoProbe.Findings)
	}

	rProbe := creddoctor.InspectVaultAndSecrets(ctx, creddoctor.VaultSecretCheckSpec{
		Vault: vAlpha, VaultControlRouter: router, ProbeSecrets: true,
	})
	assertHasLockedSkipWarn(t, rProbe.Findings)
}

func assertUninitWarnUnchanged(t *testing.T, ctx context.Context) {
	t.Helper()
	vUninit := sim.NewUninitializedSimVault(sim.NewSeededRand(202612054))
	rUninit := creddoctor.InspectVaultAndSecrets(ctx, creddoctor.VaultSecretCheckSpec{
		Vault: vUninit, VaultControl: vUninit, ProbeSecrets: false,
	})
	if st, ok := rUninit.VaultStatus.Get(); !ok || st.State() != ports.VaultStateUninitialized ||
		!hasDoctorFinding(rUninit.Findings, creddoctor.DoctorSeverityWarn, "vault_uninitialized") {
		t.Fatalf("VaultStateUninitialized 在 ProbeSecrets=false 时仍应如实告警，实际 status=%v findings=%+v", rUninit.VaultStatus, rUninit.Findings)
	}
}
