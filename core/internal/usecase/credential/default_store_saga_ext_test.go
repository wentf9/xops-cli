package credential_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestVaultSaga_FallsBackToDefaultVaultStoreWhenTargetStoreOmitted(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newCredHarness(t, inventory.EmptyGraph(), false)

	svcWithDefault, err := credential.NewService(credential.ServiceConfig{
		Gate:              h.gate,
		Vault:             h.vault,
		Store:             h.store,
		Clock:             h.clock,
		Entropy:           h.rng.Fork(),
		DefaultVaultStore: "os_keychain",
		KnownStores:       []string{"os_keychain"},
	})
	if err != nil {
		t.Fatalf("NewService(default): %v", err)
	}
	if got := svcWithDefault.DefaultVaultStore(); got != "os_keychain" {
		t.Fatalf("DefaultVaultStore() = %q, want os_keychain", got)
	}

	identID, _ := inventory.ParseIdentityID("id-default-kc")
	user, _ := option.ParseUsername("deploy")
	res, err := svcWithDefault.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		ScopeSummary: "enroll password with implicit default store",
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (g inventory.Graph, err error) {
			auth, aErr := inventory.NewAuthPassword(newRef)
			if aErr != nil {
				return g, aErr
			}
			ident, iErr := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: user, Auth: auth})
			if iErr != nil {
				return g, iErr
			}
			return inventory.NewGraph(inventory.GraphSpec{
				Identities:  append(snap.Graph().Identities(), ident),
				KnownStores: []string{"os_keychain"},
			})
		},
	}, []byte("super-secret-pass"))
	if err != nil {
		t.Fatalf("ExecuteVaultSagaFromBytes(implicit default): %v", err)
	}
	if res.NewRef().Store() != "os_keychain" {
		t.Fatalf("省略 TargetStore 时应落位 DefaultVaultStore=os_keychain，实际 ref=%s", res.NewRef())
	}

	svcNoDefault, err := credential.NewService(credential.ServiceConfig{
		Gate:    h.gate,
		Vault:   h.vault,
		Store:   h.store,
		Clock:   h.clock,
		Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(no default): %v", err)
	}
	if _, err := svcNoDefault.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, _ secret.Ref) (inventory.Graph, error) {
			return snap.Graph(), nil
		},
	}, []byte("secret")); !errors.Is(err, credential.ErrInvalidRequest) {
		t.Fatalf("无 DefaultVaultStore 且省略 TargetStore 期望 ErrInvalidRequest，实际=%v", err)
	}
}
