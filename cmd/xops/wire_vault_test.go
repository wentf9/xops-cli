package main

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault"
)

type stubSecretVault struct{}

func (stubSecretVault) WithSecret(context.Context, secret.Ref, func(*secret.SecretBox) error) error {
	return ports.ErrNotFound
}
func (stubSecretVault) PutAndVerify(context.Context, secret.Ref, *secret.SecretBox) error { return nil }
func (stubSecretVault) Delete(context.Context, secret.Ref) error                          { return nil }

type vaultWireStubControl struct {
	name string
}

func (vaultWireStubControl) Init(context.Context, *secret.SecretBox) error   { return nil }
func (vaultWireStubControl) Unlock(context.Context, *secret.SecretBox) error { return nil }
func (vaultWireStubControl) Lock(context.Context) error                      { return nil }
func (vaultWireStubControl) Status(context.Context) (ports.VaultStatus, error) {
	return algebraic.Zero[ports.VaultStatus](), nil
}

func TestSelectConfiguredVaultDefaults_ReturnsNonNilControl(t *testing.T) {
	ctx := context.Background()
	offCtrl := vaultWireStubControl{name: defaultOfflineStoreName}
	kcCtrl := vaultWireStubControl{name: defaultOSKeychainStoreName}

	stores := map[string]vault.RouterStoreEntry{
		defaultOSKeychainStoreName: {Vault: stubSecretVault{}},
		defaultOfflineStoreName:    {Vault: stubSecretVault{}},
	}
	controls := map[string]ports.VaultControlPort{
		defaultOfflineStoreName: offCtrl,
	}

	depsFail := vaultWireDeps{
		ProbeOSKeychain: func(context.Context, ports.SecretVault) error { return errors.New("headless") },
	}
	defStore, ctrl, reqExplicit, err := selectConfiguredVaultDefaults(ctx, "", stores, controls, depsFail)
	if err != nil {
		t.Fatalf("selectConfiguredVaultDefaults(fallback offline) unexpected err: %v", err)
	}
	if defStore != defaultOfflineStoreName {
		t.Fatalf("default store = %q, want %q", defStore, defaultOfflineStoreName)
	}
	if ctrl != offCtrl {
		t.Fatalf("expected non-nil offline VaultControlPort, got %#v", ctrl)
	}
	if reqExplicit {
		t.Fatalf("expected requireExplicit=false when offline control is selected")
	}

	depsOK := vaultWireDeps{
		ProbeOSKeychain: func(context.Context, ports.SecretVault) error { return nil },
	}
	controlsWithKC := map[string]ports.VaultControlPort{
		defaultOSKeychainStoreName: kcCtrl,
		defaultOfflineStoreName:    offCtrl,
	}
	defStore2, ctrl2, reqExplicit2, err := selectConfiguredVaultDefaults(ctx, "", stores, controlsWithKC, depsOK)
	if err != nil {
		t.Fatalf("selectConfiguredVaultDefaults(os_keychain ok) unexpected err: %v", err)
	}
	if defStore2 != defaultOSKeychainStoreName || ctrl2 != kcCtrl || reqExplicit2 {
		t.Fatalf("unexpected os_keychain selection: store=%q ctrl=%#v reqExplicit=%v", defStore2, ctrl2, reqExplicit2)
	}

	defStore3, ctrl3, reqExplicit3, err := selectConfiguredVaultDefaults(ctx, "", stores, controls, depsOK)
	if err != nil {
		t.Fatalf("selectConfiguredVaultDefaults(os_keychain no ctrl) unexpected err: %v", err)
	}
	if defStore3 != defaultOSKeychainStoreName || ctrl3 != nil || !reqExplicit3 {
		t.Fatalf("unexpected mixed selection: store=%q ctrl=%#v reqExplicit=%v", defStore3, ctrl3, reqExplicit3)
	}
}

func TestMapPortsErr(t *testing.T) {
	if mapPortsErr(nil) != nil {
		t.Fatal("mapPortsErr(nil) should be nil")
	}
	cases := []struct {
		in   error
		want error
	}{
		{ports.ErrAlreadyExists, engine.ErrAlreadyExists},
		{ports.ErrSymlinkRejected, engine.ErrSymlinkRejected},
		{ports.ErrNotFound, engine.ErrNotFound},
	}
	for _, tc := range cases {
		got := mapPortsErr(tc.in)
		if !errors.Is(got, tc.want) || !errors.Is(got, tc.in) {
			t.Fatalf("mapPortsErr(%v) = %v, want both %v and %v", tc.in, got, tc.want, tc.in)
		}
	}
	other := errors.New("other")
	if !errors.Is(mapPortsErr(other), other) {
		t.Fatal("mapPortsErr should pass through unrelated errors")
	}
}
