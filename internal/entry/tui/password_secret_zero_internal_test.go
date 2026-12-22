package tui

import (
	"context"
	"testing"
)

func TestSecretBytesWipedOnDrainBusyAndNoBackend(t *testing.T) {
	ch := make(chan actionRequest, 2)
	s1 := []byte("queued-secret-1")
	s2 := []byte("queued-pass-2")
	ch <- actionRequest{kind: actionUpsertNodeBundle, enrollPassword: true, secretBytes: s1}
	ch <- actionRequest{kind: actionVaultUnlockPassphrase, passphrase: s2}
	drainActionPassphrases(ch)
	assertBytesZero(t, s1, "drain secretBytes")
	assertBytesZero(t, s2, "drain passphrase")

	fullCh := make(chan actionRequest)
	var m Model
	m.session.actions = fullCh
	sBusy := []byte("busy-secret")
	if err := m.dispatchActionChecked(actionRequest{kind: actionUpsertNodeBundle, enrollPassword: true, secretBytes: sBusy}); err == nil {
		t.Fatal("满队列 dispatchActionChecked 应返回错误")
	}
	assertBytesZero(t, sBusy, "busy queue secretBytes")

	sNoBack := []byte("nobackend-secret")
	var ctrl workbenchController
	var slots streamSlots
	ctrl.handleManagedOpAction(context.Background(), actionRequest{kind: actionUpsertNodeBundle, enrollPassword: true, secretBytes: sNoBack}, &slots)
	assertBytesZero(t, sNoBack, "no backend secretBytes")
}

func assertBytesZero(t *testing.T, buf []byte, stage string) {
	t.Helper()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("%s 偏移 %d 处残留非零字节 0x%02x", stage, i, b)
		}
	}
}
