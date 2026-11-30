package muxwire_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/cmd/xops/internal/muxwire"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
)

type stubVaultControl struct {
	status ports.VaultStatus
	err    error
}

func (s *stubVaultControl) Init(ctx context.Context, pass *secret.SecretBox) error {
	return nil
}

func (s *stubVaultControl) Unlock(ctx context.Context, pass *secret.SecretBox) error {
	return nil
}

func (s *stubVaultControl) Lock(ctx context.Context) error {
	return nil
}

func (s *stubVaultControl) Status(ctx context.Context) (ports.VaultStatus, error) {
	return s.status, s.err
}

type stubVaultRouter struct {
	stores map[string]ports.VaultControlPort
}

func (r *stubVaultRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	if ctrl, ok := r.stores[store]; ok {
		return ctrl, nil
	}
	return nil, ports.ErrNotFound
}

func (r *stubVaultRouter) ControlledStores() []string {
	res := make([]string, 0, len(r.stores))
	for k := range r.stores {
		res = append(res, k)
	}
	return res
}

// TestIsAnyOfflineVaultLocked_PassphraseStoreAndExternalHelper 验证：
// 1. 口令模式处于 Locked 状态的离线库返回 (true, nil)；
// 2. 外部助手 external_helper 或 key_file（NonInteractive() == true）即便处于 Locked 状态也返回 (false, nil)。
func TestIsAnyOfflineVaultLocked_PassphraseStoreAndExternalHelper(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()

	// 1. 口令模式锁定状态
	passLockedStatus, err := ports.NewVaultStatus(ports.VaultStatusSpec{
		State:          ports.VaultStateLocked,
		NonInteractive: false,
	})
	if err != nil {
		t.Fatalf("NewVaultStatus(passLocked): %v", err)
	}
	ctrlLocked := &stubVaultControl{status: passLockedStatus}

	locked, err := muxwire.IsAnyOfflineVaultLocked(ctx, ctrlLocked, nil)
	if err != nil || !locked {
		t.Fatalf("口令模式锁定状态期望 (true, nil)，实际: (%v, %v)", locked, err)
	}

	// 2. 外部助手 external_helper / key_file（NonInteractive == true）
	helperLockedStatus, err := ports.NewVaultStatus(ports.VaultStatusSpec{
		State:          ports.VaultStateLocked,
		NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewVaultStatus(helperLocked): %v", err)
	}
	ctrlHelper := &stubVaultControl{status: helperLockedStatus}

	locked, err = muxwire.IsAnyOfflineVaultLocked(ctx, ctrlHelper, nil)
	if err != nil || locked {
		t.Fatalf("external_helper 锁定状态期望 (false, nil)，实际: (%v, %v)", locked, err)
	}

	// 3. 多库路由共存场景：默认库已解锁，路由中含一个口令锁定库
	unlockedStatus, err := ports.NewVaultStatus(ports.VaultStatusSpec{
		State: ports.VaultStateUnlocked,
	})
	if err != nil {
		t.Fatalf("NewVaultStatus(unlocked): %v", err)
	}
	ctrlUnlocked := &stubVaultControl{status: unlockedStatus}

	router := &stubVaultRouter{
		stores: map[string]ports.VaultControlPort{
			"ext":   ctrlHelper,
			"extra": ctrlLocked,
		},
	}

	locked, err = muxwire.IsAnyOfflineVaultLocked(ctx, ctrlUnlocked, router)
	if err != nil || !locked {
		t.Fatalf("路由中包含口令锁定库时期望 (true, nil)，实际: (%v, %v)", locked, err)
	}
}

// TestDecodeDetachedMuxReceipt_ErrorCodeAndReadyMapping 验证 DecodeDetachedMuxReceipt 真实回执解码逻辑：
//   - Ready: true 正确投影 PID/SocketPath/ReusedExisting/Forwards；
//   - Ready: false + ErrorCode: "invalid_request" 映射为满足 errors.Is(err, engine.ErrInvalidRequest) 的错误；
//   - Ready: false + 非 invalid_request 错误码或空错误码绝不误映射为 engine.ErrInvalidRequest；
//   - 非法 JSON 与无 Error 详情的未就绪回执均失败关闭；同时验证已取消 ctx 在 Spawn 入口快速返回 context.Canceled。
func TestDecodeDetachedMuxReceipt_ErrorCodeAndReadyMapping(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertReadyReceiptDecoded(t)
	assertErrorReceiptCodeMapping(t)

	// 验证已取消 context 在 Spawn 入口快速失败。
	runDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	mgr := muxwire.NewProcessSpawnerManager(runDir, nil)
	defer mgr.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, cErr := mgr.Spawn(ctx, cli.DetachedMuxSpawnRequest{TargetSpec: "test-host"}); !errors.Is(cErr, context.Canceled) {
		t.Fatalf("已取消 ctx 期望 context.Canceled，实际=%v", cErr)
	}
}

func assertReadyReceiptDecoded(t *testing.T) {
	t.Helper()
	readyBytes, err := muxdaemon.MarshalHandshakeReceipt(muxdaemon.HandshakeReceipt{
		Version:        muxdaemon.HandshakeVersion,
		Ready:          true,
		PID:            4321,
		SocketPath:     "/tmp/xops-mux.sock",
		ReusedExisting: true,
		Forwards: []muxdaemon.HandshakeForwardReceipt{
			{Direction: engine.ForwardLocal, BindAddr: "127.0.0.1:8080", TargetAddr: "10.0.0.2:80"},
		},
	})
	if err != nil {
		t.Fatalf("MarshalHandshakeReceipt(ready): %v", err)
	}
	res, err := muxwire.DecodeDetachedMuxReceipt(readyBytes)
	if err != nil {
		t.Fatalf("DecodeDetachedMuxReceipt(ready) 失败: %v", err)
	}
	if res.PID != 4321 || res.SocketPath != "/tmp/xops-mux.sock" || !res.ReusedExisting || len(res.Forwards) != 1 {
		t.Fatalf("Ready 回执投影失真: %+v", res)
	}
}

func assertErrorReceiptCodeMapping(t *testing.T) {
	t.Helper()
	invBytes, err := muxdaemon.MarshalHandshakeReceipt(muxdaemon.HandshakeReceipt{
		Version:   muxdaemon.HandshakeVersion,
		Ready:     false,
		ErrorCode: "invalid_request",
		Error:     "requires at least one forward or command",
	})
	if err != nil {
		t.Fatalf("MarshalHandshakeReceipt(invalid_request): %v", err)
	}
	if _, invErr := muxwire.DecodeDetachedMuxReceipt(invBytes); !errors.Is(invErr, engine.ErrInvalidRequest) {
		t.Fatalf("ErrorCode=invalid_request 期望 errors.Is(err, engine.ErrInvalidRequest)==true，实际=%v", invErr)
	}

	for _, code := range []string{"auth_failed", "dial_failed", ""} {
		otherBytes, mErr := muxdaemon.MarshalHandshakeReceipt(muxdaemon.HandshakeReceipt{
			Version:   muxdaemon.HandshakeVersion,
			Ready:     false,
			ErrorCode: code,
			Error:     "authentication rejected",
		})
		if mErr != nil {
			t.Fatalf("MarshalHandshakeReceipt(%q): %v", code, mErr)
		}
		if _, otherErr := muxwire.DecodeDetachedMuxReceipt(otherBytes); otherErr == nil || errors.Is(otherErr, engine.ErrInvalidRequest) {
			t.Fatalf("ErrorCode=%q 期望非 ErrInvalidRequest 错误，实际=%v", code, otherErr)
		}
	}

	if _, emptyErr := muxwire.DecodeDetachedMuxReceipt([]byte(`{"version":1,"ready":false}`)); emptyErr == nil || errors.Is(emptyErr, engine.ErrInvalidRequest) {
		t.Fatalf("空错误未就绪回执期望普通握手失败，实际=%v", emptyErr)
	}
	if _, badJSONErr := muxwire.DecodeDetachedMuxReceipt([]byte("{not-json")); badJSONErr == nil || errors.Is(badJSONErr, engine.ErrInvalidRequest) {
		t.Fatalf("损坏 JSON 回执期望普通握手失败，实际=%v", badJSONErr)
	}
}
