package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/tui"
)

func TestSlice5_TUIPasswordEnrollReplaceSharedAndLockedVaultE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_s5", "off_s5", "s5.key", map[string]string{
		"solo_old":   "OldSoloPass!5",
		"shared_old": "OldSharedPass!5",
	})
	writeConfigYAML(t, xopsHome, buildSlice5ConfigYAML(kfPath))

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime: %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()
	if err := rt.engine.Vault().VaultUnlockWithKeyFile(ctx, engine.VaultOpRequest{Store: "off_s5"}); err != nil {
		t.Fatalf("VaultUnlockWithKeyFile: %v", err)
	}

	assertSlice5CreatePasswordNode(t, ctx, rt.engine, xopsHome)
	assertSlice5EditPreservesRef(t, ctx, rt.engine, xopsHome)
	assertSlice5EditReplaceRecyclesOldSecret(t, ctx, rt.engine, xopsHome)
	assertSlice5EditSharedDoesNotDeleteSharedSecret(t, ctx, rt.engine, xopsHome)
	assertSlice5LockedVaultHintAndNoLeak(t, ctx, rt.engine, xopsHome)

	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func buildSlice5ConfigYAML(kfPath string) string {
	slashKF := filepath.ToSlash(kfPath)
	return fmt.Sprintf(`version: 2
revision: 1
vault:
  default_store: off_s5
  stores:
    off_s5:
      kind: offline_aead
      path: vault_s5
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
inventory:
  known_stores: [off_s5]
  hosts:
    h-solo:
      address: 10.81.0.1
      port: 22
    h-shared:
      address: 10.81.0.2
      port: 22
  identities:
    id-solo:
      user: soloops
      auth:
        kind: password
        password_ref:
          store: off_s5
          item: solo_old
    id-shared:
      user: shareops
      auth:
        kind: password
        password_ref:
          store: off_s5
          item: shared_old
  nodes:
    node-shared-a:
      host: h-shared
      identity: id-shared
    node-shared-b:
      host: h-shared
      identity: id-shared
    node-solo:
      host: h-solo
      identity: id-solo
`, slashKF)
}

func runSlice5TUI(t *testing.T, ctx context.Context, eng *engine.Engine, drive func(*tuiOutputObserver, chan<- tea.Msg)) string {
	t.Helper()
	outObs := &tuiOutputObserver{notifyCh: make(chan struct{}, 1)}
	extMsgs := make(chan tea.Msg, 64)
	runErrCh := make(chan error, 1)
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := tui.Config{
				Output: outObs, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 40, Locale: domi18n.LocaleEn, ExternalMsgs: extMsgs,
			}
			tui.BindEngine(&cfg, eng)
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		drive(outObs, extMsgs)
		extMsgs <- tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if rErr := <-runErrCh; rErr != nil {
		t.Fatalf("tui.Run: %v", rErr)
	}
	outObs.mu.Lock()
	defer outObs.mu.Unlock()
	return outObs.buf.String()
}

func sendTUIText(ch chan<- tea.Msg, s string) {
	for _, r := range s {
		ch <- tea.KeyPressMsg{Code: r, Text: string(r)}
	}
}

func assertVaultSecretEqual(t *testing.T, ctx context.Context, eng *engine.Engine, ref secret.Ref, want string) {
	t.Helper()
	var eq bool
	err := eng.Vault().WithSecret(ctx, engine.WithSecretRequest{Ref: ref}, func(got *secret.SecretBox) error {
		return secret.WithBytes([]byte(want), func(wantBox *secret.SecretBox) error {
			eq = got.Equal(wantBox)
			return nil
		})
	})
	if err != nil || !eq {
		t.Fatalf("Vault 密文(%s) 校验失配: eq=%v err=%v", ref, eq, err)
	}
}

func findNodePasswordRef(t *testing.T, g inventory.Graph, nodeID string) secret.Ref {
	t.Helper()
	idMap := make(map[inventory.IdentityID]inventory.Identity)
	for _, id := range g.Identities() {
		idMap[id.ID()] = id
	}
	for _, n := range g.Nodes() {
		if n.ID().String() != nodeID {
			continue
		}
		iid, ok := g.EffectiveNodeIdentity(n)
		if !ok {
			t.Fatalf("节点 %s 无有效身份", nodeID)
		}
		pw, ok := idMap[iid].Auth().(*inventory.AuthPassword)
		if !ok {
			t.Fatalf("节点 %s 认证类型期望 AuthPassword，实际=%T", nodeID, idMap[iid].Auth())
		}
		ref, has := pw.PasswordRef().Get()
		if !has {
			t.Fatalf("节点 %s 缺少 PasswordRef", nodeID)
		}
		return ref
	}
	t.Fatalf("未找到节点 %s", nodeID)
	return algebraic.Zero[secret.Ref]()
}

func assertSlice5CreatePasswordNode(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir) {
	t.Helper()
	const plain = "CreatedS5!Pass"
	rendered := runSlice5TUI(t, ctx, eng, func(out *tuiOutputObserver, ch chan<- tea.Msg) {
		out.waitContains(t, "node-solo", 8*time.Second, "首屏节点列表")
		ch <- tea.KeyPressMsg{Code: 'n', Text: "n"}
		out.waitContains(t, "New Managed Node", 8*time.Second, "新建弹窗")
		sendTUIText(ch, "node-created")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, "10.81.0.9:22")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, "creator")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		ch <- tea.KeyPressMsg{Code: tea.KeyRight}
		ch <- tea.KeyPressMsg{Code: tea.KeyRight}
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, plain)
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Saved node node-created", 8*time.Second, "新建密码节点保存成功")
	})
	if strings.Contains(rendered, plain) {
		t.Fatal("TUI 输出泄露了新建节点密码明文")
	}
	rawCfg, err := os.ReadFile(filepath.Join(filepath.FromSlash(xopsHome.String()), "config.yaml"))
	if err != nil {
		t.Fatalf("ReadFile(config.yaml): %v", err)
	}
	if strings.Contains(string(rawCfg), plain) {
		t.Fatal("config.yaml 不得包含密码明文")
	}
	g := loadGraphFromDisk(t, ctx, xopsHome)
	ref := findNodePasswordRef(t, g, "node-created")
	assertVaultSecretEqual(t, ctx, eng, ref, plain)
}

func assertSlice5EditPreservesRef(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir) {
	t.Helper()
	origRef := findNodePasswordRef(t, loadGraphFromDisk(t, ctx, xopsHome), "node-solo")
	runSlice5TUI(t, ctx, eng, func(out *tuiOutputObserver, ch chan<- tea.Msg) {
		out.waitContains(t, "node-solo", 8*time.Second, "节点列表")
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'e', Text: "e"}
		out.waitContains(t, "Edit Managed Node — node-solo", 8*time.Second, "编辑 node-solo 弹窗")
		for range 9 {
			ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		}
		sendTUIText(ch, "keep-orig-ref")
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Saved node node-solo", 8*time.Second, "保存 node-solo 描述修改")
	})
	afterRef := findNodePasswordRef(t, loadGraphFromDisk(t, ctx, xopsHome), "node-solo")
	if !afterRef.Equal(origRef) {
		t.Fatalf("仅改描述擦除了原 password_ref: before=%s after=%s", origRef, afterRef)
	}
}

func assertSlice5EditReplaceRecyclesOldSecret(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir) {
	t.Helper()
	oldRef, _ := secret.ParseRef("off_s5/solo_old")
	const nextPass = "ReplacedSolo!5"
	rendered := runSlice5TUI(t, ctx, eng, func(out *tuiOutputObserver, ch chan<- tea.Msg) {
		out.waitContains(t, "node-solo", 8*time.Second, "节点列表")
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'e', Text: "e"}
		out.waitContains(t, "Edit Managed Node — node-solo", 8*time.Second, "编辑 node-solo")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		ch <- tea.KeyPressMsg{Code: tea.KeyLeft}
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, nextPass)
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Saved node node-solo", 8*time.Second, "换密保存完成")
	})
	if strings.Contains(rendered, nextPass) {
		t.Fatal("TUI 输出泄露了替换后的密码明文")
	}
	newRef := findNodePasswordRef(t, loadGraphFromDisk(t, ctx, xopsHome), "node-solo")
	if newRef.Equal(oldRef) {
		t.Fatalf("换密后应分配新密文引用，实际仍为 %s", newRef)
	}
	assertVaultSecretEqual(t, ctx, eng, newRef, nextPass)
	if err := eng.Vault().WithSecret(ctx, engine.WithSecretRequest{Ref: oldRef}, func(*secret.SecretBox) error { return nil }); err == nil {
		t.Fatalf("独占旧密文 %s 应在换密后被回收删除", oldRef)
	}
}

func assertSlice5EditSharedDoesNotDeleteSharedSecret(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir) {
	t.Helper()
	sharedRef, _ := secret.ParseRef("off_s5/shared_old")
	const newAPass = "SharedAForked!5"
	runSlice5TUI(t, ctx, eng, func(out *tuiOutputObserver, ch chan<- tea.Msg) {
		out.waitContains(t, "node-shared-a", 8*time.Second, "节点列表")
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'e', Text: "e"}
		out.waitContains(t, "Edit Managed Node — node-shared-a", 8*time.Second, "编辑 node-shared-a")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		ch <- tea.KeyPressMsg{Code: tea.KeyLeft}
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, newAPass)
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Saved node node-shared-a", 8*time.Second, "共享节点分叉换密完成")
	})
	g := loadGraphFromDisk(t, ctx, xopsHome)
	refA := findNodePasswordRef(t, g, "node-shared-a")
	refB := findNodePasswordRef(t, g, "node-shared-b")
	if refA.Equal(sharedRef) || !refB.Equal(sharedRef) {
		t.Fatalf("共享身份分叉异常: refA=%s refB=%s shared=%s", refA, refB, sharedRef)
	}
	assertVaultSecretEqual(t, ctx, eng, refA, newAPass)
	assertVaultSecretEqual(t, ctx, eng, sharedRef, "OldSharedPass!5")
}

func assertSlice5LockedVaultHintAndNoLeak(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir) {
	t.Helper()
	if err := eng.Vault().VaultLock(ctx, engine.VaultOpRequest{Store: "off_s5"}); err != nil {
		t.Fatalf("VaultLock: %v", err)
	}
	const lockedSecret = "LockedS5!Pass"
	rendered := runSlice5TUI(t, ctx, eng, func(out *tuiOutputObserver, ch chan<- tea.Msg) {
		out.waitContains(t, "node-solo", 8*time.Second, "锁库场景首屏")
		ch <- tea.KeyPressMsg{Code: 'n', Text: "n"}
		out.waitContains(t, "New Managed Node", 8*time.Second, "新建弹窗")
		sendTUIText(ch, "node-locked-fail")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, "10.81.0.55:22")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, "lockuser")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		ch <- tea.KeyPressMsg{Code: tea.KeyRight}
		ch <- tea.KeyPressMsg{Code: tea.KeyRight}
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTUIText(ch, lockedSecret)
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Ctrl+U", 8*time.Second, "锁库提示渲染")
	})
	if strings.Contains(rendered, lockedSecret) {
		t.Fatal("锁库场景 TUI 输出泄露密码明文")
	}
	if !strings.Contains(rendered, "node-locked-fail") || !strings.Contains(rendered, "password_prompt") {
		t.Fatal("锁库失败后应保留非密字段并提示切换 password_prompt")
	}
	g := loadGraphFromDisk(t, ctx, xopsHome)
	for _, n := range g.Nodes() {
		if n.ID().String() == "node-locked-fail" {
			t.Fatal("锁库失败不得写入半成品节点")
		}
	}
}
