package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

func TestTUI_BatchDeleteAndProfileDetachRealEngineE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_tui_batch", "off_tb", "tb.key", map[string]string{
		"shared_pw": "BatchDel!Pw1",
		"keep_pw":   "KeepNode!Pw2",
	})
	writeConfigYAML(t, xopsHome, buildTUIBatchE2EConfigYAML(kfPath))

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(TUI): %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = rt.Close(ctx)
		}
	}()

	rendered := runSlice5TUI(t, ctx, rt.engine, func(out *tuiOutputObserver, ch chan<- tea.Msg) {
		out.waitContains(t, "web-leaf", 8*time.Second, "初始主机列表渲染")

		// Rows sorted alphabetically: 0=bastion-del, 1=keep-01, 2=keep-02, 3=web-leaf
		// Check bastion-del (0) and web-leaf (3), then move cursor onto UNCHECKED keep-01 (1) and press d -> y!
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		ch <- tea.KeyPressMsg{Code: 'k', Text: "k"}
		ch <- tea.KeyPressMsg{Code: 'k', Text: "k"}
		ch <- tea.KeyPressMsg{Code: 'd', Text: "d"}
		out.waitContains(t, "Confirm Batch Node Deletion (2 nodes)", 8*time.Second, "批量删除确认弹窗")
		out.waitContains(t, "bastion-del, web-leaf", 8*time.Second, "批量删除目标列表")
		ch <- tea.KeyPressMsg{Code: 'y', Text: "y"}
		out.waitContains(t, "Deleted 2 node(s)", 8*time.Second, "批量删除完成状态")

		// Remaining rows: keep-01, keep-02. Select all -> P -> detach prof-extra atomically.
		ch <- tea.KeyPressMsg{Code: 'a', Text: "a"}
		ch <- tea.KeyPressMsg{Code: 'P', Text: "P"}
		out.waitContains(t, "Batch Attach Profiles (2 nodes)", 8*time.Second, "批量模板弹窗")
		sendTUIText(ch, "prof-extra")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
		// 先等待增量渲染器刷出 Action 聚焦中间帧，确保后续 Space 切换必走跨帧 diff 路径且观测器仍能稳定命中完整视图。
		out.waitRawContains(t, "> Action: [Attach] / Detach", 8*time.Second, "Action 焦点中间帧")
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		out.waitContains(t, "> Action: Attach / [Detach]", 8*time.Second, "切换解绑模式")
		out.waitContains(t, "Batch Detach Profiles (2 nodes)", 8*time.Second, "解绑标题渲染")
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Profile detach complete: 2 updated, 0 unchanged", 8*time.Second, "批量解绑完成状态")
	})

	if !strings.Contains(rendered, "Deleted 2 node(s)") || !strings.Contains(rendered, "Profile detach complete: 2 updated, 0 unchanged") {
		t.Fatalf("TUI 批量删除或批量解绑渲染缺失:\n%s", rendered)
	}

	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	closed = true

	g := loadGraphFromDisk(t, ctx, xopsHome)
	assertGraphNodeIDs(t, g, []string{"keep-01", "keep-02"})
	if hasIdentityID(g, "id-del-shared") {
		t.Fatal("独占被删节点共享的 id-del-shared 应被原子清理")
	}
	for _, h := range g.Hosts() {
		if h.ID().String() == "h-bastion" || h.ID().String() == "h-leaf" {
			t.Fatalf("已删节点的孤儿主机 %s 应被清理", h.ID())
		}
	}
	for _, n := range g.Nodes() {
		if len(n.Profiles()) != 0 {
			t.Fatalf("节点 %s 应已解绑全部 prof-extra，实际 profiles=%v", n.ID(), n.Profiles())
		}
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func assertGraphNodeIDs(t *testing.T, g inventory.Graph, want []string) {
	t.Helper()
	var got []string
	for _, n := range g.Nodes() {
		got = append(got, n.ID().String())
	}
	if len(got) != len(want) {
		t.Fatalf("磁盘节点集合失配: got=%v want=%v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("磁盘节点失配: got=%v want=%v", got, want)
		}
	}
}

func buildTUIBatchE2EConfigYAML(kfPath string) string {
	slashKF := filepath.ToSlash(kfPath)
	return fmt.Sprintf(`version: 2
revision: 1
vault:
  default_store: off_tb
  stores:
    off_tb:
      kind: offline_aead
      path: vault_tui_batch
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
inventory:
  known_stores: [off_tb]
  profiles:
    prof-extra:
      tags: [extra]
  hosts:
    h-bastion:
      address: 10.95.0.1
      port: 22
    h-leaf:
      address: 10.95.0.2
      port: 22
    h-keep-1:
      address: 10.95.0.3
      port: 22
    h-keep-2:
      address: 10.95.0.4
      port: 22
  identities:
    id-del-shared:
      user: delops
      auth:
        kind: password
        password_ref:
          store: off_tb
          item: shared_pw
    id-keep:
      user: keepops
      auth:
        kind: password
        password_ref:
          store: off_tb
          item: keep_pw
  nodes:
    bastion-del:
      host: h-bastion
      identity: id-del-shared
    web-leaf:
      host: h-leaf
      identity: id-del-shared
      proxy:
        kind: jump
        hops: [bastion-del]
    keep-01:
      host: h-keep-1
      identity: id-keep
      profiles: [prof-extra]
    keep-02:
      host: h-keep-2
      identity: id-keep
      profiles: [prof-extra]
`, slashKF)
}
