package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestSlice6A_ProfileBatchCLIAndTUIE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_s6a", "off_s6a", "s6a.key", map[string]string{
		"node_pw": "S6APw!Keep",
	})
	writeConfigYAML(t, xopsHome, buildSlice6AConfigYAML(kfPath))

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertSlice6ACLIAttachDetach(t, ctx, cat, xopsHome)
	assertSlice6ATUIBatchAttach(t, ctx, xopsHome)
	assertZeroRemainingLocks(t, xopsHome)
}

func buildSlice6AConfigYAML(kfPath string) string {
	slashKF := filepath.ToSlash(kfPath)
	return fmt.Sprintf(`version: 2
revision: 1
vault:
  default_store: off_s6a
  stores:
    off_s6a:
      kind: offline_aead
      path: vault_s6a
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
inventory:
  known_stores: [off_s6a]
  profiles:
    prof-corp:
      identity: id-corp
      tags: [corp-inherited]
  hosts:
    h-1:
      address: 10.91.0.1
      port: 22
    h-2:
      address: 10.91.0.2
      port: 22
    h-3:
      address: 10.91.0.3
      port: 22
  identities:
    id-corp:
      user: corpops
      auth:
        kind: agent
    id-agent-cli:
      user: cliops
      auth:
        kind: agent
    id-agent-tui:
      user: tuiops
      auth:
        kind: agent
    id-secret:
      user: secops
      auth:
        kind: password
        password_ref:
          store: off_s6a
          item: node_pw
  nodes:
    node-cli-agent:
      host: h-1
      identity: id-agent-cli
      tags: [batch]
    node-cli-pw:
      host: h-2
      identity: id-secret
      tags: [batch]
    node-tui:
      host: h-3
      identity: id-agent-tui
`, slashKF)
}

func runSlice6ACLI(t *testing.T, ctx context.Context, cat *i18n.Catalog, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	engRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime: %v", err)
	}
	defer func() { _ = engRT.Close(ctx) }()
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Catalog:         cat,
		Localizer:       cat.For(domi18n.LocaleEn),
		ShutdownTimeout: time.Second,
		Stdin:           strings.NewReader(""),
		Stdout:          &outBuf,
		Stderr:          &errBuf,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := clikit.NewEngineHandle(engRT.engine)
			h.Close = func(context.Context) error { return nil }
			return h, nil
		},
	}
	code = cmdasset.RunHosts(ctx, rt, args)
	return code, outBuf.String(), errBuf.String()
}

func assertSlice6ACLIAttachDetach(t *testing.T, ctx context.Context, cat *i18n.Catalog, xopsHome pathalg.LocalDir) {
	t.Helper()
	code, dryOut, dryErr := runSlice6ACLI(t, ctx, cat, "profile", "attach", "prof-corp", "--tag", "batch", "--dry-run")
	if code != 0 || !strings.Contains(dryOut, "warning") || !strings.Contains(dryOut, "node-cli-agent") {
		t.Fatalf("dry-run attach 异常: code=%d out=%q err=%q", code, dryOut, dryErr)
	}
	code, attOut, attErr := runSlice6ACLI(t, ctx, cat, "profile", "attach", "prof-corp", "--tag", "batch", "--clear-identity", "--json")
	if code != 0 || !strings.Contains(attOut, `"pruned_identities":["id-agent-cli"]`) || !strings.Contains(attOut, `"retained_identities":["id-secret"]`) {
		t.Fatalf("clear-identity JSON 输出异常: code=%d out=%q err=%q", code, attOut, attErr)
	}
	code, _, detErr := runSlice6ACLI(t, ctx, cat, "profile", "detach", "prof-corp", "--nodes", "node-cli-agent")
	if code == 0 || detErr == "" {
		t.Fatalf("detach 导致失身份必须失败: code=%d err=%q", code, detErr)
	}
	g := loadGraphFromDisk(t, ctx, xopsHome)
	if !hasIdentityID(g, "id-secret") || hasIdentityID(g, "id-agent-cli") {
		t.Fatal("磁盘资产未满足：保留 id-secret、清理 id-agent-cli")
	}
}

func assertSlice6ATUIBatchAttach(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir) {
	t.Helper()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(TUI): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()
	rendered := runSlice5TUI(t, ctx, rt.engine, func(out *tuiOutputObserver, ch chan<- tea.Msg) {
		out.waitContains(t, "node-tui", 8*time.Second, "TUI 节点列表")
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		ch <- tea.KeyPressMsg{Code: 'P', Text: "P"}
		out.waitContains(t, "Batch Attach Profiles", 8*time.Second, "TUI 批量挂载弹窗")
		sendTUIText(ch, "prof-corp")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Profile attach complete", 8*time.Second, "TUI 挂载完成")
	})
	if !strings.Contains(rendered, "Profile attach complete") {
		t.Fatal("TUI 未渲染批量挂载完成状态")
	}
	g := loadGraphFromDisk(t, ctx, xopsHome)
	if hasIdentityID(g, "id-agent-tui") {
		t.Fatal("TUI 批量挂载勾选 ClearIdentity 后应清理无密孤儿身份 id-agent-tui")
	}
	for _, n := range g.Nodes() {
		if n.ID().String() == "node-tui" && (n.IdentityRef().IsSome() || len(n.Profiles()) != 1 || n.Profiles()[0].String() != "prof-corp") {
			t.Fatalf("node-tui 挂载结果异常: ident=%v profs=%v", n.IdentityRef(), n.Profiles())
		}
	}
}

func hasIdentityID(g inventory.Graph, want string) bool {
	for _, id := range g.Identities() {
		if id.ID().String() == want {
			return true
		}
	}
	return false
}
