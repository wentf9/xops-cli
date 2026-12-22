package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

func TestTUI_OptionPickersTagProfileAndNodeFormRealEngineE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_tui_pick", "off_tp", "tp.key", map[string]string{
		"seed_pw": "PickerE2E!1",
	})
	writeConfigYAML(t, xopsHome, buildTUIOptionPickerE2EConfigYAML(kfPath))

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
		out.waitContains(t, "node-a", 8*time.Second, "初始主机列表渲染")

		// 1. Batch tag on node-a (has [legacy]): add existing tag 'canary' & remove 'legacy' purely via picker (no typing!).
		ch <- tea.KeyPressMsg{Code: 'g', Text: "g"}
		out.waitContains(t, "Existing tags", 8*time.Second, "批量标签已有选项")
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // picks 'canary' (alphabetically first non-present tag)
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		out.waitContains(t, "Tags on targets", 8*time.Second, "可移除标签列表")
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // picks 'legacy'
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Batch tag update complete: 1 succeeded, 0 failed", 8*time.Second, "批量标签更新完成")

		// 2. Profile batch on node-a: attach 'prof-corp' (2nd alphabetically after 'prof-bastion') via Down + Space + ClearIdentity!
		ch <- tea.KeyPressMsg{Code: 'P', Text: "P"}
		out.waitContains(t, "Available profiles", 8*time.Second, "批量模板已有选项")
		out.waitContains(t, "prof-bastion", 8*time.Second, "模板 prof-bastion")
		ch <- tea.KeyPressMsg{Code: tea.KeyDown}             // prof-corp
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // [x] prof-corp
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}              // ClearIdentity
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // [x] ClearIdentity
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}
		out.waitContains(t, "Profile attach complete: 1 updated, 0 unchanged", 8*time.Second, "模板挂载完成")

		// 3. Create new node 'node-new' picking existing Tags ('canary'), Group ('backend'), and Profiles ('prof-bastion') via NodeForm picker!
		ch <- tea.KeyPressMsg{Code: 'n', Text: "n"}
		out.waitContains(t, "New Managed Node", 8*time.Second, "新建节点表单")
		sendTUIText(ch, "node-new")
		ch <- tea.KeyPressMsg{Code: tea.KeyTab} // Endpoint
		sendTUIText(ch, "10.96.0.9:22")
		for range 5 { // User -> Auth -> Cred -> Aliases -> Tags
			ch <- tea.KeyPressMsg{Code: tea.KeyTab}
		}
		out.waitContains(t, "Existing (Space to pick)", 8*time.Second, "Tags 已有选项预览")
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // open Tags picker
		out.waitContains(t, "Select Tags", 8*time.Second, "Tags 选择器弹窗")
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // check 'canary'
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}            // confirm Tags

		ch <- tea.KeyPressMsg{Code: tea.KeyTab}              // Group
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // open Group picker ('backend')
		out.waitContains(t, "Select Group", 8*time.Second, "Group 选择器弹窗")
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter} // select 'backend'

		ch <- tea.KeyPressMsg{Code: tea.KeyTab}              // Privilege
		ch <- tea.KeyPressMsg{Code: tea.KeyTab}              // Profiles
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // open Profiles picker
		out.waitContains(t, "Select Profiles", 8*time.Second, "Profiles 选择器弹窗")
		ch <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // check 'prof-bastion' (1st alphabetically)
		ch <- tea.KeyPressMsg{Code: tea.KeyEnter}            // confirm Profiles

		ch <- tea.KeyPressMsg{Code: tea.KeyEnter} // save node-new
		out.waitContains(t, "Saved node node-new", 8*time.Second, "保存新建节点")
	})

	if !strings.Contains(rendered, "Saved node node-new") {
		t.Fatalf("TUI 真实引擎选择器流程渲染缺失:\n%s", rendered)
	}

	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	closed = true

	g := loadGraphFromDisk(t, ctx, xopsHome)
	nodesByID := make(map[string]inventory.Node, len(g.Nodes()))
	for _, n := range g.Nodes() {
		nodesByID[n.ID().String()] = n
	}

	na, ok := nodesByID["node-a"]
	if !ok {
		t.Fatal("缺少 node-a")
	}
	if got := tagStrings(na.Tags()); !slices.Equal(got, []string{"canary"}) {
		t.Fatalf("node-a 标签期望 [canary]，实际=%v", got)
	}
	if got := profileStrings(na.Profiles()); !slices.Equal(got, []string{"prof-corp"}) || na.IdentityRef().IsSome() {
		t.Fatalf("node-a 模板或身份继承失配: profs=%v ident=%v", got, na.IdentityRef())
	}

	nn, ok := nodesByID["node-new"]
	if !ok {
		t.Fatal("缺少通过选择器新建的 node-new")
	}
	if got := tagStrings(nn.Tags()); !slices.Equal(got, []string{"canary", "group-backend"}) {
		t.Fatalf("node-new 标签期望 [canary group-backend]，实际=%v", got)
	}
	if got := profileStrings(nn.Profiles()); !slices.Equal(got, []string{"prof-bastion"}) || nn.IdentityRef().IsSome() {
		t.Fatalf("node-new 模板期望 [prof-bastion] 且继承模板身份: profs=%v ident=%v", got, nn.IdentityRef())
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func tagStrings(tags []inventory.Tag) []string {
	out := make([]string, len(tags))
	for i, tg := range tags {
		out[i] = tg.String()
	}
	return out
}

func profileStrings(profs []inventory.ProfileID) []string {
	out := make([]string, len(profs))
	for i, p := range profs {
		out[i] = p.String()
	}
	return out
}

func buildTUIOptionPickerE2EConfigYAML(kfPath string) string {
	slashKF := filepath.ToSlash(kfPath)
	return fmt.Sprintf(`version: 2
revision: 1
vault:
  default_store: off_tp
  stores:
    off_tp:
      kind: offline_aead
      path: vault_tui_pick
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
inventory:
  known_stores: [off_tp]
  profiles:
    prof-corp:
      identity: id-corp
      tags: [canary]
      description: corporate base
    prof-bastion:
      identity: id-corp
      description: bastion access
  hosts:
    h-a:
      address: 10.96.0.1
      port: 22
    h-b:
      address: 10.96.0.2
      port: 22
  identities:
    id-corp:
      user: corpops
      auth:
        kind: agent
    id-local-a:
      user: localops
      auth:
        kind: agent
  nodes:
    node-a:
      host: h-a
      identity: id-local-a
      tags: [legacy]
    node-b:
      host: h-b
      identity: id-corp
      tags: [group-backend, prod]
`, slashKF)
}
