package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
)

type cliImportApplyJSON struct {
	OK       bool                   `json:"ok"`
	Applied  bool                   `json:"applied"`
	Revision string                 `json:"revision"`
	Report   inventory.ImportReport `json:"report"`
}

// TestADR021_OfflineFollowIncludesSyncPruneE2E 端到端贯穿真实落盘 OpenSSH 根配置、多级 Include 子文件、
// 真实 CLI（config import / hosts update-* / hosts rename-node）与 YAMLInventoryStore，全量验证：
//  1. 首次 --follow-includes --sync 导入（含 canonicalize_option_ignored 非致命告警）+ 二次幂等重跑（0 变更）；
//  2. Host 从 conf.d/a.conf 移至 conf.d/b.conf（OriginFile 变化、SourceKey 恒定）→ 稳定更新无重复；
//  3. 删除子 Include 文件 + --follow-includes --sync --prune → 两阶段安全裁剪孤儿节点/主机/身份；
//  4. 用户手工维护的 Tags/Aliases/Profiles/Description 与手工改绑 IdentityRef 在 --sync 下 100% 保留；
//  5. 裸 IP 重映射 ssh-<8hex> 节点重命名后仍以 (Format, SourceKey, ExternalID) 稳定对账；
//  6. 携带 Vault 凭据的节点与身份在 --prune 下必受保护（Conflict "entity_has_vault_secrets"）；
//  7. 空源导入（--sync 与 --sync --prune）恒 fail-closed，绝不清空已有资产。
func TestADR021_OfflineFollowIncludesSyncPruneE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	writeConfigYAML(t, xopsHome, buildOfflineSyncSeedConfigYAML())
	sshDir := filepath.Join(t.TempDir(), "ssh-sync")
	confDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(conf.d): %v", err)
	}
	rootCfg := filepath.Join(sshDir, "config")
	fileA := filepath.Join(confDir, "a.conf")
	fileB := filepath.Join(confDir, "b.conf")
	fileDrop := filepath.Join(confDir, "drop.conf")

	mustWriteTextFile(t, rootCfg, "CanonicalizeHostname yes\nInclude conf.d/*.conf\n")
	mustWriteTextFile(t, fileA, initialSyncFileAContent())
	mustWriteTextFile(t, fileB, "Host stay-b\n  HostName 10.66.2.10\n  Port 22\n  User stayuser\n")
	mustWriteTextFile(t, fileDrop, "Host drop-me\n  HostName 10.66.3.10\n  Port 22\n  User dropuser\n")

	// 1. 首次 --follow-includes --sync 导入 + 二次幂等重跑。
	bareNodeID, rootSourceKey := assertSyncStep1InitialAndIdempotent(t, ctx, xopsHome, rootCfg, fileA)
	// 2. web-move 从 a.conf 移至 b.conf（OriginFile 变化、SourceKey 恒定）→ 稳定更新无重复。
	assertSyncStep2MoveAcrossIncludes(t, ctx, xopsHome, rootCfg, fileA, fileB, rootSourceKey)
	// 3. 删除子 Include 文件 drop.conf + --prune → 安全两阶段裁剪孤儿节点/主机/身份。
	assertSyncStep3DeleteIncludeAndPrune(t, ctx, xopsHome, rootCfg, fileDrop)
	// 4. 用户手工维护 Tags/Aliases/Profiles/Description 与改绑 IdentityRef 在 --sync 下 100% 保留。
	assertSyncStep4PreserveManualEdits(t, ctx, xopsHome, rootCfg, fileA)
	// 5. 裸 IP 重映射 ssh-<8hex> 重命名为 edge-renamed 后仍按 (Format, SourceKey, ExternalID) 稳定对账。
	assertSyncStep5BareIPRenameStableReconcile(t, ctx, xopsHome, rootCfg, fileA, bareNodeID)
	// 6. 携带 Vault 凭据的节点与身份在 --prune 下必受保护（Conflict "entity_has_vault_secrets"）。
	assertSyncStep6VaultSecretsProtectedOnPrune(t, ctx, xopsHome, rootCfg, fileA)
	// 7. 空源导入恒 fail-closed，绝不清空已有资产。
	assertSyncStep7EmptySourceFailClosed(t, ctx, xopsHome, rootCfg)

	assertZeroRemainingLocks(t, xopsHome)
}

func buildOfflineSyncSeedConfigYAML() string {
	return `version: 2
revision: 1
policy:
  cli_default: direct_operator
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault
inventory:
  known_stores: [offline]
  identities:
    id-manual:
      user: manualops
      auth:
        kind: agent
  profiles:
    prof-keep:
      tags: [prof-keep-tag]
`
}

func initialSyncFileAContent() string {
	return `Host web-move
  HostName 10.66.1.10
  Port 22
  User moveuser

Host vault-node
  HostName 10.66.1.20
  Port 22
  User vaultuser

Host manual-keep
  HostName 10.66.1.30
  Port 22
  User keepuser

Host 10.66.1.40
  Port 22
  User bareuser
`
}

func assertSyncStep1InitialAndIdempotent(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, rootCfg, fileA string) (bareNodeID, rootSourceKey string) {
	t.Helper()
	res1 := runCLIConfigImportJSON(t, ctx, rootCfg, "--follow-includes", "--sync")
	if !res1.OK || !res1.Applied || res1.Report.AddCount == 0 || res1.Report.ConflictCount != 0 {
		t.Fatalf("步骤1 首次导入失配: %+v", res1)
	}
	if !hasImportWarningCode(res1.Report.Warnings, "canonicalize_option_ignored") {
		t.Fatalf("步骤1 期望收到 canonicalize_option_ignored 非致命告警，实际=%+v", res1.Report.Warnings)
	}
	g := loadGraphFromDisk(t, ctx, xopsHome)
	if len(g.Nodes()) != 6 {
		t.Fatalf("步骤1 期望导入 6 个托管节点，实际=%d", len(g.Nodes()))
	}
	webNode := mustFindNodeByID(t, g, "web-move")
	ss, hasSS := webNode.SyncSource().Get()
	if !hasSS || ss.Format() != "openssh" || ss.ExternalID() != "web-move" {
		t.Fatalf("步骤1 web-move SyncSource 异常: (%+v, %v)", ss, hasSS)
	}
	if !sameCleanSlashPath(ss.OriginFile(), fileA) {
		t.Fatalf("步骤1 web-move OriginFile 期望 %s，实际=%s", fileA, ss.OriginFile())
	}
	rootSourceKey = ss.SourceKey()
	bareNodeID = findSingleSSHPrefixedNodeID(t, g)

	// 二次幂等重跑：0 变更且 Revision 不变。
	res2 := runCLIConfigImportJSON(t, ctx, rootCfg, "--follow-includes", "--sync")
	if !res2.OK || res2.Applied || res2.Revision != res1.Revision ||
		res2.Report.AddCount != 0 || res2.Report.UpdateCount != 0 || res2.Report.PruneCount != 0 || res2.Report.ConflictCount != 0 {
		t.Fatalf("步骤1 二次幂等重跑应零变更: firstRev=%s second=%+v", res1.Revision, res2)
	}
	return bareNodeID, rootSourceKey
}

func assertSyncStep2MoveAcrossIncludes(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, rootCfg, fileA, fileB, rootSourceKey string) {
	t.Helper()
	// 将 web-move 从 a.conf 移至 b.conf 并改端口 22 -> 2222。
	mustWriteTextFile(t, fileA, strings.Replace(initialSyncFileAContent(),
		"Host web-move\n  HostName 10.66.1.10\n  Port 22\n  User moveuser\n\n", "", 1))
	mustWriteTextFile(t, fileB, "Host stay-b\n  HostName 10.66.2.10\n  Port 22\n  User stayuser\n\nHost web-move\n  HostName 10.66.1.10\n  Port 2222\n  User moveuser\n")

	res := runCLIConfigImportJSON(t, ctx, rootCfg, "--follow-includes", "--sync")
	if !res.OK || !res.Applied || res.Report.AddCount != 0 || res.Report.UpdateCount == 0 || res.Report.ConflictCount != 0 {
		t.Fatalf("步骤2 跨 Include 迁移同步失配: %+v", res)
	}
	g := loadGraphFromDisk(t, ctx, xopsHome)
	if len(g.Nodes()) != 6 {
		t.Fatalf("步骤2 迁移不得重复创建节点，期望 6，实际=%d", len(g.Nodes()))
	}
	webNode := mustFindNodeByID(t, g, "web-move")
	ss, _ := webNode.SyncSource().Get()
	if ss.SourceKey() != rootSourceKey || !sameCleanSlashPath(ss.OriginFile(), fileB) {
		t.Fatalf("步骤2 web-move SourceKey/OriginFile 失配: key=%q wantKey=%q origin=%q wantOrigin=%q",
			ss.SourceKey(), rootSourceKey, ss.OriginFile(), fileB)
	}
	webHost := mustFindHostByID(t, g, webNode.HostRef().String())
	if webHost.Endpoint().Port() != 2222 {
		t.Fatalf("步骤2 web-move 端口期望更新为 2222，实际=%d", webHost.Endpoint().Port())
	}
}

func assertSyncStep3DeleteIncludeAndPrune(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, rootCfg, fileDrop string) {
	t.Helper()
	gBefore := loadGraphFromDisk(t, ctx, xopsHome)
	dropNode := mustFindNodeByID(t, gBefore, "drop-me")
	dropHostID := dropNode.HostRef().String()
	dropIdentID, _ := dropNode.IdentityRef().Get()

	if err := os.Remove(fileDrop); err != nil {
		t.Fatalf("Remove(drop.conf): %v", err)
	}
	res := runCLIConfigImportJSON(t, ctx, rootCfg, "--follow-includes", "--sync", "--prune")
	if !res.OK || !res.Applied || res.Report.PruneCount != 3 || res.Report.ConflictCount != 0 {
		t.Fatalf("步骤3 删除子文件裁剪期望 prune_count=3（node+host+identity）: %+v", res)
	}
	gAfter := loadGraphFromDisk(t, ctx, xopsHome)
	if nodeExistsInGraph(gAfter, "drop-me") || hostExistsInGraph(gAfter, dropHostID) || identExistsInGraph(gAfter, dropIdentID.String()) {
		t.Fatalf("步骤3 两阶段裁剪后仍残留孤儿实体: node=%v host=%v ident=%v",
			nodeExistsInGraph(gAfter, "drop-me"), hostExistsInGraph(gAfter, dropHostID), identExistsInGraph(gAfter, dropIdentID.String()))
	}
	if len(gAfter.Nodes()) != 5 {
		t.Fatalf("步骤3 裁剪后期望剩余 5 个节点，实际=%d", len(gAfter.Nodes()))
	}
}

func assertSyncStep4PreserveManualEdits(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, rootCfg, fileA string) {
	t.Helper()
	gBefore := loadGraphFromDisk(t, ctx, xopsHome)
	mkNode := mustFindNodeByID(t, gBefore, "manual-keep")

	runCLIMustOK(t, ctx,
		"hosts", "update-node", "--id", "manual-keep",
		"--host", mkNode.HostRef().String(), "--identity", "id-manual",
		"--profiles", "prof-keep", "--aliases", "mk-alias",
		"--tags", "manual-tag", "--desc", "manual-desc", "--json",
	)
	rawA, err := os.ReadFile(fileA)
	if err != nil {
		t.Fatalf("ReadFile(a.conf): %v", err)
	}
	updatedA := strings.Replace(string(rawA), "HostName 10.66.1.30\n  Port 22", "HostName 10.66.1.31\n  Port 2200", 1)
	mustWriteTextFile(t, fileA, updatedA)

	res := runCLIConfigImportJSON(t, ctx, rootCfg, "--follow-includes", "--sync")
	if !res.OK || !res.Applied || res.Report.UpdateCount == 0 {
		t.Fatalf("步骤4 同步更新 manual-keep 失配: %+v", res)
	}
	gAfter := loadGraphFromDisk(t, ctx, xopsHome)
	got := mustFindNodeByID(t, gAfter, "manual-keep")
	gotHost := mustFindHostByID(t, gAfter, got.HostRef().String())
	if gotHost.Endpoint().String() != "10.66.1.31:2200" {
		t.Fatalf("步骤4 manual-keep 端点未同步更新: got=%s", gotHost.Endpoint())
	}
	if iid, ok := got.IdentityRef().Get(); !ok || iid.String() != "id-manual" {
		t.Fatalf("步骤4 手工改绑 IdentityRef 未保留: (%v, %v)", iid, ok)
	}
	if len(got.Profiles()) != 1 || got.Profiles()[0].String() != "prof-keep" || got.Description() != "manual-desc" {
		t.Fatalf("步骤4 Profiles/Description 未保留: profiles=%v desc=%q", got.Profiles(), got.Description())
	}
	assertNodeHasTagAndAlias(t, got, "manual-tag", "mk-alias")
}

func assertSyncStep5BareIPRenameStableReconcile(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, rootCfg, fileA, bareNodeID string) {
	t.Helper()
	runCLIMustOK(t, ctx, "hosts", "rename-node", bareNodeID, "edge-renamed", "--json")

	rawA, err := os.ReadFile(fileA)
	if err != nil {
		t.Fatalf("ReadFile(a.conf): %v", err)
	}
	updatedA := strings.Replace(string(rawA), "Host 10.66.1.40\n  Port 22", "Host 10.66.1.40\n  Port 2240", 1)
	mustWriteTextFile(t, fileA, updatedA)

	res := runCLIConfigImportJSON(t, ctx, rootCfg, "--follow-includes", "--sync")
	if !res.OK || !res.Applied || res.Report.AddCount != 0 || res.Report.UpdateCount == 0 {
		t.Fatalf("步骤5 裸 IP 重命名后同步期望无新增仅更新: %+v", res)
	}
	gAfter := loadGraphFromDisk(t, ctx, xopsHome)
	if len(gAfter.Nodes()) != 5 || nodeExistsInGraph(gAfter, bareNodeID) {
		t.Fatalf("步骤5 不得重新创建旧 ssh-<8hex> 节点: count=%d oldExists=%v", len(gAfter.Nodes()), nodeExistsInGraph(gAfter, bareNodeID))
	}
	renNode := mustFindNodeByID(t, gAfter, "edge-renamed")
	renHost := mustFindHostByID(t, gAfter, renNode.HostRef().String())
	if renHost.Endpoint().Port() != 2240 {
		t.Fatalf("步骤5 edge-renamed 端口期望更新为 2240，实际=%d", renHost.Endpoint().Port())
	}
}

func assertSyncStep6VaultSecretsProtectedOnPrune(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, rootCfg, fileA string) {
	t.Helper()
	gBefore := loadGraphFromDisk(t, ctx, xopsHome)
	vNode := mustFindNodeByID(t, gBefore, "vault-node")
	vIdentID, _ := vNode.IdentityRef().Get()

	// 给同步节点绑定提权密码引用，并把同步身份转为带 Vault 密码引用。
	runCLIMustOK(t, ctx,
		"hosts", "update-node", "--id", "vault-node",
		"--host", vNode.HostRef().String(), "--identity", vIdentID.String(),
		"--privilege", "sudo", "--priv-password-ref", "offline/vault-node-sudo", "--json",
	)
	runCLIMustOK(t, ctx,
		"hosts", "update-identity", "--id", vIdentID.String(),
		"--user", "vaultuser", "--auth-kind", "password", "--password-ref", "offline/vault-id-pw", "--json",
	)

	// 从 OpenSSH 源中删除 vault-node 后执行 --sync --prune：必须受 Vault 冲突保护，绝不误删。
	rawA, err := os.ReadFile(fileA)
	if err != nil {
		t.Fatalf("ReadFile(a.conf): %v", err)
	}
	withoutVault := strings.Replace(string(rawA), "Host vault-node\n  HostName 10.66.1.20\n  Port 22\n  User vaultuser\n\n", "", 1)
	mustWriteTextFile(t, fileA, withoutVault)

	// 1) --plan 预检精确报告节点与身份均受 entity_has_vault_secrets 冲突保护。
	planRes := runCLIConfigImportJSON(t, ctx, rootCfg, "--follow-includes", "--sync", "--prune", "--plan")
	if !planRes.OK || planRes.Report.ConflictCount == 0 ||
		!hasImportConflictEntry(planRes.Report.Entries, "node", "vault-node", "entity_has_vault_secrets") ||
		!hasImportConflictEntry(planRes.Report.Entries, "identity", vIdentID.String(), "entity_has_vault_secrets") {
		t.Fatalf("步骤6 --plan 携带 Vault 凭据实体裁剪必须报 Conflict entity_has_vault_secrets: %+v", planRes.Report)
	}
	// 2) 实际执行 --sync --prune 严格 fail-closed 拒绝写盘（import_conflict），零误删。
	docBefore, _ := loadDocumentAndSnapFromDisk(t, ctx, xopsHome)
	var outBuf, errBuf bytes.Buffer
	code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", "--format", "openssh", "--file", rootCfg,
		"--follow-includes", "--sync", "--prune", "--json",
	}, strings.NewReader(""), &outBuf, &errBuf)
	if code == 0 || !strings.Contains(outBuf.String(), `"import_conflict"`) {
		t.Fatalf("步骤6 存在 Vault 冲突时执行 --prune 必须返回 import_conflict: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	docAfter, snapAfter := loadDocumentAndSnapFromDisk(t, ctx, xopsHome)
	gAfter := snapAfter.Graph()
	if docAfter.Revision != docBefore.Revision || !nodeExistsInGraph(gAfter, "vault-node") || !identExistsInGraph(gAfter, vIdentID.String()) {
		t.Fatalf("步骤6 受保护的 Vault 节点与身份绝不得被裁剪或改写: rev %d->%d node=%v ident=%v",
			docBefore.Revision, docAfter.Revision, nodeExistsInGraph(gAfter, "vault-node"), identExistsInGraph(gAfter, vIdentID.String()))
	}
}

func assertSyncStep7EmptySourceFailClosed(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, rootCfg string) {
	t.Helper()
	docBefore, snapBefore := loadDocumentAndSnapFromDisk(t, ctx, xopsHome)
	mustWriteTextFile(t, rootCfg, "# empty source with wildcard only\nHost *\n  ServerAliveInterval 30\n")

	for _, extra := range [][]string{
		{"--follow-includes", "--sync"},
		{"--follow-includes", "--sync", "--prune"},
	} {
		args := append([]string{"--lang", "en", "config", "import", "--format", "openssh", "--file", rootCfg, "--json"}, extra...)
		var outBuf, errBuf bytes.Buffer
		if code := runProcessWithContext(ctx, args, strings.NewReader(""), &outBuf, &errBuf); code == 0 {
			t.Fatalf("步骤7 空源导入(%v) 必须 fail-closed 返回非零退出码: stdout=%q", extra, outBuf.String())
		}
	}
	docAfter, snapAfter := loadDocumentAndSnapFromDisk(t, ctx, xopsHome)
	if docAfter.Revision != docBefore.Revision || len(snapAfter.Graph().Nodes()) != len(snapBefore.Graph().Nodes()) {
		t.Fatalf("步骤7 空源导入失败后资产图不得变更: rev %d->%d nodes %d->%d",
			docBefore.Revision, docAfter.Revision, len(snapBefore.Graph().Nodes()), len(snapAfter.Graph().Nodes()))
	}
}

func runCLIConfigImportJSON(t *testing.T, ctx context.Context, filePath string, extra ...string) cliImportApplyJSON {
	t.Helper()
	args := append([]string{"--lang", "en", "config", "import", "--format", "openssh", "--file", filePath, "--json"}, extra...)
	var outBuf, errBuf bytes.Buffer
	if code := runProcessWithContext(ctx, args, strings.NewReader(""), &outBuf, &errBuf); code != 0 {
		t.Fatalf("config import %v 失败: code=%d stdout=%q stderr=%q", extra, code, outBuf.String(), errBuf.String())
	}
	var parsed cliImportApplyJSON
	if err := jsonv2.Unmarshal(outBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("Unmarshal config import JSON 失败: %v raw=%q", err, outBuf.String())
	}
	return parsed
}

func runCLIMustOK(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	if code := runProcessWithContext(ctx, args, strings.NewReader(""), &outBuf, &errBuf); code != 0 {
		t.Fatalf("CLI %v 失败: code=%d stdout=%q stderr=%q", args, code, outBuf.String(), errBuf.String())
	}
	return outBuf.String()
}

func loadDocumentAndSnapFromDisk(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir) (store.ConfigDocument, ports.InventorySnapshot) {
	t.Helper()
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(), RootDir: xopsHome,
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	doc, snap, err := invStore.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument: %v", err)
	}
	return doc, snap
}

func loadGraphFromDisk(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir) inventory.Graph {
	t.Helper()
	_, snap := loadDocumentAndSnapFromDisk(t, ctx, xopsHome)
	return snap.Graph()
}

func mustWriteTextFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

func mustFindNodeByID(t *testing.T, g inventory.Graph, id string) (z inventory.Node) {
	t.Helper()
	for _, n := range g.Nodes() {
		if n.ID().String() == id {
			return n
		}
	}
	t.Fatalf("资产图中未找到节点 %q", id)
	return z
}

func mustFindHostByID(t *testing.T, g inventory.Graph, id string) (z inventory.Host) {
	t.Helper()
	for _, h := range g.Hosts() {
		if h.ID().String() == id {
			return h
		}
	}
	t.Fatalf("资产图中未找到主机 %q", id)
	return z
}

func nodeExistsInGraph(g inventory.Graph, id string) bool {
	return slices.ContainsFunc(g.Nodes(), func(n inventory.Node) bool { return n.ID().String() == id })
}

func hostExistsInGraph(g inventory.Graph, id string) bool {
	return slices.ContainsFunc(g.Hosts(), func(h inventory.Host) bool { return h.ID().String() == id })
}

func identExistsInGraph(g inventory.Graph, id string) bool {
	return slices.ContainsFunc(g.Identities(), func(i inventory.Identity) bool { return i.ID().String() == id })
}

func findSingleSSHPrefixedNodeID(t *testing.T, g inventory.Graph) string {
	t.Helper()
	for _, n := range g.Nodes() {
		if strings.HasPrefix(n.ID().String(), "ssh-") {
			return n.ID().String()
		}
	}
	t.Fatal("未找到裸 IP 重映射的 ssh-<8hex> 节点")
	return ""
}

func hasImportWarningCode(warnings []inventory.ImportWarning, code string) bool {
	return slices.ContainsFunc(warnings, func(w inventory.ImportWarning) bool { return w.Code() == code })
}

func hasImportConflictEntry(entries []inventory.ImportEntry, kind, id, reason string) bool {
	return slices.ContainsFunc(entries, func(e inventory.ImportEntry) bool {
		return e.Action == inventory.ImportActionConflict && e.AssetKind == kind && e.AssetID == id && e.Reason == reason
	})
}

func assertNodeHasTagAndAlias(t *testing.T, n inventory.Node, wantTag, wantAlias string) {
	t.Helper()
	hasTag := slices.ContainsFunc(n.Tags(), func(tg inventory.Tag) bool { return tg.String() == wantTag })
	hasAlias := slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == wantAlias })
	if !hasTag || !hasAlias {
		t.Fatalf("节点 %s 缺少手工保留字段: hasTag(%s)=%v hasAlias(%s)=%v", n.ID(), wantTag, hasTag, wantAlias, hasAlias)
	}
}

func sameCleanSlashPath(a, b string) bool {
	return filepath.ToSlash(filepath.Clean(a)) == filepath.ToSlash(filepath.Clean(b))
}
