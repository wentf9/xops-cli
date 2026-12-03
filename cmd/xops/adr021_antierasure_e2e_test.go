package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type antiErasureExpectation struct {
	wantJumpHop       string
	wantProfPrivRef   string
	wantSyncHostID    string
	wantSyncIdentIDs  []string
	wantSyncNodeID    string
	wantNodeProfiles  []string
	wantDefaultIdent  string
	wantAdHocRuleCnt  int
	wantProfileNames  []string
	wantSyncSourceKey string
}

// TestADR021_AntiErasure_CLIVaultProbeRenameStoreE2E 覆盖 R-B6 全仓防静默擦除清单 #1/#6/#7/#8/#10：
// 构造同时包含顶层 adhoc_rules、default_identity、profiles（含 Proxy/Privilege/PrivilegePasswordRef）与
// 带 sync_source 实体的真实 config.yaml，依次执行：
//  1. #1 CLI vault enroll-password --replace 与 vault set-node-privilege；
//  2. #7 CLI hosts probe --save；
//  3. #8 CLI hosts update-host / update-identity / update-node；
//  4. #6 CLI hosts rename-node（级联重写 Profile.Proxy）；
//  5. #10 store.YAMLInventoryStore.CommitCAS 与 SyncVaultUnlockMode 同步；
//
// 每步均从真实磁盘重读校验 AdHocRules、Profiles、DefaultIdentity、SyncSource 零静默擦除。
func TestADR021_AntiErasure_CLIVaultProbeRenameStoreE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_anti1", "off_anti", "anti1.key", map[string]string{
		"prof_sudo": "prof-sudo-secret",
		"node_pw":   "init-node-pw",
	})
	writeConfigYAML(t, xopsHome, buildAntiErasurePart1ConfigYAML(kfPath))

	exp := antiErasureExpectation{
		wantJumpHop:       "bastion-old",
		wantProfPrivRef:   "off_anti/prof_sudo",
		wantSyncHostID:    "h-sync",
		wantSyncIdentIDs:  []string{"id-sync-pw", "id-sync-agent"},
		wantSyncNodeID:    "node-sync",
		wantNodeProfiles:  []string{"prof-chain"},
		wantDefaultIdent:  "id-default",
		wantAdHocRuleCnt:  2,
		wantProfileNames:  []string{"prof-adhoc", "prof-chain"},
		wantSyncSourceKey: "/etc/ssh/root_config",
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "seed", exp)

	// #1: CLI vault enroll-password --replace 与 vault set-node-privilege。
	assertAntiErasureStep1VaultEnroll(t, ctx, xopsHome, exp)

	// #7: CLI hosts probe --save。
	assertAntiErasureStep7HostsProbeSave(t, ctx, xopsHome, exp)

	// #8: CLI hosts update-host / update-identity / update-node。
	assertAntiErasureStep8HostsUpdateAll(t, ctx, xopsHome, exp)

	// #6: CLI hosts rename-node bastion-old -> bastion-new（验证级联 Profile.Proxy）。
	runCLIMustOK(t, ctx, "hosts", "rename-node", "bastion-old", "bastion-new", "--cascade-refs", "--json")
	exp.wantJumpHop = "bastion-new"
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step6_rename_node", exp)

	// #10: store CAS commitLocked 与 SyncVaultUnlockMode 往返同步。
	assertAntiErasureStep10StoreCASAndUnlockSync(t, ctx, xopsHome, kfPath, exp)
	assertZeroRemainingLocks(t, xopsHome)
}

func buildAntiErasurePart1ConfigYAML(kfPath string) string {
	return fmt.Sprintf(`version: 2
revision: 1
vault:
  default_store: off_anti
  stores:
    off_anti:
      kind: offline_aead
      path: vault_anti1
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
adhoc_rules:
  - name: rule-cidr
    cidrs: ["10.70.0.0/16"]
    profile: prof-adhoc
  - name: rule-domain
    domains: ["anti.internal"]
    profile: prof-adhoc
inventory:
  default_identity: id-default
  known_stores: [off_anti]
  profiles:
    prof-adhoc:
      identity: id-default
      tags: [adhoc-keep]
    prof-chain:
      proxy:
        kind: jump
        hops: [bastion-old]
      privilege:
        method: sudo
        non_interactive: true
      privilege_password_ref:
        store: off_anti
        item: prof_sudo
      tags: [chain-keep]
  hosts:
    h-bastion:
      address: 10.70.0.1
      port: 22
    h-sync:
      address: 10.70.1.10
      port: 22
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: h-sync
        origin_file: "/etc/ssh/conf.d/app.conf"
  identities:
    id-default:
      user: defops
      auth:
        kind: agent
    id-sync-pw:
      user: pwops
      auth:
        kind: password
        password_ref:
          store: off_anti
          item: node_pw
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: id-sync-pw
    id-sync-agent:
      user: agops
      auth:
        kind: agent
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: id-sync-agent
  nodes:
    bastion-old:
      host: h-bastion
      identity: id-default
    node-sync:
      host: h-sync
      identity: id-sync-pw
      profiles: [prof-chain]
      privilege:
        method: sudo
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: node-sync
        origin_file: "/etc/ssh/conf.d/app.conf"
`, filepath.ToSlash(kfPath))
}

func assertAntiErasureStep1VaultEnroll(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, exp antiErasureExpectation) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	// 1a) vault enroll-password --replace 替换带 SyncSource 身份 id-sync-pw。
	runInteractiveVaultCLI(t, ctx, cat, "new-enrolled-pass\n",
		[]string{"enroll-password", "--id", "id-sync-pw", "--user", "pwops", "--ref", "off_anti/node_pw_v2", "--replace", "--json"},
	)
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step1a_enroll_password", exp)

	// 1b) vault set-node-privilege 为带 Profiles+SyncSource 的节点 node-sync 绑定提权密码。
	runInteractiveVaultCLI(t, ctx, cat, "new-node-priv-pass\n",
		[]string{"set-node-privilege", "--node", "node-sync", "--ref", "off_anti/node_priv_v2", "--json"},
	)
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step1b_set_node_privilege", exp)
	g := loadGraphFromDisk(t, ctx, xopsHome)
	n := mustFindNodeByID(t, g, "node-sync")
	if pRef, ok := n.PrivilegePasswordRef().Get(); !ok || pRef.String() != "off_anti/node_priv_v2" {
		t.Fatalf("set-node-privilege 未落盘绑定提权密码引用: (%v, %v)", pRef, ok)
	}
}

func runInteractiveVaultCLI(t *testing.T, ctx context.Context, cat *i18n.Catalog, input string, args []string) {
	t.Helper()
	eng, cleanup := wireInteractiveVaultEngineForTest(t, ctx, input)
	defer cleanup()

	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(input), Stdout: &outBuf, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Runner: eng, Close: func(context.Context) error { return nil }}, nil
		},
	}
	if code := cmdasset.RunVault(ctx, rt, args); code != clikit.ExitOK {
		t.Fatalf("RunVault(%v) 失败: code=%d stdout=%q stderr=%q", args, code, outBuf.String(), errBuf.String())
	}
}

func wireInteractiveVaultEngineForTest(t *testing.T, ctx context.Context, input string) (*engine.Engine, func()) {
	t.Helper()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	// 用可交互 StreamInteraction 重建共享同一真实 Store/Vault/Audit 的 Engine，使 RunVault 交互式采集口令走全链路 CAS。
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In: strings.NewReader(input), Out: io.Discard, Interactive: true,
	})
	if err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("NewStreamInteraction: %v", err)
	}
	cfg := rt.engineCfg
	cfg.Interaction = ui
	if err := rt.engine.Close(ctx); err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("close initial engine: %v", err)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("engine.New(interactive): %v", err)
	}
	rt.engine = eng
	return eng, func() {
		_ = eng.Close(ctx)
		_ = rt.Close(ctx)
	}
}

func assertAntiErasureStep7HostsProbeSave(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, exp antiErasureExpectation) {
	t.Helper()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(probe): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	posixRes, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterBash, OSFamily: "linux", ProbeStage: 1,
	})
	if err != nil {
		t.Fatalf("NewShellProbeResult: %v", err)
	}
	cliRT, outBuf, errBuf := newProbeOverrideCLIRuntime(rt.engine, cat, posixRes, engine.PrivilegeMethodSudo)
	if code := cmdasset.RunHosts(ctx, cliRT, []string{"probe", "node-sync", "--save", "--json"}); code != clikit.ExitOK {
		t.Fatalf("hosts probe --save 失败: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step7_hosts_probe_save", exp)
	n := mustFindNodeByID(t, loadGraphFromDisk(t, ctx, xopsHome), "node-sync")
	if lp, ok := n.Execution().Get(); !ok || lp.Dialect() != execution.DialectPOSIX {
		t.Fatalf("step7 hosts probe --save 未保存 Execution: (%+v, %v)", lp, ok)
	}
}

func assertAntiErasureStep8HostsUpdateAll(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, exp antiErasureExpectation) {
	t.Helper()
	runCLIMustOK(t, ctx, "hosts", "update-host", "--id", "h-sync", "--address", "10.70.1.11:2222", "--desc", "updated-host", "--json")
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step8a_update_host", exp)

	runCLIMustOK(t, ctx, "hosts", "update-identity", "--id", "id-sync-agent", "--user", "agops2", "--auth-kind", "agent", "--desc", "updated-ident", "--json")
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step8b_update_identity", exp)

	runCLIMustOK(t, ctx, "hosts", "update-node", "--id", "node-sync", "--host", "h-sync", "--identity", "id-sync-pw", "--tags", "updated-tag", "--desc", "updated-node", "--json")
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step8c_update_node", exp)
}

func assertAntiErasureStep10StoreCASAndUnlockSync(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, kfPath string, exp antiErasureExpectation) {
	t.Helper()
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(), RootDir: xopsHome,
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	_, snap, err := invStore.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(before CAS): %v", err)
	}
	if _, err := invStore.CommitCAS(ctx, snap.Revision(), snap.Graph()); err != nil {
		t.Fatalf("CommitCAS: %v", err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step10a_store_cas", exp)

	if err := invStore.SyncVaultUnlockMode(ctx, "off_anti", ports.VaultUnlockModePassphrase, ""); err != nil {
		t.Fatalf("SyncVaultUnlockMode(passphrase): %v", err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step10b_unlock_passphrase", exp)

	if err := invStore.SyncVaultUnlockMode(ctx, "off_anti", ports.VaultUnlockModeKeyFile, filepath.ToSlash(kfPath)); err != nil {
		t.Fatalf("SyncVaultUnlockMode(key_file): %v", err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step10c_unlock_keyfile", exp)
}

// assertAntiErasureDiskInvariants 从真实磁盘重读 config.yaml，断言全部 ADR-021 顶层字段、模板与 SyncSource 零静默擦除。
func assertAntiErasureDiskInvariants(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir, stage string, exp antiErasureExpectation) {
	t.Helper()
	doc, snap := loadDocumentAndSnapFromDisk(t, ctx, xopsHome)
	g := snap.Graph()
	if len(doc.AdHocRules) != exp.wantAdHocRuleCnt {
		t.Fatalf("[%s] 顶层 adhoc_rules 被擦除或篡改: got=%d want=%d", stage, len(doc.AdHocRules), exp.wantAdHocRuleCnt)
	}
	if defID, ok := g.DefaultIdentity().Get(); !ok || defID.String() != exp.wantDefaultIdent {
		t.Fatalf("[%s] inventory.default_identity 被擦除或篡改: got=(%v,%v) want=%s", stage, defID, ok, exp.wantDefaultIdent)
	}
	var gotProfs []string
	for _, p := range g.Profiles() {
		gotProfs = append(gotProfs, p.ID().String())
		if p.ID().String() == "prof-chain" {
			assertProfileChainPreserved(t, stage, p, exp.wantJumpHop, exp.wantProfPrivRef)
		}
	}
	slices.Sort(gotProfs)
	if !slices.Equal(gotProfs, exp.wantProfileNames) {
		t.Fatalf("[%s] inventory.profiles 集合失配: got=%v want=%v", stage, gotProfs, exp.wantProfileNames)
	}
	assertSyncSourcesPreserved(t, stage, g, exp)
}

func assertProfileChainPreserved(t *testing.T, stage string, p inventory.Profile, wantHop, wantPrivRef string) {
	t.Helper()
	if wantPrivRef != "" {
		if ref, ok := p.PrivilegePasswordRef().Get(); !ok || ref.String() != wantPrivRef {
			t.Fatalf("[%s] prof-chain.PrivilegePasswordRef 失配: got=(%v,%v) want=%s", stage, ref, ok, wantPrivRef)
		}
	}
	if !p.Privilege().IsSome() {
		t.Fatalf("[%s] prof-chain.Privilege 被静默擦除", stage)
	}
	if wantHop != "" {
		assertProxyJumpContainsHop(t, stage, p.Proxy(), wantHop)
	}
}

func assertProxyJumpContainsHop(t *testing.T, stage string, route option.ProxyRoute, wantHop string) {
	t.Helper()
	switch r := route.(type) {
	case *option.ProxyJumpChain:
		for _, hop := range r.Hops().Slice() {
			if hop.String() == wantHop {
				return
			}
		}
		t.Fatalf("[%s] prof-chain.Proxy 跳板链不含 %q: hops=%v", stage, wantHop, r.Hops().Slice())
	case *option.ProxyUnset, *option.ProxyDisabled, *option.ProxyCommandSpec, nil:
		t.Fatalf("[%s] prof-chain.Proxy 期望为 ProxyJumpChain(%s)，实际=%T", stage, wantHop, route)
	default:
		t.Fatalf("[%s] prof-chain.Proxy 未知变体: %T", stage, route)
	}
}

func assertSyncSourcesPreserved(t *testing.T, stage string, g inventory.Graph, exp antiErasureExpectation) {
	t.Helper()
	h := mustFindHostByID(t, g, exp.wantSyncHostID)
	if ss, ok := h.SyncSource().Get(); !ok || ss.SourceKey() != exp.wantSyncSourceKey {
		t.Fatalf("[%s] Host(%s).SyncSource 被擦除: (%+v, %v)", stage, exp.wantSyncHostID, ss, ok)
	}
	assertIdentitiesSyncSourcePreserved(t, stage, g, exp.wantSyncIdentIDs, exp.wantSyncSourceKey)
	n := mustFindNodeByID(t, g, exp.wantSyncNodeID)
	if ss, ok := n.SyncSource().Get(); !ok || ss.SourceKey() != exp.wantSyncSourceKey {
		t.Fatalf("[%s] Node(%s).SyncSource 被擦除: (%+v, %v)", stage, exp.wantSyncNodeID, ss, ok)
	}
	var gotNodeProfs []string
	for _, pid := range n.Profiles() {
		gotNodeProfs = append(gotNodeProfs, pid.String())
	}
	if !slices.Equal(gotNodeProfs, exp.wantNodeProfiles) {
		t.Fatalf("[%s] Node(%s).Profiles 被擦除: got=%v want=%v", stage, exp.wantSyncNodeID, gotNodeProfs, exp.wantNodeProfiles)
	}
}

func assertIdentitiesSyncSourcePreserved(t *testing.T, stage string, g inventory.Graph, ids []string, wantSourceKey string) {
	t.Helper()
	byID := make(map[string]inventory.Identity, len(g.Identities()))
	for _, id := range g.Identities() {
		byID[id.ID().String()] = id
	}
	for _, iid := range ids {
		id, ok := byID[iid]
		if !ok {
			t.Fatalf("[%s] Identity(%s) 缺失", stage, iid)
		}
		if ss, hasSS := id.SyncSource().Get(); !hasSS || ss.SourceKey() != wantSourceKey {
			t.Fatalf("[%s] Identity(%s).SyncSource 被擦除: (%+v, %v)", stage, iid, ss, hasSS)
		}
	}
}

func seedMultiItemKeyFileVault(
	t *testing.T,
	ctx context.Context,
	homeDir, xopsHome pathalg.LocalDir,
	vaultDirName, storeName, keyName string,
	items map[string]string,
) string {
	t.Helper()
	keyDir, err := homeDir.JoinComponent("keys")
	if err != nil {
		t.Fatalf("JoinComponent(keys): %v", err)
	}
	keyPath := writeOwnerOnlySecretFile(t, keyDir, keyName, random32Bytes(t))
	vDir, err := xopsHome.JoinComponent(vaultDirName)
	if err != nil {
		t.Fatalf("JoinComponent(%s): %v", vaultDirName, err)
	}
	rootFS := osfs.NewScopedRootFS()
	if err := rootFS.EnsureRoot(vDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(%s): %v", vaultDirName, err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS: rootFS, RootDir: vDir, Entropy: sys.NewCryptoEntropy(), Clock: sys.NewSystemClock(),
		StoreNames: []string{storeName}, UnlockMode: offline.UnlockModeKeyFile,
		KeyFile: offline.KeyFileSpec{ScopedFS: rootFS, RootDir: keyDir, FileName: mustRootedDest(t, keyName)},
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	defer func() { _ = v.Lock(context.Background()) }()
	if err := v.InitWithKeyFile(ctx); err != nil {
		t.Fatalf("InitWithKeyFile: %v", err)
	}
	for k, val := range items {
		ref, rErr := secret.NewRef(storeName, k)
		if rErr != nil {
			t.Fatalf("secret.NewRef(%s/%s): %v", storeName, k, rErr)
		}
		if pErr := secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
			return v.PutAndVerify(ctx, ref, box)
		}); pErr != nil {
			t.Fatalf("PutAndVerify(%s): %v", k, pErr)
		}
	}
	return keyPath
}
