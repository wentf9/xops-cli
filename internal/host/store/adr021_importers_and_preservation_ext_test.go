package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TestTCKFileFormatImporterSuite_OpenSSH 验证带 ReadFS/ScopedFS 的 OpenSSHImporter 完整通过 core/ports/tck FileFormatImporter 契约套件。
func TestTCKFileFormatImporterSuite_OpenSSH(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootRaw := filepath.Join(dir, "config")
	childRaw := filepath.Join(confDir, "prod.conf")
	if err := os.WriteFile(rootRaw, []byte("Include conf.d/*.conf\nHost bastion\n  HostName 198.51.100.1\n  User ops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childRaw, []byte("Host web-01\n  HostName 198.51.100.10\n  User deploy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	validPath, err := pathalg.ParseLocalSourcePath(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	missingPath, err := pathalg.ParseLocalSourcePath(filepath.Join(dir, "missing.conf"))
	if err != nil {
		t.Fatal(err)
	}
	symPath := tryCreateSymlinkSource(t, rootRaw, filepath.Join(dir, "config.link"))
	tck.RunFileFormatImporterSuite(t, tck.FileFormatImporterFixture{
		NewImporter: func(t *testing.T) ports.FileFormatImporter {
			imp, iErr := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{
				ReadFS:   osfs.NewOperatorReadFS(),
				ScopedFS: osfs.NewScopedRootFS(),
				HomeDir:  dir,
			})
			if iErr != nil {
				t.Fatalf("NewOpenSSHImporter: %v", iErr)
			}
			return imp
		},
		ValidPath:          validPath,
		InvalidPath:        algebraic.Some(missingPath),
		FollowIncludesPath: algebraic.Some(validPath),
		SymlinkPath:        symPath,
		SyncSourceKey:      "tck-openssh-root",
	})
}

// TestTCKFileFormatImporterSuite_CSV 验证带 ReadFS 的 CSVImporter 完整通过 core/ports/tck FileFormatImporter 契约套件。
func TestTCKFileFormatImporterSuite_CSV(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	csvRaw := filepath.Join(dir, "fleet.csv")
	if err := os.WriteFile(csvRaw, []byte("name,address,port,user,tags\nweb-01,192.0.2.10,22,deploy,prod;web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	validPath, err := pathalg.ParseLocalSourcePath(csvRaw)
	if err != nil {
		t.Fatal(err)
	}
	missingPath, err := pathalg.ParseLocalSourcePath(filepath.Join(dir, "missing.csv"))
	if err != nil {
		t.Fatal(err)
	}
	symPath := tryCreateSymlinkSource(t, csvRaw, filepath.Join(dir, "fleet.link.csv"))
	tck.RunFileFormatImporterSuite(t, tck.FileFormatImporterFixture{
		NewImporter: func(t *testing.T) ports.FileFormatImporter {
			imp, iErr := store.NewCSVImporter(store.CSVImporterSpec{
				ReadFS: osfs.NewOperatorReadFS(),
			})
			if iErr != nil {
				t.Fatalf("NewCSVImporter: %v", iErr)
			}
			return imp
		},
		ValidPath:     validPath,
		InvalidPath:   algebraic.Some(missingPath),
		SymlinkPath:   symPath,
		SyncSourceKey: "tck-csv-root",
	})
}

// TestImporters_StreamEmptySourceNameAndMissingReadFSFailClosed 验证：
//  1. 未注入 ReadFS 时，OpenSSHImporter 与 CSVImporter 的 ImportFile 均返回包装 ports.ErrUnsupported 的双语错误；
//  2. 流式 Import 传入 sourceName=="" 时全部实体保持 SyncSource==None（对接无作用域 AddOnly）；
//     传入非空 sourceName 时打上规范 SyncSource，传入非法纯空白/控制字符 sourceName 失败关闭。
func TestImporters_StreamEmptySourceNameAndMissingReadFSFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
	dummyPath, err := pathalg.ParseLocalSourcePath(filepath.Join(t.TempDir(), "source"))
	if err != nil {
		t.Fatal(err)
	}

	sshImp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}
	csvImp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 未注入 ReadFS -> ImportFile 返回 ports.ErrUnsupported 且满足双语渲染等价。
	for _, imp := range []ports.FileFormatImporter{sshImp, csvImp} {
		_, fErr := ports.ImportFromFile(ctx, imp, dummyPath, ports.DefaultFileImportOptions())
		if !errors.Is(fErr, ports.ErrUnsupported) {
			t.Fatalf("%s 未注入 ReadFS ImportFile 返回 %v, 期望 ErrUnsupported", imp.Format(), fErr)
		}
		assertBilingualErrorRender(t, enLoc, zhLoc, fErr)
	}

	// 2. 流式 sourceName == "" -> SyncSource == None；非空 -> 正确 SyncSource；纯空白 -> ErrInvalidArgument。
	bSSHNone, err := sshImp.Import(ctx, "", strings.NewReader("Host web1\n  HostName 192.0.2.1\n  User ops\n"))
	if err != nil {
		t.Fatalf("OpenSSH Import(empty sourceName): %v", err)
	}
	assertBundleSyncSourceNone(t, bSSHNone)

	bCSVNone, err := csvImp.Import(ctx, "", strings.NewReader("name,address,port,user\nweb1,192.0.2.1,22,ops\n"))
	if err != nil {
		t.Fatalf("CSV Import(empty sourceName): %v", err)
	}
	assertBundleSyncSourceNone(t, bCSVNone)

	bCSVScoped, err := csvImp.Import(ctx, "fleet-scope", strings.NewReader("name,address,port,user\nweb1,192.0.2.1,22,ops\n"))
	if err != nil {
		t.Fatalf("CSV Import(scoped): %v", err)
	}
	assertBundleEntitiesSyncSource(t, bCSVScoped, "csv", "fleet-scope", "web1", "fleet-scope")

	if _, err := sshImp.Import(ctx, "   ", strings.NewReader("Host a\n  HostName 192.0.2.1\n  User ops\n")); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("OpenSSH 空白 sourceName 期望 ErrInvalidArgument, 实际=%v", err)
	}
	if _, err := csvImp.Import(ctx, "bad\x00scope", strings.NewReader("name,address,port,user\na,192.0.2.1,22,ops\n")); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("CSV 控制字符 sourceName 期望 ErrInvalidArgument, 实际=%v", err)
	}
}

func assertBundleSyncSourceNone(t *testing.T, b inventory.ImportBundle) {
	t.Helper()
	for _, h := range b.Hosts() {
		if h.SyncSource().IsSome() {
			t.Fatalf("Host %s 期望 SyncSource==None", h.ID())
		}
	}
	for _, id := range b.Identities() {
		if id.SyncSource().IsSome() {
			t.Fatalf("Identity %s 期望 SyncSource==None", id.ID())
		}
	}
	for _, n := range b.Nodes() {
		if n.SyncSource().IsSome() {
			t.Fatalf("Node %s 期望 SyncSource==None", n.ID())
		}
	}
}

func assertBundleEntitiesSyncSource(t *testing.T, b inventory.ImportBundle, wantFmt, wantKey, wantExtID, wantOrigin string) {
	t.Helper()
	check := func(kind string, opt algebraic.Option[inventory.SyncSource]) {
		ss, ok := opt.Get()
		if !ok || ss.Format() != wantFmt || ss.SourceKey() != wantKey || ss.ExternalID() != wantExtID || ss.OriginFile() != wantOrigin {
			t.Fatalf("%s SyncSource 失配: got=(%+v,%v) want=(%s,%s,%s,%s)", kind, ss, ok, wantFmt, wantKey, wantExtID, wantOrigin)
		}
	}
	check("host", b.Hosts()[0].SyncSource())
	check("identity", b.Identities()[0].SyncSource())
	check("node", b.Nodes()[0].SyncSource())
}

// TestOpenSSHImporter_FileFollowIncludesDiagnosticsAndSyncPrune 验证 ADR-021 §5.5 & R-B8 全链路：
//  1. FollowIncludes=false 跳过 Include 并发射 include_not_followed 双语告警；
//  2. FollowIncludes=true 递归展开 glob 与 ~/ Include，跨文件聚合 Canonicalize*/Match canonical/Match exec 诊断，
//     所有实体统一挂规范根 SourceKey 同时保留各自精准 OriginFile；
//  3. 删除子文件 + 重命名裸 IP 节点 + 节点加手工标签后再次同步（ImportSyncPrune），
//     验证裸 IP 按稳定 ExternalID 命中重命名节点、手工字段完整保留、已删子文件节点与孤儿实体干净裁剪；
//  4. 空源（0 可导入节点）、缺失根文件、循环 Include 与符号链接均 fail-closed。
func TestOpenSSHImporter_FileFollowIncludesDiagnosticsAndSyncPrune(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	homeSSH := filepath.Join(dir, "home", ".ssh")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(homeSSH, 0o700); err != nil {
		t.Fatal(err)
	}

	rootRaw := filepath.Join(dir, "config")
	prodRaw := filepath.Join(confDir, "01-prod.conf")
	tempRaw := filepath.Join(confDir, "02-temp.conf")
	homeRaw := filepath.Join(homeSSH, "extra.conf")

	rootCfg := `Include conf.d/*.conf
Include ~/.ssh/extra.conf
CanonicalizeHostname yes

Host 10.0.0.1
  User root
  Port 2201
`
	prodCfg := `Match exec "echo nope"
  Port 9999

Host web-01
  HostName 198.51.100.10
  User deploy
  ProxyJump 10.0.0.1
`
	tempCfg := `Match canonical all
  Port 9998

Host ephemeral-01
  HostName 198.51.100.99
  User ops
`
	homeCfg := `Host home-box
  HostName 198.51.100.50
  User admin
`
	writeTestFiles(t, map[string]string{
		rootRaw: rootCfg,
		prodRaw: prodCfg,
		tempRaw: tempCfg,
		homeRaw: homeCfg,
	})

	rootPath, err := pathalg.ParseLocalSourcePath(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	imp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{
		ReadFS:   osfs.NewOperatorReadFS(),
		ScopedFS: osfs.NewScopedRootFS(),
		HomeDir:  filepath.Join(dir, "home"),
	})
	if err != nil {
		t.Fatal(err)
	}

	assertOpenSSHNoFollowIncludes(t, ctx, imp, rootPath)
	bFollow := assertOpenSSHFollowIncludesAndDiagnostics(t, ctx, imp, rootPath, prodRaw, homeRaw)
	assertOpenSSHSyncPruneAfterChildDeleteAndRename(t, ctx, imp, rootPath, bFollow, prodRaw, tempRaw)
	assertOpenSSHFileFailClosedEdges(t, ctx, imp, dir)
}

func assertOpenSSHNoFollowIncludes(t *testing.T, ctx context.Context, imp *store.OpenSSHImporter, rootPath pathalg.LocalSourcePath) {
	t.Helper()
	bNoFollow, err := imp.ImportFile(ctx, rootPath, ports.DefaultFileImportOptions())
	if err != nil {
		t.Fatalf("ImportFile(FollowIncludes=false): %v", err)
	}
	if len(bNoFollow.Nodes()) != 1 {
		t.Fatalf("FollowIncludes=false 应仅导入根文件 1 节点，实际=%d", len(bNoFollow.Nodes()))
	}
	verifyOpenSSHImportWarnings(t, bNoFollow.Warnings(), []string{"include_not_followed", "canonicalize_option_ignored", "ip_alias_remapped"})
}

func assertOpenSSHFollowIncludesAndDiagnostics(
	t *testing.T, ctx context.Context, imp *store.OpenSSHImporter,
	rootPath pathalg.LocalSourcePath, prodRaw, homeRaw string,
) inventory.ImportBundle {
	t.Helper()
	followOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: true})
	if err != nil {
		t.Fatal(err)
	}
	bFollow, err := imp.ImportFile(ctx, rootPath, followOpts)
	if err != nil {
		t.Fatalf("ImportFile(FollowIncludes=true): %v", err)
	}
	if len(bFollow.Nodes()) != 4 {
		t.Fatalf("FollowIncludes=true 期望导入 4 节点，实际=%d", len(bFollow.Nodes()))
	}
	verifyOpenSSHImportWarnings(t, bFollow.Warnings(), []string{
		"canonicalize_option_ignored", "match_exec_ignored", "match_canonical_ignored", "ip_alias_remapped",
	})
	assertBundleWarningsBilingual(t, bFollow.Warnings())
	assertOpenSSHFollowNodeOrigins(t, bFollow.Nodes(), rootPath.String(), prodRaw, homeRaw)
	return bFollow
}

func assertBundleWarningsBilingual(t *testing.T, warnings []inventory.ImportWarning) {
	t.Helper()
	cat, _ := i18n.LoadCatalog()
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
	for _, w := range warnings {
		msg, ok := w.LocalizedMessage().Get()
		if !ok || !msg.IsValid() || enLoc.Render(msg) != w.Message() || strings.ContainsAny(zhLoc.Render(msg), "{}") {
			t.Fatalf("跨文件告警 %s 双语渲染异常: msg=%q zh=%q", w.Code(), w.Message(), zhLoc.Render(msg))
		}
	}
}

func assertOpenSSHFollowNodeOrigins(t *testing.T, nodes []inventory.Node, wantSourceKey, prodRaw, homeRaw string) {
	t.Helper()
	prodCanon, _ := pathalg.ParseLocalSourcePath(prodRaw)
	homeCanon, _ := pathalg.ParseLocalSourcePath(homeRaw)
	wantOriginByNode := map[string]string{
		"web-01":   prodCanon.String(),
		"home-box": homeCanon.String(),
	}
	for _, n := range nodes {
		if _, ok := n.Origin().(*inventory.OriginManaged); !ok {
			t.Fatalf("节点 %s 来源应为 OriginManaged: %T", n.ID(), n.Origin())
		}
		ss, ok := n.SyncSource().Get()
		if !ok || ss.Format() != "openssh" || ss.SourceKey() != wantSourceKey {
			t.Fatalf("节点 %s SourceKey 必须统一为规范根路径 %q: got=%+v", n.ID(), wantSourceKey, ss)
		}
		if wantOrigin, check := wantOriginByNode[n.ID().String()]; check && ss.OriginFile() != wantOrigin {
			t.Fatalf("%s OriginFile 失配: got=%q want=%q", n.ID(), ss.OriginFile(), wantOrigin)
		}
	}
}

func assertOpenSSHSyncPruneAfterChildDeleteAndRename(
	t *testing.T, ctx context.Context, imp *store.OpenSSHImporter,
	rootPath pathalg.LocalSourcePath, initial inventory.ImportBundle, prodRaw, tempRaw string,
) {
	t.Helper()
	// 构造初始资产图，并模拟用户将裸 IP 映射节点重命名为 corp-gw、给 web-01 增加手工 tag。
	g1 := buildGraphWithRenamedBareIPAndManualTag(t, initial)

	// 删除 02-temp.conf 并更新 01-prod.conf 中 web-01 的端口 -> 执行 ImportSyncPrune。
	if err := os.Remove(tempRaw); err != nil {
		t.Fatal(err)
	}
	updatedProd := "Host web-01\n  HostName 198.51.100.11\n  Port 2222\n  User deploy\n  ProxyJump 10.0.0.1\n"
	if err := os.WriteFile(prodRaw, []byte(updatedProd), 0o600); err != nil {
		t.Fatal(err)
	}
	followOpts, _ := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: true})
	bNext, err := imp.ImportFile(ctx, rootPath, followOpts)
	if err != nil {
		t.Fatalf("二次 ImportFile: %v", err)
	}
	scope, err := inventory.NewSyncScope("openssh", rootPath.String())
	if err != nil {
		t.Fatal(err)
	}
	planRes, err := inventory.ComputeImportPlan(g1, bNext, inventory.ImportPlanOptions{
		SyncMode:  inventory.ImportSyncPrune,
		SyncScope: algebraic.Some(scope),
	})
	if err != nil || planRes.Report.HasConflicts() {
		t.Fatalf("ComputeImportPlan(Prune) 异常: rep=%+v err=%v", planRes.Report, err)
	}
	if planRes.Report.PruneCount != 3 {
		t.Fatalf("删除 02-temp.conf 应裁剪 3 实体（node+host+identity），实际 PruneCount=%d entries=%+v", planRes.Report.PruneCount, planRes.Report.Entries)
	}
	g2, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: planRes.Hosts, Identities: planRes.Identities, Nodes: planRes.Nodes,
	})
	if err != nil {
		t.Fatalf("同步裁剪后 NewGraph 失败: %v", err)
	}
	if len(g2.Nodes()) != 3 {
		t.Fatalf("裁剪后应剩余 3 节点，实际=%d", len(g2.Nodes()))
	}
	webAfter := mustFindBundleNodeByID(t, g2.Nodes(), "web-01")
	if len(webAfter.Tags()) != 1 || webAfter.Tags()[0].String() != "manual-tag" {
		t.Fatalf("OpenSSH 同步必须保留用户手工 tag: %+v", webAfter.Tags())
	}
	// 验证 web-01 的 ProxyJump 自动重映射回重命名后的 corp-gw（因 10.0.0.1 ExternalID 命中 corp-gw）。
	jc, ok := webAfter.Proxy().(*option.ProxyJumpChain)
	if !ok || jc.Hops().Slice()[0].Host() != "corp-gw" {
		t.Fatalf("web-01 ProxyJump 应自动重映射为 corp-gw: %+v", webAfter.Proxy())
	}
}

func buildGraphWithRenamedBareIPAndManualTag(t *testing.T, b inventory.ImportBundle) inventory.Graph {
	t.Helper()
	manTag, _ := inventory.ParseTag("manual-tag")
	corpGWID, _ := inventory.ParseNodeID("corp-gw")
	nodes := make([]inventory.Node, 0, len(b.Nodes()))
	var origIPNodeID string
	for _, n := range b.Nodes() {
		if ss, ok := n.SyncSource().Get(); ok && ss.ExternalID() == "10.0.0.1" {
			origIPNodeID = n.ID().String()
		}
	}
	for _, n := range b.Nodes() {
		spec := inventory.NodeSpec{
			ID: n.ID(), HostRef: n.HostRef(), IdentityRef: n.IdentityRef(),
			Proxy: n.Proxy(), Options: n.Options(), Origin: n.Origin(), SyncSource: n.SyncSource(),
		}
		if n.ID().String() == origIPNodeID {
			spec.ID = corpGWID
		}
		if n.ID().String() == "web-01" {
			spec.Tags = []inventory.Tag{manTag}
			spec.Proxy, _ = option.ParseProxyJump("corp-gw")
		}
		rebuilt, err := inventory.NewNode(spec)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, rebuilt)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: b.Hosts(), Identities: b.Identities(), Nodes: nodes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func assertOpenSSHFileFailClosedEdges(t *testing.T, ctx context.Context, imp *store.OpenSSHImporter, dir string) {
	t.Helper()
	cat, _ := i18n.LoadCatalog()
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
	defOpts := ports.DefaultFileImportOptions()
	followOpts, _ := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: true})

	// 1. 空源（仅 Host *，0 可导入节点）-> KeyHostStoreOpenSSHFileNoNodes + ErrCorruptData。
	emptyFile := filepath.Join(dir, "empty.conf")
	if err := os.WriteFile(emptyFile, []byte("Host *\n  ServerAliveInterval 30\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyPath, _ := pathalg.ParseLocalSourcePath(emptyFile)
	if _, err := imp.ImportFile(ctx, emptyPath, defOpts); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("空源 ImportFile 返回 %v, 期望 ErrCorruptData", err)
	} else {
		assertBilingualErrorRender(t, enLoc, zhLoc, err)
	}

	// 2. 缺失根文件 -> ErrNotFound（KeyHostPathNotFound）。
	missingPath, _ := pathalg.ParseLocalSourcePath(filepath.Join(dir, "nope.conf"))
	if _, err := imp.ImportFile(ctx, missingPath, defOpts); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("缺失根文件 ImportFile 返回 %v, 期望 ErrNotFound", err)
	} else {
		assertBilingualErrorRender(t, enLoc, zhLoc, err)
	}

	// 3. 循环 Include -> ErrCorruptData + openssh.ErrIncludeCycle。
	cycA := filepath.Join(dir, "cyc_a.conf")
	cycB := filepath.Join(dir, "cyc_b.conf")
	writeTestFiles(t, map[string]string{
		cycA: "Include cyc_b.conf\nHost a\n  HostName 192.0.2.1\n  User ops\n",
		cycB: "Include cyc_a.conf\n",
	})
	cycPath, _ := pathalg.ParseLocalSourcePath(cycA)
	if _, err := imp.ImportFile(ctx, cycPath, followOpts); !errors.Is(err, ports.ErrCorruptData) || !errors.Is(err, openssh.ErrIncludeCycle) {
		t.Fatalf("循环 Include 返回 %v, 期望同时匹配 ErrCorruptData 与 ErrIncludeCycle", err)
	}

	// 4. 符号链接默认 SymlinkReject 失败关闭（在解析空源前即被拦截）。
	if symPath, ok := tryCreateSymlinkSource(t, emptyFile, filepath.Join(dir, "sym.conf")).Get(); ok {
		if _, err := imp.ImportFile(ctx, symPath, defOpts); !errors.Is(err, ports.ErrSymlinkRejected) {
			t.Fatalf("符号链接 ImportFile 返回 %v, 期望 ErrSymlinkRejected", err)
		}
	}
}

// TestImporters_RequestScopedSymlinkPolicy 验证 ADR-021 R-B9 请求级 SymlinkPolicy 单一事实源：
// 同一个 OpenSSHImporter / CSVImporter 实例在零构造期静态策略下，按单次请求的 FileImportOptions.SymlinkPolicy()：
//   - 默认 SymlinkReject 与 SymlinkContainedRelative 严格拒载根文件与递归 Include（直连/通配符）符号链接并返回 ports.ErrSymlinkRejected；
//   - SymlinkFollowOperatorSource 显式放行根文件及子 Include 符号链接并完整导入全部预期节点。
func TestImporters_RequestScopedSymlinkPolicy(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	verifyOpenSSHRequestScopedSymlinkPolicy(t, ctx)
	verifyCSVRequestScopedSymlinkPolicy(t, ctx)
}

func verifyOpenSSHRequestScopedSymlinkPolicy(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := t.TempDir()
	globDir := filepath.Join(dir, "symconf.d")
	if err := os.MkdirAll(globDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realSub := filepath.Join(dir, "real-sub.conf")
	realGlob := filepath.Join(dir, "real-glob.conf")
	directRootRaw := filepath.Join(dir, "root-direct.conf")
	globRootRaw := filepath.Join(dir, "root-glob.conf")
	bothRootRaw := filepath.Join(dir, "root-both.conf")
	writeTestFiles(t, map[string]string{
		realSub:       "Host sub-node\n  HostName 198.51.100.20\n  User deploy\n",
		realGlob:      "Host glob-node\n  HostName 198.51.100.30\n  User ops\n",
		directRootRaw: "Include link-sub.conf\nHost root-node\n  HostName 198.51.100.10\n  User root\n",
		globRootRaw:   "Include symconf.d/*.conf\nHost root-node\n  HostName 198.51.100.10\n  User root\n",
		bothRootRaw:   "Include link-sub.conf\nInclude symconf.d/*.conf\nHost root-node\n  HostName 198.51.100.10\n  User root\n",
	})
	if _, ok := tryCreateSymlinkSource(t, realSub, filepath.Join(dir, "link-sub.conf")).Get(); !ok {
		return
	}
	if _, ok := tryCreateSymlinkSource(t, realGlob, filepath.Join(globDir, "01-link.conf")).Get(); !ok {
		return
	}
	linkRoot, ok := tryCreateSymlinkSource(t, bothRootRaw, filepath.Join(dir, "link-root.conf")).Get()
	if !ok {
		return
	}

	imp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{
		ReadFS:   osfs.NewOperatorReadFS(),
		ScopedFS: osfs.NewScopedRootFS(),
		HomeDir:  dir,
	})
	if err != nil {
		t.Fatalf("NewOpenSSHImporter: %v", err)
	}
	directRoot := mustLocalSourcePath(t, directRootRaw)
	globRoot := mustLocalSourcePath(t, globRootRaw)

	// 1. 根文件符号链接：默认 SymlinkReject / ContainedRelative 拒绝，FollowOperatorSource 放行（FollowIncludes=false 仅 1 节点）。
	assertImportFileSymlinkMatrix(t, ctx, imp, linkRoot, false, []string{"root-node"})
	// 2. 直连 Include 子文件符号链接：FollowIncludes=true 下 SymlinkReject / ContainedRelative 拒绝，FollowOperatorSource 放行 2 节点。
	assertImportFileSymlinkMatrix(t, ctx, imp, directRoot, true, []string{"root-node", "sub-node"})
	// 3. 通配符 Include 子文件符号链接：FollowIncludes=true 下 SymlinkReject / ContainedRelative 拒绝，FollowOperatorSource 放行 2 节点。
	assertImportFileSymlinkMatrix(t, ctx, imp, globRoot, true, []string{"root-node", "glob-node"})
	// 4. 根文件 + 全部递归子 Include 均为符号链接：SymlinkReject 拒绝，FollowOperatorSource 放行全部 3 节点。
	assertImportFileSymlinkMatrix(t, ctx, imp, linkRoot, true, []string{"root-node", "sub-node", "glob-node"})
}

func verifyCSVRequestScopedSymlinkPolicy(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := t.TempDir()
	csvRaw := filepath.Join(dir, "fleet.csv")
	if err := os.WriteFile(csvRaw, []byte("name,address,port,user\napp-01,192.0.2.10,22,deploy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkCSV, ok := tryCreateSymlinkSource(t, csvRaw, filepath.Join(dir, "fleet-link.csv")).Get()
	if !ok {
		return
	}
	imp, err := store.NewCSVImporter(store.CSVImporterSpec{ReadFS: osfs.NewOperatorReadFS()})
	if err != nil {
		t.Fatalf("NewCSVImporter: %v", err)
	}
	assertImportFileSymlinkMatrix(t, ctx, imp, linkCSV, false, []string{"app-01"})
}

func assertImportFileSymlinkMatrix(
	t *testing.T,
	ctx context.Context,
	imp ports.FileFormatImporter,
	src pathalg.LocalSourcePath,
	followIncludes bool,
	wantNodes []string,
) {
	t.Helper()
	rejectOpts := mustFileImportOptions(t, ports.FileImportOptionsSpec{FollowIncludes: followIncludes})
	if _, err := imp.ImportFile(ctx, src, rejectOpts); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("%s(%s) SymlinkReject 返回 %v, 期望 ErrSymlinkRejected", imp.Format(), src, err)
	}
	containedOpts := mustFileImportOptions(t, ports.FileImportOptionsSpec{
		FollowIncludes: followIncludes,
		SymlinkPolicy:  pathalg.SymlinkContainedRelative,
	})
	if _, err := imp.ImportFile(ctx, src, containedOpts); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("%s(%s) SymlinkContainedRelative 返回 %v, 期望 ErrSymlinkRejected", imp.Format(), src, err)
	}
	followOpts := mustFileImportOptions(t, ports.FileImportOptionsSpec{
		FollowIncludes: followIncludes,
		SymlinkPolicy:  pathalg.SymlinkFollowOperatorSource,
	})
	bundle, err := imp.ImportFile(ctx, src, followOpts)
	if err != nil {
		t.Fatalf("%s(%s) SymlinkFollowOperatorSource 失败: %v", imp.Format(), src, err)
	}
	gotNodes := make([]string, 0, len(bundle.Nodes()))
	for _, n := range bundle.Nodes() {
		gotNodes = append(gotNodes, n.ID().String())
	}
	slices.Sort(gotNodes)
	wantSorted := slices.Clone(wantNodes)
	slices.Sort(wantSorted)
	if !slices.Equal(gotNodes, wantSorted) {
		t.Fatalf("%s(%s) SymlinkFollowOperatorSource 导入节点=%v, 期望=%v", imp.Format(), src, gotNodes, wantSorted)
	}
}

func mustFileImportOptions(t *testing.T, spec ports.FileImportOptionsSpec) ports.FileImportOptions {
	t.Helper()
	opts, err := ports.NewFileImportOptions(spec)
	if err != nil {
		t.Fatalf("NewFileImportOptions(%+v): %v", spec, err)
	}
	return opts
}

func mustLocalSourcePath(t *testing.T, raw string) pathalg.LocalSourcePath {
	t.Helper()
	p, err := pathalg.ParseLocalSourcePath(raw)
	if err != nil {
		t.Fatalf("ParseLocalSourcePath(%q): %v", raw, err)
	}
	return p
}

// tryCreateSymlinkSource 构造指向 target 的符号链接并解析为 LocalSourcePath；
// 非 Windows 平台创建失败直接中止测试，无软链特权的 Windows 环境返回 None 以平滑跳过。
func tryCreateSymlinkSource(t *testing.T, target, link string) algebraic.Option[pathalg.LocalSourcePath] {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			return algebraic.None[pathalg.LocalSourcePath]()
		}
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}
	return algebraic.Some(mustLocalSourcePath(t, link))
}

// TestCSVImporter_FileImportAndFormatAwareSync 验证 CSVImporter.ImportFile 及其原生 tags/aliases/description 列格式感知同步。
func TestCSVImporter_FileImportAndFormatAwareSync(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir := t.TempDir()
	csvRaw := filepath.Join(dir, "fleet.csv")
	v1 := "name,address,port,user,aliases,tags,description\n" +
		"app-01,192.0.2.10,22,deploy,a1,prod;v1,initial desc\n" +
		"old-01,192.0.2.99,22,ops,,temp,remove me\n"
	if err := os.WriteFile(csvRaw, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	csvPath, err := pathalg.ParseLocalSourcePath(csvRaw)
	if err != nil {
		t.Fatal(err)
	}
	imp, err := store.NewCSVImporter(store.CSVImporterSpec{ReadFS: osfs.NewOperatorReadFS()})
	if err != nil {
		t.Fatal(err)
	}
	explicitOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{SyncSourceKey: "cmdb-fleet"})
	if err != nil {
		t.Fatal(err)
	}
	b1, err := imp.ImportFile(ctx, csvPath, explicitOpts)
	if err != nil {
		t.Fatalf("CSV ImportFile(v1): %v", err)
	}
	assertBundleEntitiesSyncSource(t, b1, "csv", "cmdb-fleet", b1.Nodes()[0].ID().String(), csvPath.String())

	g1, err := inventory.NewGraph(inventory.GraphSpec{Hosts: b1.Hosts(), Identities: b1.Identities(), Nodes: b1.Nodes()})
	if err != nil {
		t.Fatal(err)
	}

	// 更新 CSV（更新 app-01 的 tags/aliases/description 并移除 old-01）-> CSV 格式感知同步（ImportMergeSyncNativeMetadata）+ Prune。
	v2 := "name,address,port,user,aliases,tags,description\n" +
		"app-01,192.0.2.20,2222,deploy,a2,prod;v2,updated desc\n"
	if err := os.WriteFile(csvRaw, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	b2, err := imp.ImportFile(ctx, csvPath, explicitOpts)
	if err != nil {
		t.Fatalf("CSV ImportFile(v2): %v", err)
	}
	scope, _ := inventory.NewSyncScope("csv", "cmdb-fleet")
	planRes, err := inventory.ComputeImportPlan(g1, b2, inventory.ImportPlanOptions{
		SyncMode:  inventory.ImportSyncPrune,
		SyncScope: algebraic.Some(scope),
	})
	if err != nil || planRes.Report.HasConflicts() || planRes.Report.PruneCount != 3 || planRes.Report.UpdateCount != 2 {
		t.Fatalf("CSV 格式感知同步结果异常: rep=%+v err=%v", planRes.Report, err)
	}
	appAfter := mustFindBundleNodeByID(t, planRes.Nodes, "app-01")
	if appAfter.Description() != "updated desc" || len(appAfter.Aliases()) != 1 || appAfter.Aliases()[0].String() != "a2" ||
		!slices.Equal([]string{appAfter.Tags()[0].String(), appAfter.Tags()[1].String()}, []string{"prod", "v2"}) {
		t.Fatalf("CSV 原生元数据列未随同步更新: %+v", appAfter)
	}

	// 缺失文件返回 ErrNotFound，超限文件返回 ErrLimitExceeded。
	missingPath, _ := pathalg.ParseLocalSourcePath(filepath.Join(dir, "missing.csv"))
	if _, err := imp.ImportFile(ctx, missingPath, ports.DefaultFileImportOptions()); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("缺失 CSV 返回 %v, 期望 ErrNotFound", err)
	}
	tinyImp, _ := store.NewCSVImporter(store.CSVImporterSpec{MaxImportBytes: 16, ReadFS: osfs.NewOperatorReadFS()})
	if _, err := tinyImp.ImportFile(ctx, csvPath, ports.DefaultFileImportOptions()); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超限 CSV 返回 %v, 期望 ErrLimitExceeded", err)
	}
}

// TestAntiErasure_CommitCASAndSyncVaultUnlockModePreserveSchemaV2 专项回归验证 ADR-021 R-B6 防静默擦除清单 #10：
//   - YAMLInventoryStore.CommitCAS（commitLocked）必须完整保留顶层 adhoc_rules 及图内 Profiles/DefaultIdentity/SyncSource；
//   - YAMLInventoryStore.SyncVaultUnlockMode（syncVaultUnlockModeLocked）必须完整保留顶层 adhoc_rules、dns 及全图
//     Profiles/DefaultIdentity/Node.IdentityRef(None)/有序 Node.Profiles/SyncSource。
func TestAntiErasure_CommitCASAndSyncVaultUnlockModePreserveSchemaV2(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	fsPort := osfs.NewScopedRootFS()
	if err := fsPort.EnsureRoot(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}

	seedYAML := `version: 2
revision: 7
vault:
  default_store: corp
  stores:
    corp:
      kind: offline_aead
      path: vault_corp
      unlock: passphrase
    offline:
      kind: offline_aead
      path: vault_offline
      unlock: passphrase
dns:
  servers: ["10.0.0.53"]
  search_domains: ["corp.internal"]
adhoc_rules:
  - name: vpc-prod
    cidrs: ["10.20.0.0/16", "fd00:20::/48"]
    domains: ["prod.internal"]
    profile: prof-a-seed
  - name: vpc-stage
    domains: ["stage.internal"]
    profile: prof-b-seed
inventory:
  default_identity: ident-seed
  known_stores: [corp, offline]
  profiles:
    prof-a-seed:
      identity: ident-seed
      privilege:
        method: sudo
      privilege_password_ref:
        store: offline
        item: sudo-seed
      tags: [prod]
    prof-b-seed:
      tags: [stage]
  hosts:
    host-seed:
      address: 10.20.1.10
      port: 2222
      sync_source:
        format: openssh
        source_key: "/etc/ssh/config"
        external_id: seed-web
        origin_file: "/etc/ssh/config.d/seed.conf"
  identities:
    ident-seed:
      user: ops
      auth:
        kind: agent
      sync_source:
        format: openssh
        source_key: "/etc/ssh/config"
        external_id: seed-web
  nodes:
    node-seed:
      host: host-seed
      profiles: [prof-b-seed, prof-a-seed]
      sync_source:
        format: openssh
        source_key: "/etc/ssh/config"
        external_id: seed-web
        origin_file: "/etc/ssh/config.d/seed.conf"
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: fsPort, RootDir: rootDir})
	if err != nil {
		t.Fatal(err)
	}
	doc0, snap0, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(0): %v", err)
	}
	wantRules := mustDecodeAdHocRules(t, doc0.AdHocRules, 2)

	// 1. SyncVaultUnlockMode（passphrase -> key_file）：必须零擦除 AdHocRules + 全部图字段。
	if err := st.SyncVaultUnlockMode(ctx, "corp", ports.VaultUnlockModeKeyFile, "/etc/xops/corp.key"); err != nil {
		t.Fatalf("SyncVaultUnlockMode(key_file): %v", err)
	}
	doc1, snap1, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(1): %v", err)
	}
	assertAdHocRulesPreserved(t, "SyncVaultUnlockMode", doc1.AdHocRules, wantRules)
	if !tck.GraphsEqual(snap1.Graph(), snap0.Graph()) {
		t.Fatalf("SyncVaultUnlockMode 擦除或篡改了资产图（Profiles/DefaultIdentity/SyncSource）")
	}

	// 2. CommitCAS（提交全新 MustRichGraph）：必须零擦除 AdHocRules，且新图全量字段无损落盘。
	richNext := tck.MustRichGraph(t, "cas-next")
	out, err := st.CommitCAS(ctx, snap1.Revision(), richNext)
	if err != nil || !out.Applied() || !out.Durable() {
		t.Fatalf("CommitCAS(richNext) 失败: out=%v err=%v", out, err)
	}
	doc2, snap2, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(2): %v", err)
	}
	assertAdHocRulesPreserved(t, "CommitCAS", doc2.AdHocRules, wantRules)
	if !tck.GraphsEqual(snap2.Graph(), richNext) {
		t.Fatalf("CommitCAS 后回读资产图与 MustRichGraph 不一致")
	}
	if doc2.Vault == nil || doc2.Vault.Stores["corp"].Unlock != "key_file" || doc2.DNS == nil || len(doc2.DNS.Servers) != 1 {
		t.Fatalf("CommitCAS 后 Vault/DNS 顶层段未保留: vault=%+v dns=%+v", doc2.Vault, doc2.DNS)
	}
}

func mustDecodeAdHocRules(t *testing.T, dtos []store.AdHocRuleDTO, wantLen int) inventory.AdHocRuleSet {
	t.Helper()
	rs, err := store.DecodeAdHocRulesDTO(dtos)
	if err != nil || rs.Len() != wantLen {
		t.Fatalf("DecodeAdHocRulesDTO 异常: len=%d want=%d err=%v", rs.Len(), wantLen, err)
	}
	return rs
}

func assertAdHocRulesPreserved(t *testing.T, op string, dtos []store.AdHocRuleDTO, want inventory.AdHocRuleSet) {
	t.Helper()
	got, err := store.DecodeAdHocRulesDTO(dtos)
	if err != nil || !got.Equal(want) {
		t.Fatalf("%s 擦除或篡改了 AdHocRules: got=%+v err=%v", op, dtos, err)
	}
}

func writeTestFiles(t *testing.T, files map[string]string) {
	t.Helper()
	for p, content := range files {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", p, err)
		}
	}
}

func assertBilingualErrorRender(t *testing.T, enLoc, zhLoc *i18n.Localizer, err error) {
	t.Helper()
	if gotEn := enLoc.RenderError(err); gotEn != err.Error() {
		t.Fatalf("EN 渲染与 err.Error() 漂移: en=%q raw=%q", gotEn, err.Error())
	}
	if gotZh := zhLoc.RenderError(err); strings.ContainsAny(gotZh, "{}") {
		t.Fatalf("ZH 渲染含未替换占位符: %q", gotZh)
	}
}
