package sim_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestSimInventoryStore_RichGraphDeepCopyAndDurability 验证 SimInventoryStore 在初始化、Load、CommitCAS 与
// 持久化故障注入全路径中完整保留 Profiles、DefaultIdentity、Node.Profiles、Node.IdentityRef、SyncSource 与自定义跳板深度。
func TestSimInventoryStore_RichGraphDeepCopyAndDurability(t *testing.T) {
	defer tck.VerifyNoLeaks(t)
	ctx := context.Background()

	var zeroStore sim.SimInventoryStore
	if _, err := zeroStore.Load(ctx); !errors.Is(err, sim.ErrSimNotInitialized) {
		t.Fatalf("零值 SimInventoryStore.Load 须失败关闭: %v", err)
	}

	richA := tck.MustRichGraph(t, "init")
	richB := tck.MustRichGraph(t, "next")
	store, err := sim.NewSimInventoryStore(richA)
	if err != nil {
		t.Fatalf("NewSimInventoryStore(richA): %v", err)
	}
	snap0 := verifyRichGraphLoadIsolation(t, ctx, store, richA)
	verifyRichGraphDurabilityInjection(t, ctx, store, snap0, richA, richB)
	verifyDeepJumpGraphRoundTrip(t, ctx)
}

func verifyRichGraphLoadIsolation(
	t *testing.T,
	ctx context.Context,
	store *sim.SimInventoryStore,
	want inventory.Graph,
) ports.InventorySnapshot {
	t.Helper()
	snap0, err := store.Load(ctx)
	if err != nil || !tck.GraphsEqual(snap0.Graph(), want) {
		t.Fatalf("初始富图 Load 往返失配: err=%v", err)
	}
	// 篡改 Load 返回的切片副本不得污染内部状态。
	gotProfs := snap0.Graph().Profiles()
	gotNodes := snap0.Graph().Nodes()
	clear(gotProfs)
	clear(gotNodes)
	snapCheck, err := store.Load(ctx)
	if err != nil || !tck.GraphsEqual(snapCheck.Graph(), want) {
		t.Fatalf("修改外部返回切片不得影响 SimInventoryStore 内部状态: err=%v", err)
	}
	return snap0
}

func verifyRichGraphDurabilityInjection(
	t *testing.T,
	ctx context.Context,
	store *sim.SimInventoryStore,
	snap0 ports.InventorySnapshot,
	richA, richB inventory.Graph,
) {
	t.Helper()
	notApplied, _ := ports.NewDurabilityNotApplied("sim disk busy")
	store.InjectNextDurability(notApplied)
	outNA, err := store.CommitCAS(ctx, snap0.Revision(), richB)
	if err != nil || outNA.Applied() {
		t.Fatalf("NotApplied 注入异常: out=%+v err=%v", outNA, err)
	}
	snapAfterNA, _ := store.Load(ctx)
	if !tck.GraphsEqual(snapAfterNA.Graph(), richA) {
		t.Fatal("NotApplied 提交不得修改已存富图")
	}

	revManual, _ := ports.ParseRevision("rev-applied-nd")
	appliedND, _ := ports.NewDurabilityAppliedNotDurable(algebraic.Some(revManual), "fsync failed")
	store.InjectNextDurability(appliedND)
	outND, err := store.CommitCAS(ctx, snap0.Revision(), richB)
	if err != nil || !outND.Applied() || outND.Durable() {
		t.Fatalf("AppliedNotDurable 注入异常: out=%+v err=%v", outND, err)
	}
	snapAfterND, _ := store.Load(ctx)
	if !snapAfterND.Revision().Equal(revManual) || !tck.GraphsEqual(snapAfterND.Graph(), richB) {
		t.Fatal("AppliedNotDurable 后须完整保留新富图与注入版本")
	}
}

func verifyDeepJumpGraphRoundTrip(t *testing.T, ctx context.Context) {
	t.Helper()
	// 验证自定义 MaxJumpDepth > DefaultMaxJumpDepth（深度 18）的合法资产图在 Store 往返中不被误拒。
	deepGraph := mustDeepJumpGraph(t, inventory.DefaultMaxJumpDepth+2)
	deepStore, err := sim.NewSimInventoryStore(deepGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore(deep): %v", err)
	}
	deepSnap, err := deepStore.Load(ctx)
	if err != nil || !tck.GraphsEqual(deepSnap.Graph(), deepGraph) {
		t.Fatalf("深跳板图 Load 失败: err=%v", err)
	}
	if _, err := deepStore.CommitCAS(ctx, deepSnap.Revision(), deepGraph); err != nil {
		t.Fatalf("深跳板图 CommitCAS 失败: %v", err)
	}
}

func mustDeepJumpGraph(t *testing.T, depth int) inventory.Graph {
	t.Helper()
	hid, _ := inventory.ParseHostID("h-deep")
	iid, _ := inventory.ParseIdentityID("id-deep")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	host, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: tck.MustEndpoint(t, "198.51.100.50", 22)})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nodes := make([]inventory.Node, 0, depth+1)
	for i := range depth + 1 {
		nodes = append(nodes, mustJumpChainNode(t, i, hid, iid))
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Nodes: nodes, MaxJumpDepth: depth + 2,
	})
	if err != nil {
		t.Fatalf("NewGraph(deep): %v", err)
	}
	return g
}

func mustJumpChainNode(t *testing.T, idx int, hid inventory.HostID, iid inventory.IdentityID) inventory.Node {
	t.Helper()
	nid, _ := inventory.ParseNodeID(fmt.Sprintf("hop-%02d", idx))
	var proxy option.ProxyRoute = option.NewProxyUnset()
	if idx > 0 {
		var err error
		proxy, err = option.ParseProxyJump(fmt.Sprintf("hop-%02d", idx-1))
		if err != nil {
			t.Fatalf("ParseProxyJump(%d): %v", idx, err)
		}
	}
	n, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Proxy: proxy, Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(%d): %v", idx, err)
	}
	return n
}

// TestSimFileFormatImporter_IncludesSyncScopeAndGuardrails 验证 SimFileFormatImporter 的零值失败关闭、
// include 展开与跳过告警、根 SourceKey vs 子文件 OriginFile、环路拦截、空源拒载、RemoveFile 裁剪同步与纯流 SetSyncSourceKey。
func TestSimFileFormatImporter_IncludesSyncScopeAndGuardrails(t *testing.T) {
	defer tck.VerifyNoLeaks(t)
	ctx := context.Background()

	rootPath := mustParseLocalSource(t, "/sim/ssh/config")
	subPath := mustParseLocalSource(t, "/sim/ssh/conf.d/prod.conf")
	verifyZeroFileImporterFailClosed(t, ctx, rootPath)

	imp := sim.NewSimFileFormatImporter("openssh")
	_ = imp.PutFile(rootPath, []byte("bastion,10.20.0.1,22,ops\ninclude "+subPath.String()+"\n"))
	_ = imp.PutFile(subPath, []byte("web-01,10.20.0.10,2222,deploy\n"))

	verifyIncludeSkippedWhenDisabled(t, ctx, imp, rootPath)
	const syncKey = "corp-root-scope"
	bInc := verifyFollowIncludesAndSyncOrigin(t, ctx, imp, rootPath, subPath, syncKey)
	verifySyncPruneAfterSubfileRemoval(t, ctx, imp, rootPath, subPath, syncKey, bInc)
	verifyIncludeLoopEmptyAndStreamSync(t, ctx, imp, syncKey)
	verifyFileImporterSymlinkPolicy(t, ctx)
	verifyStatelessStreamImportSyncSource(t, ctx)
}

func verifyZeroFileImporterFailClosed(t *testing.T, ctx context.Context, rootPath pathalg.LocalSourcePath) {
	t.Helper()
	var zeroImp sim.SimFileFormatImporter
	if zeroImp.Format() != "" || zeroImp.ReadFS() != nil {
		t.Fatal("零值 SimFileFormatImporter 须返回空格式名与 nil ReadFS")
	}
	if _, err := zeroImp.ImportFile(ctx, rootPath, ports.DefaultFileImportOptions()); !errors.Is(err, sim.ErrSimNotInitialized) {
		t.Fatalf("零值 ImportFile 须返回 ErrSimNotInitialized，实际: %v", err)
	}
}

func verifyIncludeSkippedWhenDisabled(t *testing.T, ctx context.Context, imp *sim.SimFileFormatImporter, rootPath pathalg.LocalSourcePath) {
	t.Helper()
	bNoInc, err := imp.ImportFile(ctx, rootPath, ports.DefaultFileImportOptions())
	if err != nil {
		t.Fatalf("ImportFile(no-include): %v", err)
	}
	if len(bNoInc.Nodes()) != 1 || len(bNoInc.Warnings()) != 1 || bNoInc.Warnings()[0].Code() != "include_skipped" {
		t.Fatalf("FollowIncludes=false 结果不符: nodes=%d warnings=%+v", len(bNoInc.Nodes()), bNoInc.Warnings())
	}
}

func verifyFollowIncludesAndSyncOrigin(
	t *testing.T,
	ctx context.Context,
	imp *sim.SimFileFormatImporter,
	rootPath, subPath pathalg.LocalSourcePath,
	syncKey string,
) inventory.ImportBundle {
	t.Helper()
	incOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: true, SyncSourceKey: syncKey})
	if err != nil {
		t.Fatalf("NewFileImportOptions: %v", err)
	}
	bInc, err := imp.ImportFile(ctx, rootPath, incOpts)
	if err != nil {
		t.Fatalf("ImportFile(follow-includes): %v", err)
	}
	if len(bInc.Nodes()) != 2 || len(bInc.Warnings()) != 0 || imp.ImportFileCount() != 2 || !imp.LastOptions().Equal(incOpts) || !imp.LastPath().Equal(rootPath) {
		t.Fatalf("FollowIncludes=true 观测状态不符: nodes=%d count=%d", len(bInc.Nodes()), imp.ImportFileCount())
	}
	originByNode := make(map[string]inventory.SyncSource, 2)
	for _, n := range bInc.Nodes() {
		ss, ok := n.SyncSource().Get()
		if !ok || ss.Format() != "openssh" || ss.SourceKey() != syncKey {
			t.Fatalf("节点 %s SyncSource 异常: ok=%v ss=%+v", n.ID(), ok, ss)
		}
		originByNode[n.ID().String()] = ss
	}
	if originByNode["bastion"].OriginFile() != rootPath.String() || originByNode["web-01"].OriginFile() != subPath.String() {
		t.Fatalf("OriginFile 溯源路径不符: bastion=%q web-01=%q", originByNode["bastion"].OriginFile(), originByNode["web-01"].OriginFile())
	}
	return bInc
}

func verifyIncludeLoopEmptyAndStreamSync(t *testing.T, ctx context.Context, imp *sim.SimFileFormatImporter, syncKey string) {
	t.Helper()
	emptyPath := mustParseLocalSource(t, "/sim/ssh/empty.conf")
	loopA := mustParseLocalSource(t, "/sim/ssh/loop-a.conf")
	loopB := mustParseLocalSource(t, "/sim/ssh/loop-b.conf")
	_ = imp.PutFile(emptyPath, []byte("# only comments\n"))
	_ = imp.PutFile(loopA, []byte("a,10.20.0.2,22,ops\ninclude "+loopB.String()+"\n"))
	_ = imp.PutFile(loopB, []byte("b,10.20.0.3,22,ops\ninclude "+loopA.String()+"\n"))

	incOpts, _ := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: true, SyncSourceKey: syncKey})
	if _, err := imp.ImportFile(ctx, loopA, incOpts); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("include 环路须返回 ErrLimitExceeded，实际: %v", err)
	}
	if _, err := imp.ImportFile(ctx, emptyPath, ports.DefaultFileImportOptions()); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("空源须返回 ErrCorruptData，实际: %v", err)
	}

	streamImp := sim.NewSimFormatImporter("csv")
	streamImp.SetSyncSourceKey("stream-scope")
	bStream, err := streamImp.Import(ctx, "inline.csv", strings.NewReader("api-01,10.30.0.1,22,ops\n"))
	if err != nil {
		t.Fatalf("SimFormatImporter.Import(sync): %v", err)
	}
	scopeStream, _ := inventory.NewSyncScope("csv", "stream-scope")
	planRes, err := inventory.PlanImportWithOptions(inventory.EmptyGraph(), bStream, inventory.ImportPlanOptions{
		SyncMode:  inventory.ImportSyncUpsert,
		SyncScope: algebraic.Some(scopeStream),
	})
	if err != nil || planRes.AddCount != 3 || planRes.HasConflicts() {
		t.Fatalf("纯流 SyncSource Upsert 规划异常: report=%+v err=%v", planRes, err)
	}
}

func verifySyncPruneAfterSubfileRemoval(
	t *testing.T,
	ctx context.Context,
	imp *sim.SimFileFormatImporter,
	rootPath, subPath pathalg.LocalSourcePath,
	syncKey string,
	initialBundle inventory.ImportBundle,
) {
	t.Helper()
	g1, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      initialBundle.Hosts(),
		Identities: initialBundle.Identities(),
		Nodes:      initialBundle.Nodes(),
	})
	if err != nil {
		t.Fatalf("NewGraph(initial): %v", err)
	}
	if err := imp.RemoveFile(subPath); err != nil {
		t.Fatalf("RemoveFile(subPath): %v", err)
	}
	if err := imp.RemoveFile(subPath); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("重复 RemoveFile 须返回 ErrNotFound，实际: %v", err)
	}
	_ = imp.PutFile(rootPath, []byte("bastion,10.20.0.1,22,ops\n"))
	opts, _ := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: true, SyncSourceKey: syncKey})
	nextBundle, err := imp.ImportFile(ctx, rootPath, opts)
	if err != nil {
		t.Fatalf("ImportFile(after remove): %v", err)
	}
	scope, _ := inventory.NewSyncScope("openssh", syncKey)
	res, err := inventory.ComputeImportPlan(g1, nextBundle, inventory.ImportPlanOptions{
		SyncMode:  inventory.ImportSyncPrune,
		SyncScope: algebraic.Some(scope),
	})
	if err != nil || res.Report.HasConflicts() || res.Report.PruneCount != 3 || len(res.Nodes) != 1 || res.Nodes[0].ID().String() != "bastion" {
		t.Fatalf("删除子文件后两阶段 Prune 结果异常: report=%+v nodes=%d err=%v", res.Report, len(res.Nodes), err)
	}
}

func verifyFileImporterSymlinkPolicy(t *testing.T, ctx context.Context) {
	t.Helper()
	imp := sim.NewSimFileFormatImporter("openssh")
	rootPath := mustParseLocalSource(t, "/sim/sym/root.conf")
	realSub := mustParseLocalSource(t, "/sim/sym/real-sub.conf")
	linkSub := mustParseLocalSource(t, "/sim/sym/link-sub.conf")
	linkRoot := mustParseLocalSource(t, "/sim/sym/link-root.conf")
	_ = imp.PutFile(realSub, []byte("sub-node,10.50.0.2,22,ops\n"))
	_ = imp.PutSymlink(linkSub, realSub)
	_ = imp.PutFile(rootPath, []byte("root-node,10.50.0.1,22,ops\ninclude "+linkSub.String()+"\n"))
	_ = imp.PutSymlink(linkRoot, rootPath)

	// 根文件软链：默认 SymlinkReject 拒绝，SymlinkFollowOperatorSource 放行。
	if _, err := imp.ImportFile(ctx, linkRoot, ports.DefaultFileImportOptions()); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("根软链在 SymlinkReject 下须返回 ErrSymlinkRejected，实际: %v", err)
	}
	followOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{
		FollowIncludes: true,
		SymlinkPolicy:  pathalg.SymlinkFollowOperatorSource,
	})
	if err != nil {
		t.Fatalf("NewFileImportOptions(follow): %v", err)
	}
	// Include 子文件软链：FollowIncludes=true + SymlinkReject 拒绝，SymlinkFollowOperatorSource 放行两节点。
	rejectIncOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{FollowIncludes: true})
	if err != nil {
		t.Fatalf("NewFileImportOptions(reject+inc): %v", err)
	}
	if _, err := imp.ImportFile(ctx, rootPath, rejectIncOpts); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("Include 软链在 SymlinkReject 下须返回 ErrSymlinkRejected，实际: %v", err)
	}
	bFollow, err := imp.ImportFile(ctx, linkRoot, followOpts)
	if err != nil || len(bFollow.Nodes()) != 2 {
		t.Fatalf("SymlinkFollowOperatorSource 下根+子软链须成功导入 2 节点: nodes=%d err=%v", len(bFollow.Nodes()), err)
	}
}

func verifyStatelessStreamImportSyncSource(t *testing.T, ctx context.Context) {
	t.Helper()
	// 1. 纯流 SimFormatImporter 零 SetSyncSourceKey：sourceName 非空直接作为 SyncSource.SourceKey 与 OriginFile。
	csvImp := sim.NewSimFormatImporter("csv")
	bSync, err := csvImp.Import(ctx, "stateless-csv-scope", strings.NewReader("api-02,10.30.0.2,22,ops\n"))
	if err != nil {
		t.Fatalf("SimFormatImporter.Import(stateless): %v", err)
	}
	assertBundleSyncSource(t, bSync, "csv", "stateless-csv-scope", "stateless-csv-scope")
	scopeCSV, _ := inventory.NewSyncScope("csv", "stateless-csv-scope")
	if rep, pErr := inventory.PlanImportWithOptions(inventory.EmptyGraph(), bSync, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scopeCSV),
	}); pErr != nil || rep.AddCount != 3 || rep.HasConflicts() {
		t.Fatalf("无状态纯流 CSV Upsert 规划异常: report=%+v err=%v", rep, pErr)
	}

	// 2. 纯流 SimFormatImporter 入参 sourceName 为空时保持 SyncSource==None（支持 AddOnly 无作用域导入）。
	bEmptySrc, err := csvImp.Import(ctx, "", strings.NewReader("api-03,10.30.0.3,22,ops\n"))
	if err != nil {
		t.Fatalf("SimFormatImporter.Import(empty source): %v", err)
	}
	if bEmptySrc.Nodes()[0].SyncSource().IsSome() || bEmptySrc.Hosts()[0].SyncSource().IsSome() || bEmptySrc.Identities()[0].SyncSource().IsSome() {
		t.Fatal("sourceName 为空且未设 SetSyncSourceKey 时不应附带 SyncSource")
	}

	// 3. SimFileFormatImporter.Import 同样零 SetSyncSourceKey 支持无状态 sourceName 透传。
	fileImp := sim.NewSimFileFormatImporter("openssh")
	bOpenSSH, err := fileImp.Import(ctx, "stateless-openssh-scope", strings.NewReader("edge-02,10.40.0.2,22,ops\n"))
	if err != nil {
		t.Fatalf("SimFileFormatImporter.Import(stateless): %v", err)
	}
	assertBundleSyncSource(t, bOpenSSH, "openssh", "stateless-openssh-scope", "stateless-openssh-scope")
	scopeSSH, _ := inventory.NewSyncScope("openssh", "stateless-openssh-scope")
	if rep, pErr := inventory.PlanImportWithOptions(inventory.EmptyGraph(), bOpenSSH, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scopeSSH),
	}); pErr != nil || rep.AddCount != 3 || rep.HasConflicts() {
		t.Fatalf("无状态纯流 OpenSSH Upsert 规划异常: report=%+v err=%v", rep, pErr)
	}
}

func assertBundleSyncSource(t *testing.T, b inventory.ImportBundle, wantFmt, wantKey, wantOrigin string) {
	t.Helper()
	hSS, okH := b.Hosts()[0].SyncSource().Get()
	iSS, okI := b.Identities()[0].SyncSource().Get()
	nSS, okN := b.Nodes()[0].SyncSource().Get()
	if !okH || !okI || !okN {
		t.Fatalf("Host/Identity/Node 须全部携带 SyncSource: h=%v i=%v n=%v", okH, okI, okN)
	}
	for _, ss := range []inventory.SyncSource{hSS, iSS, nSS} {
		if ss.Format() != wantFmt || ss.SourceKey() != wantKey || ss.OriginFile() != wantOrigin {
			t.Fatalf("SyncSource 字段不符: got=%+v want=(%s,%s,%s)", ss, wantFmt, wantKey, wantOrigin)
		}
	}
}
