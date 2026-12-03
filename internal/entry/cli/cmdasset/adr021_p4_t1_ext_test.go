package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type p4ProfileStub struct {
	*p3AssetStub
	profiles       []inventory.Profile
	hostsByID      map[string]inventory.Host
	identByID      map[string]inventory.Identity
	lastCreateProf engine.ProfileMutationRequest
	lastUpdateProf engine.ProfileMutationRequest
	updateProfCnt  int
	lastDeleteProf engine.DeleteAssetRequest
	lastDefIdent   engine.SetDefaultIdentityRequest
	lastImportReq  engine.ImportRequest
	lastHostMut    engine.HostMutationRequest
	lastIdentMut   engine.IdentityMutationRequest
	lastNodeMut    engine.NodeMutationRequest
	getProfErr     error
	deleteCalled   bool
}

var (
	_ clikit.InventoryProfileClient = (*p4ProfileStub)(nil)
	_ clikit.InventoryEnrollClient  = (*p4ProfileStub)(nil)
)

func (s *p4ProfileStub) GetHost(_ context.Context, id inventory.HostID, _ engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-h")
	if v, ok := s.hostsByID[id.String()]; ok {
		return v, rev, nil
	}
	return h, rev, engine.ErrNotFound
}

func (s *p4ProfileStub) UpdateHost(_ context.Context, req engine.HostMutationRequest) (res engine.MutationResult, err error) {
	s.lastHostMut = req
	return res, nil
}

func (s *p4ProfileStub) UpdateIdentity(_ context.Context, req engine.IdentityMutationRequest) (res engine.MutationResult, err error) {
	s.lastIdentMut = req
	return res, nil
}

func (s *p4ProfileStub) GetInventorySnapshot(_ context.Context, _ engine.InventoryQueryRequest) (snap engine.InventorySnapshot, err error) {
	return snap, engine.ErrNotFound
}

func (s *p4ProfileStub) GetIdentity(_ context.Context, id inventory.IdentityID, _ engine.InventoryQueryRequest) (it inventory.Identity, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-id")
	if v, ok := s.identByID[id.String()]; ok {
		return v, rev, nil
	}
	return it, rev, engine.ErrNotFound
}

func (s *p4ProfileStub) CreateNode(_ context.Context, req engine.NodeMutationRequest) (res engine.MutationResult, err error) {
	s.lastNodeMut = req
	return res, nil
}

func (s *p4ProfileStub) UpdateNode(_ context.Context, req engine.NodeMutationRequest) (res engine.MutationResult, err error) {
	s.lastNodeMut = req
	return res, nil
}

func (s *p4ProfileStub) GetProfile(_ context.Context, id inventory.ProfileID, _ engine.InventoryQueryRequest) (p inventory.Profile, rev engine.Revision, err error) {
	if s.getProfErr != nil {
		return p, rev, s.getProfErr
	}
	rev, _ = engine.ParseRevision("rev-prof")
	for _, item := range s.profiles {
		if item.ID().Equal(id) {
			return item, rev, nil
		}
	}
	return p, rev, engine.ErrNotFound
}

func (s *p4ProfileStub) ListProfiles(_ context.Context, _ engine.InventoryQueryRequest) ([]inventory.Profile, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-prof")
	return slices.Clone(s.profiles), rev, nil
}

func (s *p4ProfileStub) CreateProfile(_ context.Context, req engine.ProfileMutationRequest) (res engine.MutationResult, err error) {
	s.lastCreateProf = req
	s.profiles = append(s.profiles, req.Profile)
	return res, nil
}

func (s *p4ProfileStub) UpdateProfile(_ context.Context, req engine.ProfileMutationRequest) (res engine.MutationResult, err error) {
	s.updateProfCnt++
	s.lastUpdateProf = req
	for i := range s.profiles {
		if s.profiles[i].ID().Equal(req.Profile.ID()) {
			s.profiles[i] = req.Profile
		}
	}
	return res, nil
}

func (s *p4ProfileStub) UpsertProfile(ctx context.Context, req engine.ProfileMutationRequest) (engine.MutationResult, error) {
	return s.CreateProfile(ctx, req)
}

func (s *p4ProfileStub) DeleteProfile(_ context.Context, req engine.DeleteAssetRequest) (res engine.MutationResult, err error) {
	s.deleteCalled = true
	s.lastDeleteProf = req
	return res, nil
}

func (s *p4ProfileStub) SetDefaultIdentity(_ context.Context, req engine.SetDefaultIdentityRequest) (res engine.MutationResult, err error) {
	s.lastDefIdent = req
	return res, nil
}

func (s *p4ProfileStub) PlanImport(_ context.Context, req engine.ImportRequest) (p engine.ImportPreview, err error) {
	s.lastImportReq = req
	return p, nil
}

func (s *p4ProfileStub) ApplyImport(_ context.Context, req engine.ImportRequest) (r engine.ImportResult, err error) {
	s.lastImportReq = req
	return r, nil
}

func newP4Runtime(t *testing.T, stub *p4ProfileStub, stdin string) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Runner: stub}, nil
		},
		Hooks: clikit.SubEntryHooks{
			ResolveWorkDir: func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/work") },
		},
	}
	return rt, &out, &errBuf
}

// TestHostsQuickAdd_AllModesAndValidation 验证 `xops hosts quick-add` 全部形态与用法拦截（ADR-021 R-B7）。
func TestHostsQuickAdd_AllModesAndValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertQuickAddBareIPAndInlineUser(t)
	assertQuickAddReuseIdentityAndVerify(t)
	for _, bad := range [][]string{
		{"quick-add"},
		{"quick-add", "bad@@host"},
		{"quick-add", "--identity", "ops-key", "ops@10.0.1.5"},
		{"quick-add", "--identity", "ops-key", "--auth-kind", "agent", "10.0.1.5"},
		{"quick-add", "--auth-kind", "password", "10.0.1.5"},
		{"quick-add", "10.0.1.5", "extra"},
	} {
		rtBad, _, _ := newP4Runtime(t, &p4ProfileStub{p3AssetStub: &p3AssetStub{}}, "")
		if code := cmdasset.RunHosts(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("非法 %v 期望 ExitUsage，实际=%d", bad, code)
		}
	}
}

func assertQuickAddBareIPAndInlineUser(t *testing.T) {
	t.Helper()
	stub1 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt1, out1, err1 := newP4Runtime(t, stub1, "")
	if code := cmdasset.RunHosts(context.Background(), rt1, []string{"quick-add", "10.0.1.5"}); code != clikit.ExitOK {
		t.Fatalf("quick-add 10.0.1.5 失败: code=%d stderr=%q", code, err1.String())
	}
	if stub1.lastBundleReq.Node.ID().String() != "node-10-0-1-5" || stub1.lastBundleReq.Host.ID().String() != "host-node-10-0-1-5" ||
		stub1.lastBundleReq.Identity.IsSome() || stub1.lastBundleReq.Node.IdentityRef().IsSome() || !strings.Contains(out1.String(), "identity=(inherited)") {
		t.Fatalf("裸 IP quick-add 产物或摘要失配: req=%+v out=%q", stub1.lastBundleReq, out1.String())
	}

	stub2 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt2, _, err2 := newP4Runtime(t, stub2, "")
	if code := cmdasset.RunHosts(context.Background(), rt2, []string{
		"quick-add", "--profile", "base", "--profiles", "prod,linux", "--tag", "web", "--alias", "w1", "--desc", "demo", "ops@web1.prod:2222",
	}); code != clikit.ExitOK {
		t.Fatalf("quick-add ops@web1.prod:2222 失败: code=%d stderr=%q", code, err2.String())
	}
	b2 := stub2.lastBundleReq
	b2Ident, hasB2Ident := b2.Identity.Get()
	if b2.Node.ID().String() != "web1.prod-2222" || b2.Host.Endpoint().Port() != 2222 || len(b2.Node.Profiles()) != 3 ||
		!hasB2Ident || b2Ident.User().String() != "ops" {
		t.Fatalf("带用户/端口/模板的 quick-add 失配: %+v", b2)
	}
}

func assertQuickAddReuseIdentityAndVerify(t *testing.T) {
	t.Helper()
	idOps, _ := inventory.ParseIdentityID("ops-key")
	uOps, _ := option.ParseUsername("ops")
	ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	existingIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOps, User: uOps, Auth: ag})
	stub3 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}, identByID: map[string]inventory.Identity{"ops-key": existingIdent}}
	rt3, out3, err3 := newP4Runtime(t, stub3, "")
	if code := cmdasset.RunHosts(context.Background(), rt3, []string{"quick-add", "--name", "custom-box", "--identity", "ops-key", "--json", "10.0.1.8"}); code != clikit.ExitOK {
		t.Fatalf("quick-add --name --identity 失败: code=%d stderr=%q", code, err3.String())
	}
	b3Ident, hasB3Ident := stub3.lastBundleReq.Identity.Get()
	if stub3.lastBundleReq.Node.ID().String() != "custom-box" || !hasB3Ident || b3Ident.ID().String() != "ops-key" {
		t.Fatalf("复用身份 quick-add 产物失配: %+v", stub3.lastBundleReq)
	}
	var qView map[string]any
	if err := jsonv2.Unmarshal(out3.Bytes(), &qView); err != nil || qView["action"] != "quick_add" {
		t.Fatalf("quick-add --json 输出异常: err=%v raw=%q", err, out3.String())
	}

	stub4 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt4, _, err4 := newP4Runtime(t, stub4, "")
	if code := cmdasset.RunHosts(context.Background(), rt4, []string{"quick-add", "--verify", "--profile", "prod", "web2.prod"}); code != clikit.ExitOK {
		t.Fatalf("quick-add --verify 失败: code=%d stderr=%q", code, err4.String())
	}
	if !stub4.pendingCalled || !stub4.lastPendingReq.Host.IsSome() || stub4.lastPendingReq.Identity.IsSome() || len(stub4.lastPendingReq.Node.Profiles()) != 1 {
		t.Fatalf("quick-add --verify PendingEnrollment 请求异常: %+v", stub4.lastPendingReq)
	}
}

// TestHostsProfilesCRUD_SetDefaultIdentityAndTagFilter 验证 `hosts profiles` CRUD、`set-default-identity`、
// `hosts list --kind profiles`、`hosts get --kind profile` 与 `FilterNodesByEffectiveTag`（含 Profile.Tags）。
func TestHostsProfilesCRUD_SetDefaultIdentityAndTagFilter(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	assertProfilesCreateListGetUpdateDelete(t, stub)
	assertSetDefaultIdentityCLI(t, stub)
	assertEffectiveTagFilterMatchesProfileTags(t)
}

func assertProfilesCreateListGetUpdateDelete(t *testing.T, stub *p4ProfileStub) {
	t.Helper()
	rtEmpty, outEmpty, _ := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtEmpty, []string{"profiles", "list"}); code != clikit.ExitOK || !strings.Contains(outEmpty.String(), "no profiles configured") {
		t.Fatalf("空 profiles list 输出异常: code=%d out=%q", code, outEmpty.String())
	}
	rtAdd, outAdd, errAdd := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtAdd, []string{
		"profiles", "add", "--id", "prod-linux", "--identity", "ops-key", "--jump", "bastion",
		"--dialect", "posix", "--privilege", "sudo", "--priv-password-ref", "offline/sudo-prod",
		"--tags", "prod,linux", "--desc", "prod template",
	}); code != clikit.ExitOK || !strings.Contains(outAdd.String(), "created profile=prod-linux") {
		t.Fatalf("profiles add 失败: code=%d out=%q stderr=%q", code, outAdd.String(), errAdd.String())
	}
	rtList, outList, _ := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtList, []string{"list", "--kind", "profiles", "--tag", "linux"}); code != clikit.ExitOK || !strings.Contains(outList.String(), "profile=prod-linux") {
		t.Fatalf("hosts list --kind profiles 失败: code=%d out=%q", code, outList.String())
	}
	rtGet, outGet, _ := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtGet, []string{"get", "--kind", "profile", "prod-linux"}); code != clikit.ExitOK ||
		!strings.Contains(outGet.String(), "profile: prod-linux") || !strings.Contains(outGet.String(), "jump:bastion") {
		t.Fatalf("hosts get --kind profile 失败: code=%d out=%q", code, outGet.String())
	}
	pID, _ := inventory.ParseProfileID("prod-linux")
	profWithOpts, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pID, Options: option.UnsetOptionLayer().WithBatchMode(true)})
	stub.profiles = []inventory.Profile{profWithOpts}
	rtUpd, outUpd, errUpd := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtUpd, []string{"profiles", "update", "--id", "prod-linux", "--desc", "v2", "--gc-old-secrets"}); code != clikit.ExitOK {
		t.Fatalf("profiles update 失败: code=%d stderr=%q", code, errUpd.String())
	}
	if bm, ok := stub.lastUpdateProf.Profile.Options().BatchMode().Get(); !ok || !bm || !strings.Contains(outUpd.String(), "updated profile=prod-linux") {
		t.Fatalf("profiles update 须保留既有 Options 并输出摘要: ok=%v val=%v out=%q", ok, bm, outUpd.String())
	}
	rtDel, outDel, errDel := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtDel, []string{"profiles", "delete", "--delete-unused-secrets", "--require-unreferenced", "prod-linux"}); code != clikit.ExitOK ||
		!stub.deleteCalled || !stub.lastDeleteProf.DeleteUnusedSecrets || !stub.lastDeleteProf.RequireSecretsUnreferenced || !strings.Contains(outDel.String(), "deleted profile=prod-linux") {
		t.Fatalf("profiles delete 异常: code=%d out=%q stderr=%q req=%+v", code, outDel.String(), errDel.String(), stub.lastDeleteProf)
	}
}

func assertSetDefaultIdentityCLI(t *testing.T, stub *p4ProfileStub) {
	t.Helper()
	rtSet, outSet, errSet := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtSet, []string{"set-default-identity", "ops-key"}); code != clikit.ExitOK {
		t.Fatalf("set-default-identity ops-key 失败: code=%d stderr=%q", code, errSet.String())
	}
	if gotID, ok := stub.lastDefIdent.IdentityID.Get(); !ok || gotID.String() != "ops-key" || !strings.Contains(outSet.String(), "default identity set to ops-key") {
		t.Fatalf("set-default-identity 结果失配: out=%q req=%+v", outSet.String(), stub.lastDefIdent)
	}
	rtClr, outClr, errClr := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtClr, []string{"set-default-identity", "--clear"}); code != clikit.ExitOK ||
		stub.lastDefIdent.IdentityID.IsSome() || !strings.Contains(outClr.String(), "default identity cleared") {
		t.Fatalf("set-default-identity --clear 异常: code=%d out=%q stderr=%q", code, outClr.String(), errClr.String())
	}
	for _, bad := range [][]string{{"set-default-identity"}, {"set-default-identity", "--clear", "ops-key"}} {
		rtBad, _, _ := newP4Runtime(t, stub, "")
		if code := cmdasset.RunHosts(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("非法 %v 期望 ExitUsage，实际=%d", bad, code)
		}
	}
}

func assertEffectiveTagFilterMatchesProfileTags(t *testing.T) {
	t.Helper()
	pID, _ := inventory.ParseProfileID("prod-linux")
	hid, _ := inventory.ParseHostID("h-tag")
	ep, _ := netaddr.ParseEndpoint("10.0.4.1:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-tag")
	u, _ := option.ParseUsername("ops")
	ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	id, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: ag})
	pTag, _ := inventory.ParseTag("from-profile")
	pWithTag, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pID, IdentityRef: algebraic.Some(iid), Tags: []inventory.Tag{pTag}})
	nid, _ := inventory.ParseNodeID("n-tag")
	nWithProf, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, Profiles: []inventory.ProfileID{pID}, Origin: inventory.NewOriginManaged()})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{id}, Profiles: []inventory.Profile{pWithTag}, Nodes: []inventory.Node{nWithProf},
	})
	if err != nil {
		t.Fatalf("NewGraph(profile tag): %v", err)
	}
	if matched := assetfmt.FilterNodesByEffectiveTag(g, g.Nodes(), g.Hosts(), "from-profile"); len(matched) != 1 || !matched[0].ID().Equal(nid) {
		t.Fatalf("FilterNodesByEffectiveTag 必须命中 Profile.Tags，实际=%v", matched)
	}
}

// TestHostsNodeUpsert_OmitIdentityWithProfiles 验证 `hosts add-node` 省略 `--identity` 并绑定 `--profile`/`--profiles`。
func TestHostsNodeUpsert_OmitIdentityWithProfiles(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1) 直接创建节点：省略 --identity，使用 --profile 与 --profiles。
	stub1 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt1, _, err1 := newP4Runtime(t, stub1, "")
	if code := cmdasset.RunHosts(context.Background(), rt1, []string{
		"add-node", "--id", "app-1", "--host", "h1", "--profile", "base", "--profiles", "prod",
	}); code != clikit.ExitOK {
		t.Fatalf("add-node 省略 --identity + --profile 失败: code=%d stderr=%q", code, err1.String())
	}
	if stub1.lastNodeMut.Node.IdentityRef().IsSome() || len(stub1.lastNodeMut.Node.Profiles()) != 2 {
		t.Fatalf("add-node 节点字段失配: ident=%v profiles=%v", stub1.lastNodeMut.Node.IdentityRef(), stub1.lastNodeMut.Node.Profiles())
	}

	// 2) 内联 --address + --profile 省略 --user：走三实体包且 Identity=None。
	stub2 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt2, _, err2 := newP4Runtime(t, stub2, "")
	if code := cmdasset.RunHosts(context.Background(), rt2, []string{
		"add-node", "--id", "app-2", "--address", "10.0.5.2:22", "--profile", "prod",
	}); code != clikit.ExitOK {
		t.Fatalf("add-node 内联 --address + --profile 省略 --user 失败: code=%d stderr=%q", code, err2.String())
	}
	if stub2.lastBundleReq.Identity.IsSome() || len(stub2.lastBundleReq.Node.Profiles()) != 1 {
		t.Fatalf("内联 --address + --profile 产物失配: %+v", stub2.lastBundleReq)
	}
}

// TestConfigImport_FollowIncludesSyncPruneAndSyncSource 验证 `config import` 全部 ADR-021 新标志与拒载约束。
func TestConfigImport_FollowIncludesSyncPruneAndSyncSource(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1) 本地文件 + --follow-includes --sync --prune --sync-source -> FilePath(Some), Reader==nil, ImportSyncPrune, sync 汇总含 update=/prune=。
	stub1 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt1, out1, err1 := newP4Runtime(t, stub1, "")
	if code := cmdasset.RunConfig(context.Background(), rt1, []string{
		"import", "--format", "openssh", "--file", "/tmp/work.ssh",
		"--follow-includes", "--sync", "--prune", "--sync-source", "work-ssh",
	}); code != clikit.ExitOK {
		t.Fatalf("config import --follow-includes --sync --prune 失败: code=%d stderr=%q", code, err1.String())
	}
	req1 := stub1.lastImportReq
	fp, hasFP := req1.FilePath.Get()
	sc, hasSC := req1.SyncScope.Get()
	if !hasFP || fp.String() != "/tmp/work.ssh" || req1.Reader != nil || !req1.FollowIncludes ||
		req1.SyncMode != inventory.ImportSyncPrune || !hasSC || sc.Format() != "openssh" || sc.SourceKey() != "work-ssh" {
		t.Fatalf("config import 请求参数失配: %+v", req1)
	}
	if !strings.Contains(out1.String(), "sync") || !strings.Contains(out1.String(), "update=") || !strings.Contains(out1.String(), "prune=") {
		t.Fatalf("sync 汇总文本缺少 label/update/prune 占位符: %q", out1.String())
	}

	// 2) --stdin --sync --sync-source -> Reader != nil, FilePath=None, ImportSyncUpsert。
	stub2 := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt2, _, err2 := newP4Runtime(t, stub2, "host,ip\nweb,10.0.0.1\n")
	if code := cmdasset.RunConfig(context.Background(), rt2, []string{
		"import", "--format", "csv", "--stdin", "--sync", "--sync-source", "team-csv",
	}); code != clikit.ExitOK {
		t.Fatalf("config import --stdin --sync --sync-source 失败: code=%d stderr=%q", code, err2.String())
	}
	if stub2.lastImportReq.Reader == nil || stub2.lastImportReq.FilePath.IsSome() || stub2.lastImportReq.SyncMode != inventory.ImportSyncUpsert {
		t.Fatalf("stdin sync 请求失配: %+v", stub2.lastImportReq)
	}

	// 3) 拒载组合：--prune 缺 --sync；--follow-includes 配 --stdin；--sync 配 --stdin 缺 --sync-source/--source-name；--file 与 --stdin 互斥。
	for _, bad := range [][]string{
		{"import", "--format", "openssh", "--file", "/tmp/work.ssh", "--prune"},
		{"import", "--format", "openssh", "--stdin", "--follow-includes"},
		{"import", "--format", "csv", "--stdin", "--sync"},
		{"import", "--format", "openssh", "--file", "/tmp/work.ssh", "--stdin"},
		{"import", "--format", "openssh", "--stdin", "--file", "/tmp/work.ssh"},
		{"import", "--format", "openssh", "/tmp/work.ssh", "--stdin"},
		{"import", "--format", "openssh", "--stdin", "/tmp/work.ssh"},
	} {
		rtBad, _, _ := newP4Runtime(t, &p4ProfileStub{p3AssetStub: &p3AssetStub{}}, "host,ip\n")
		if code := cmdasset.RunConfig(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("非法 config %v 期望 ExitUsage，实际=%d", bad, code)
		}
	}

	assertConfigImportSymlinkPolicyAndTilde(t)
}

func assertConfigImportSymlinkPolicyAndTilde(t *testing.T) {
	t.Helper()
	// 4) R-B9：--file 默认 SymlinkReject，显式 --symlink-policy follow_operator_source 透传；--stdin 恒保持 SymlinkReject。
	stubDef := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rtDef, _, errDef := newP4Runtime(t, stubDef, "")
	if code := cmdasset.RunConfig(context.Background(), rtDef, []string{"import", "--format", "csv", "--file", "/tmp/hosts.csv"}); code != clikit.ExitOK {
		t.Fatalf("config import default symlink policy 失败: code=%d stderr=%q", code, errDef.String())
	}
	if stubDef.lastImportReq.SymlinkPolicy != pathalg.SymlinkReject {
		t.Fatalf("默认 --file SymlinkPolicy 必须为 SymlinkReject，实际=%v", stubDef.lastImportReq.SymlinkPolicy)
	}

	stubFollow := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rtFollow, _, errFollow := newP4Runtime(t, stubFollow, "")
	if code := cmdasset.RunConfig(context.Background(), rtFollow, []string{
		"import", "--format", "csv", "--file", "/tmp/hosts.csv", "--symlink-policy", "follow_operator_source",
	}); code != clikit.ExitOK {
		t.Fatalf("config import follow_operator_source 失败: code=%d stderr=%q", code, errFollow.String())
	}
	if stubFollow.lastImportReq.SymlinkPolicy != pathalg.SymlinkFollowOperatorSource {
		t.Fatalf("显式 --symlink-policy follow_operator_source 未透传至 ImportRequest: got=%v", stubFollow.lastImportReq.SymlinkPolicy)
	}

	stubStdin := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rtStdin, _, errStdin := newP4Runtime(t, stubStdin, "host,ip\nweb,10.0.0.1\n")
	if code := cmdasset.RunConfig(context.Background(), rtStdin, []string{
		"import", "--format", "csv", "--stdin", "--symlink-policy", "follow_operator_source",
	}); code != clikit.ExitOK {
		t.Fatalf("config import --stdin 失败: code=%d stderr=%q", code, errStdin.String())
	}
	if stubStdin.lastImportReq.SymlinkPolicy != pathalg.SymlinkReject {
		t.Fatalf("--stdin 路径必须保持 SymlinkPolicy 零值 SymlinkReject，实际=%v", stubStdin.lastImportReq.SymlinkPolicy)
	}

	// 5) Minor #3：字面量 ~/ 经注入的 ResolveHomeDir 正确展开，未注入时报错绝不拼成 <cwd>/~/...。
	stubHome := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rtHome, _, errHome := newP4Runtime(t, stubHome, "")
	rtHome.Hooks.ResolveHomeDir = func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/home/ops") }
	if code := cmdasset.RunConfig(context.Background(), rtHome, []string{"import", "--format", "openssh", "--file", "~/.ssh/config"}); code != clikit.ExitOK {
		t.Fatalf("config import ~/ 展开失败: code=%d stderr=%q", code, errHome.String())
	}
	if gotFP, ok := stubHome.lastImportReq.FilePath.Get(); !ok || gotFP.String() != "/home/ops/.ssh/config" {
		t.Fatalf("字面量 ~/ 未按 ResolveHomeDir 展开: ok=%v got=%q", ok, gotFP.String())
	}

	stubNoHome := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rtNoHome, _, _ := newP4Runtime(t, stubNoHome, "")
	if code := cmdasset.RunConfig(context.Background(), rtNoHome, []string{"import", "--format", "openssh", "--file", "~/.ssh/config"}); code == clikit.ExitOK {
		t.Fatalf("未注入 ResolveHomeDir 时传 ~/ 必须报错，绝不得拼成 <cwd>/~/...: got=%+v", stubNoHome.lastImportReq.FilePath)
	}
}

// TestHostsProfilesUpdate_FullMergeGCOldSecretsAndNoErrorSwallowing 验证 Blocker #1 根治：
//   - 局部更新（仅传 --desc --gc-old-secrets）完整保留其余全部 7 个持久化字段，绝不误删未触及的 PrivilegePasswordRef；
//   - 单独更新 --priv-password-ref 或 --privilege-non-interactive 正确合并既有 Privilege；
//   - 显式清空字段（--identity "" / --tags "" / --desc ""）生效；
//   - 领域构造失败（如 --privilege none 与既有 PrivilegePasswordRef 冲突）立即 rt.Fail 返回 ExitUsage，绝不吞错调用 UpdateProfile。
func TestHostsProfilesUpdate_FullMergeGCOldSecretsAndNoErrorSwallowing(t *testing.T) {
	defer goleak.VerifyNone(t)

	pID, _ := inventory.ParseProfileID("prod-linux")
	idOps, _ := inventory.ParseIdentityID("ops-key")
	jumpLayer, _ := option.ParseOptionKV("ProxyJump", "bastion")
	execLP, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPOSIX), Interpreter: execution.InterpreterBash, Login: execution.LoginModeLogin,
	})
	privSudo, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	privRef, _ := secret.ParseRef("offline/sudo-prod")
	tProd, _ := inventory.ParseTag("prod")
	tLinux, _ := inventory.ParseTag("linux")
	fullOrig, err := inventory.NewProfile(inventory.ProfileSpec{
		ID:                   pID,
		IdentityRef:          algebraic.Some(idOps),
		Proxy:                jumpLayer.Layer().Proxy(),
		Options:              option.UnsetOptionLayer().WithBatchMode(true),
		Execution:            algebraic.Some(execLP),
		Privilege:            algebraic.Some(privSudo),
		PrivilegePasswordRef: algebraic.Some(privRef),
		Tags:                 []inventory.Tag{tProd, tLinux},
		Description:          "original desc",
	})
	if err != nil {
		t.Fatalf("NewProfile(fullOrig): %v", err)
	}

	// 1) 局部更新仅改 --desc 且带 --gc-old-secrets：全部其余 7 个字段（含 PrivilegePasswordRef 与 Options）必须 100% 保留。
	stub := &p4ProfileStub{p3AssetStub: &p3AssetStub{}, profiles: []inventory.Profile{fullOrig}}
	rt1, _, err1 := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rt1, []string{
		"profiles", "update", "--id", "prod-linux", "--desc", "v2", "--gc-old-secrets",
	}); code != clikit.ExitOK {
		t.Fatalf("局部 profiles update 失败: code=%d stderr=%q", code, err1.String())
	}
	got := stub.lastUpdateProf.Profile
	gotIdent, hasIdent := got.IdentityRef().Get()
	gotExec, hasExec := got.Execution().Get()
	gotPriv, hasPriv := got.Privilege().Get()
	gotRef, hasRef := got.PrivilegePasswordRef().Get()
	gotBM, hasBM := got.Options().BatchMode().Get()
	if got.Description() != "v2" || !hasIdent || !gotIdent.Equal(idOps) ||
		!option.EqualProxyRoute(got.Proxy(), fullOrig.Proxy()) ||
		!hasExec || !gotExec.Equal(execLP) ||
		!hasPriv || !gotPriv.Equal(privSudo) ||
		!hasRef || !gotRef.Equal(privRef) ||
		!slices.Equal(got.Tags(), fullOrig.Tags()) ||
		!hasBM || !gotBM {
		t.Fatalf("局部更新破坏了未触及字段: got=%+v", got)
	}

	// 2) 仅更新 --priv-password-ref 与 --privilege-non-interactive：合并既有 Privilege=sudo 成功。
	rt2, _, err2 := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rt2, []string{
		"profiles", "update", "--id", "prod-linux", "--priv-password-ref", "offline/sudo-v2", "--privilege-non-interactive",
	}); code != clikit.ExitOK {
		t.Fatalf("仅更新 priv-password-ref 与 non-interactive 失败: code=%d stderr=%q", code, err2.String())
	}
	got2 := stub.lastUpdateProf.Profile
	got2Priv, _ := got2.Privilege().Get()
	got2Ref, _ := got2.PrivilegePasswordRef().Get()
	if got2Priv.Method() != inventory.PrivilegePolicySudo || !got2Priv.NonInteractive() || got2Ref.String() != "offline/sudo-v2" {
		t.Fatalf("合并提权子字段失配: priv=%+v ref=%s", got2Priv, got2Ref)
	}

	// 3) 领域冲突（--privilege none 未清空既有 PrivilegePasswordRef）：必须立即 ExitUsage 拒绝，零吞错且不调用 UpdateProfile。
	prevCalls := stub.updateProfCnt
	rt3, _, _ := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rt3, []string{
		"profiles", "update", "--id", "prod-linux", "--privilege", "none",
	}); code != clikit.ExitUsage || stub.updateProfCnt != prevCalls {
		t.Fatalf("领域校验失败必须返回 ExitUsage 且禁调 UpdateProfile: code=%d callsBefore=%d callsAfter=%d", code, prevCalls, stub.updateProfCnt)
	}

	// 4) 显式清空（--identity "" / --tags "" / --desc "" / --privilege "" / --priv-password-ref ""）：显式字段被清空，未触及的 Options 保留。
	rt4, _, err4 := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rt4, []string{
		"profiles", "update", "--id", "prod-linux", "--identity", "", "--tags", "", "--desc", "", "--privilege", "", "--priv-password-ref", "",
	}); code != clikit.ExitOK {
		t.Fatalf("显式清空字段失败: code=%d stderr=%q", code, err4.String())
	}
	got4 := stub.lastUpdateProf.Profile
	if got4.IdentityRef().IsSome() || len(got4.Tags()) != 0 || got4.Description() != "" || got4.Privilege().IsSome() || got4.PrivilegePasswordRef().IsSome() {
		t.Fatalf("显式清空字段未生效: %+v", got4)
	}
	if bm4, ok4 := got4.Options().BatchMode().Get(); !ok4 || !bm4 {
		t.Fatalf("显式清空其余字段时不得丢失未触及 Options: ok=%v bm=%v", ok4, bm4)
	}
}

// TestHostsCLIUpdate_PreserveSyncSourceAndInlineHostAliases 验证 Major #1 根治：
// `--sync` 导入的 Host、Identity 与内联 Node 经 CLI 更新后均完整保留 SyncSource 与 Host.Aliases。
func TestHostsCLIUpdate_PreserveSyncSourceAndInlineHostAliases(t *testing.T) {
	defer goleak.VerifyNone(t)

	ssHost, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "team-cfg", ExternalID: "web-h"})
	ssIdent, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "team-cfg", ExternalID: "web-id"})
	ssNode, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "team-cfg", ExternalID: "web-n"})
	hid, _ := inventory.ParseHostID("host-sync")
	ep, _ := netaddr.ParseEndpoint("10.0.8.1:22")
	alHost, _ := inventory.ParseAlias("sync-edge")
	origHost, _ := inventory.NewHost(inventory.HostSpec{
		ID: hid, Endpoint: ep, Aliases: []inventory.Alias{alHost}, SyncSource: algebraic.Some(ssHost),
	})
	iid, _ := inventory.ParseIdentityID("id-sync")
	uOrig, _ := option.ParseUsername("ops")
	ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	origIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{
		ID: iid, User: uOrig, Auth: ag, SyncSource: algebraic.Some(ssIdent),
	})
	nid, _ := inventory.ParseNodeID("node-sync")
	origNode, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ssNode),
	})
	stub := &p4ProfileStub{
		p3AssetStub: &p3AssetStub{nodes: []inventory.Node{origNode}},
		hostsByID:   map[string]inventory.Host{hid.String(): origHost},
		identByID:   map[string]inventory.Identity{iid.String(): origIdent},
	}

	// 1) hosts update-host 保留 Host.SyncSource。
	rtH, _, errH := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtH, []string{
		"update-host", "--id", "host-sync", "--address", "10.0.8.2:2222", "--desc", "edited",
	}); code != clikit.ExitOK {
		t.Fatalf("update-host 失败: code=%d stderr=%q", code, errH.String())
	}
	if gotSS, ok := stub.lastHostMut.Host.SyncSource().Get(); !ok || !gotSS.Equal(ssHost) {
		t.Fatalf("update-host 必须保留 SyncSource: ok=%v got=%v", ok, gotSS)
	}

	// 2) hosts update-identity 保留 Identity.SyncSource。
	rtI, _, errI := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtI, []string{
		"update-identity", "--id", "id-sync", "--user", "deploy", "--auth-kind", "agent",
	}); code != clikit.ExitOK {
		t.Fatalf("update-identity 失败: code=%d stderr=%q", code, errI.String())
	}
	if gotSS, ok := stub.lastIdentMut.Identity.SyncSource().Get(); !ok || !gotSS.Equal(ssIdent) {
		t.Fatalf("update-identity 必须保留 SyncSource: ok=%v got=%v", ok, gotSS)
	}

	assertInlineNodeUpdatePreservesSyncAndAliases(t, stub, iid, alHost, ssHost, ssIdent, ssNode)
}

func assertInlineNodeUpdatePreservesSyncAndAliases(
	t *testing.T,
	stub *p4ProfileStub,
	iid inventory.IdentityID,
	alHost inventory.Alias,
	ssHost, ssIdent, ssNode inventory.SyncSource,
) {
	t.Helper()
	// 3) 内联 hosts update-node（含 --user）保留 Host.SyncSource、Host.Aliases、Identity.SyncSource 与 Node.SyncSource。
	rtN1, _, errN1 := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtN1, []string{
		"update-node", "--id", "node-sync", "--address", "10.0.8.3:22", "--user", "ops2",
	}); code != clikit.ExitOK {
		t.Fatalf("inline update-node (--address --user) 失败: code=%d stderr=%q", code, errN1.String())
	}
	b1 := stub.lastBundleReq
	b1Ident, hasB1Ident := b1.Identity.Get()
	if gotHSS, ok := b1.Host.SyncSource().Get(); !ok || !gotHSS.Equal(ssHost) || !slices.Equal(b1.Host.Aliases(), []inventory.Alias{alHost}) {
		t.Fatalf("内联 update-node 必须保留 Host.SyncSource 与 Host.Aliases: ss=%v aliases=%v", b1.Host.SyncSource(), b1.Host.Aliases())
	}
	if !hasB1Ident {
		t.Fatal("内联 update-node 应包含更新后的 Identity")
	}
	if gotISS, ok := b1Ident.SyncSource().Get(); !ok || !gotISS.Equal(ssIdent) {
		t.Fatalf("内联 update-node 必须保留 Identity.SyncSource: ok=%v got=%v", ok, gotISS)
	}
	if gotNSS, ok := b1.Node.SyncSource().Get(); !ok || !gotNSS.Equal(ssNode) {
		t.Fatalf("内联 update-node 必须保留 Node.SyncSource: ok=%v got=%v", ok, gotNSS)
	}

	// 4) 内联仅改地址 hosts update-node（省略 --user，联动 Minor #2）保留 Host.SyncSource、Host.Aliases 与原 Identity。
	rtN2, _, errN2 := newP4Runtime(t, stub, "")
	if code := cmdasset.RunHosts(context.Background(), rtN2, []string{
		"update-node", "--id", "node-sync", "--address", "10.0.8.4:22",
	}); code != clikit.ExitOK {
		t.Fatalf("inline update-node (address-only) 失败: code=%d stderr=%q", code, errN2.String())
	}
	b2 := stub.lastBundleReq
	if gotHSS, ok := b2.Host.SyncSource().Get(); !ok || !gotHSS.Equal(ssHost) || !slices.Equal(b2.Host.Aliases(), []inventory.Alias{alHost}) {
		t.Fatalf("仅改地址 update-node 必须保留 Host.SyncSource 与 Host.Aliases: ss=%v aliases=%v", b2.Host.SyncSource(), b2.Host.Aliases())
	}
	if b2Ident, ok := b2.Identity.Get(); !ok || !b2Ident.ID().Equal(iid) {
		t.Fatalf("仅改地址 update-node 必须完整保留原 Identity: ok=%v ident=%v", ok, b2Ident)
	}
}
