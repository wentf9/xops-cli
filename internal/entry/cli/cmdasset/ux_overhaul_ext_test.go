package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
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
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type uxOverhaulStub struct {
	*renameManageStub
	rev               engine.Revision
	shellResByTarget  map[string]engine.ShellProbeResult
	resolveRes        engine.ResolvedTarget
	importPlanPreview engine.ImportPreview
	vaultStatusResp   engine.VaultStatus
	lastImportReq     engine.ImportRequest
	bundleErr         error
}

func (s *uxOverhaulStub) UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (res engine.MutationResult, err error) {
	if s.bundleErr != nil {
		return res, s.bundleErr
	}
	return s.renameManageStub.UpsertManagedNodeBundle(ctx, req)
}

func (s *uxOverhaulStub) ListHosts(_ context.Context, _ engine.InventoryQueryRequest) ([]inventory.Host, engine.Revision, error) {
	return s.graph.Hosts(), s.rev, nil
}

func (s *uxOverhaulStub) ListIdentities(_ context.Context, _ engine.InventoryQueryRequest) ([]inventory.Identity, engine.Revision, error) {
	return s.graph.Identities(), s.rev, nil
}

func (s *uxOverhaulStub) GetHost(_ context.Context, id inventory.HostID, _ engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	if got, ok := s.graph.LookupHost(id.String()); ok {
		return got, s.rev, nil
	}
	return h, s.rev, engine.ErrNotFound
}

func (s *uxOverhaulStub) GetIdentity(_ context.Context, id inventory.IdentityID, _ engine.InventoryQueryRequest) (it inventory.Identity, rev engine.Revision, err error) {
	for _, cand := range s.graph.Identities() {
		if cand.ID().Equal(id) {
			return cand, s.rev, nil
		}
	}
	return it, s.rev, engine.ErrNotFound
}

func (s *uxOverhaulStub) ProbeShell(_ context.Context, req engine.ProbeShellRequest) (engine.ShellProbeResult, error) {
	s.mu.Lock()
	s.probedTargets = append(s.probedTargets, req.TargetSpec)
	err := s.probeErrByTarget[req.TargetSpec]
	res := s.shellResByTarget[req.TargetSpec]
	s.mu.Unlock()
	return res, err
}

func (s *uxOverhaulStub) ResolveTarget(_ context.Context, _ engine.ResolveTargetRequest) (engine.ResolvedTarget, error) {
	return s.resolveRes, nil
}

func (s *uxOverhaulStub) PlanImport(_ context.Context, req engine.ImportRequest) (engine.ImportPreview, error) {
	s.lastImportReq = req
	return s.importPlanPreview, nil
}

func (s *uxOverhaulStub) VaultStatus(_ context.Context, _ engine.VaultOpRequest) (engine.VaultStatus, error) {
	return s.vaultStatusResp, nil
}

func buildUXFixtureGraph(t *testing.T) (inventory.Graph, engine.Revision) {
	t.Helper()
	hID, _ := inventory.ParseHostID("host-ubuntu")
	hAl, _ := inventory.ParseAlias("ub-host")
	ep, _ := netaddr.ParseEndpoint("192.0.2.10:2222")
	host, _ := inventory.NewHost(inventory.HostSpec{
		ID: hID, Endpoint: ep, Aliases: []inventory.Alias{hAl}, Description: "ubuntu host",
	})
	idID, _ := inventory.ParseIdentityID("id-ops")
	user, _ := option.ParseUsername("deploy")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: user, Auth: auth, Description: "ops key"})
	profID, _ := inventory.ParseProfileID("linux-base")
	profTag, _ := inventory.ParseTag("linux")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profID, Tags: []inventory.Tag{profTag}})
	nID, _ := inventory.ParseNodeID("node-ubuntu")
	nAl, _ := inventory.ParseAlias("ubuntu")
	nTag, _ := inventory.ParseTag("prod")
	lp, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	priv, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID),
		Profiles: []inventory.ProfileID{profID}, Aliases: []inventory.Alias{nAl},
		Tags: []inventory.Tag{nTag}, Execution: algebraic.Some(lp),
		Privilege: algebraic.Some(priv), Origin: inventory.NewOriginManaged(),
		Description: "Primary Ubuntu VM",
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{prof}, Nodes: []inventory.Node{node},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	rev, _ := engine.ParseRevision("sha256:0123456789abcdef0123456789abcdef")
	return g, rev
}

func newUXRuntime(t *testing.T, stub *uxOverhaulStub, locale domi18n.Locale, tty bool) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(locale),
		Hooks: clikit.SubEntryHooks{
			ResolveWorkDir: func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/work") },
			ResolveHomeDir: func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/home/ops") },
		},
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := assetHandle(stub)
			h.StreamTTYCols = func(io.Writer) (int, bool) {
				if tty {
					return 100, true
				}
				return 0, false
			}
			return h, nil
		},
	}
	return rt, &out, &errBuf
}

func TestUXOverhaul_PartialUpdatesAndTwoArgHostsAdd(t *testing.T) {
	defer goleak.VerifyNone(t)
	g, rev := buildUXFixtureGraph(t)
	stub := &uxOverhaulStub{
		renameManageStub: &renameManageStub{p3AssetStub: &p3AssetStub{nodes: g.Nodes()}, graph: g},
		rev:              rev,
	}

	rt, out, errBuf := newUXRuntime(t, stub, domi18n.LocaleZh, false)
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"node", "update", "ubuntu", "--privilege", "su"}); code != clikit.ExitOK {
		t.Fatalf("partial node update 失败: code=%d stderr=%q", code, errBuf.String())
	}
	if len(stub.updatedNodes) == 0 {
		t.Fatal("未调用 UpdateNode")
	}
	updNode := stub.updatedNodes[len(stub.updatedNodes)-1].Node
	gotIdent, hasIdent := updNode.IdentityRef().Get()
	gotPriv, hasPriv := updNode.Privilege().Get()
	if updNode.ID().String() != "node-ubuntu" || updNode.HostRef().String() != "host-ubuntu" ||
		!hasIdent || gotIdent.String() != "id-ops" ||
		len(updNode.Profiles()) != 1 || !hasPriv || gotPriv.Method() != inventory.PrivilegePolicySu {
		t.Fatalf("局部更新节点未正确保留原字段: %+v", updNode)
	}
	if !strings.Contains(out.String(), "已更新节点 node-ubuntu") || strings.Contains(out.String(), "持久性=committed") {
		t.Fatalf("自然语言变更摘要异常: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"host", "update", "ub-host", "--desc", "patched desc"}); code != clikit.ExitOK {
		t.Fatalf("partial host update 失败: code=%d stderr=%q", code, errBuf.String())
	}
	if stub.lastHostReq.Host.ID().String() != "host-ubuntu" ||
		stub.lastHostReq.Host.Endpoint().String() != "192.0.2.10:2222" ||
		stub.lastHostReq.Host.Description() != "patched desc" ||
		len(stub.lastHostReq.Host.Aliases()) != 1 {
		t.Fatalf("局部更新主机未保留原端点/别名: %+v", stub.lastHostReq.Host)
	}

	out.Reset()
	errBuf.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"identity", "update", "id-ops", "--desc", "new key desc"}); code != clikit.ExitOK {
		t.Fatalf("partial identity update 失败: code=%d stderr=%q", code, errBuf.String())
	}
	if stub.lastIdentReq.Identity.User().String() != "deploy" ||
		stub.lastIdentReq.Identity.Auth().Kind() != inventory.AuthMethodKindAgent ||
		stub.lastIdentReq.Identity.Description() != "new key desc" {
		t.Fatalf("局部更新身份未保留原用户/认证方式: %+v", stub.lastIdentReq.Identity)
	}

	assertPluralGroupsAndTwoArgAdd(t, rt, stub, out, errBuf)
}

func assertPluralGroupsAndTwoArgAdd(t *testing.T, rt *clikit.Runtime, stub *uxOverhaulStub, out, errBuf *bytes.Buffer) {
	t.Helper()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"node", "update", "ubuntu", "--id", "node-ubuntu", "--desc", "x"}); code != clikit.ExitUsage {
		t.Fatalf("同时指定位置 ID 与 --id 期望 ExitUsage，实际=%d", code)
	}
	for _, groupArgs := range [][]string{{"nodes", "list"}, {"hosts", "list"}, {"identities", "list"}} {
		out.Reset()
		errBuf.Reset()
		if code := cmdasset.RunHosts(context.Background(), rt, groupArgs); code != clikit.ExitOK || out.Len() == 0 {
			t.Fatalf("复数资源组 %v 失败: code=%d out=%q err=%q", groupArgs, code, out.String(), errBuf.String())
		}
	}
	out.Reset()
	errBuf.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"add", "web1", "deploy@192.0.2.20:2222", "--tag", "prod"}); code != clikit.ExitOK {
		t.Fatalf("2-arg hosts add 失败: code=%d stderr=%q", code, errBuf.String())
	}
	if stub.lastBundleReq.Node.ID().String() != "web1" || stub.lastBundleReq.Host.Endpoint().String() != "192.0.2.20:2222" {
		t.Fatalf("2-arg hosts add 产物异常: node=%s ep=%s", stub.lastBundleReq.Node.ID(), stub.lastBundleReq.Host.Endpoint())
	}
}

func TestUXOverhaul_EmptyListTTYOnboarding(t *testing.T) {
	defer goleak.VerifyNone(t)
	emptyG, _ := inventory.NewGraph(inventory.GraphSpec{})
	rev, _ := engine.ParseRevision("rev-0")
	emptyStub := &uxOverhaulStub{
		renameManageStub: &renameManageStub{p3AssetStub: &p3AssetStub{}, graph: emptyG},
		rev:              rev,
	}
	rtTTY, outTTY, _ := newUXRuntime(t, emptyStub, domi18n.LocaleZh, true)
	if code := cmdasset.RunHosts(context.Background(), rtTTY, []string{"list"}); code != clikit.ExitOK ||
		!strings.Contains(outTTY.String(), "xops hosts add") || !strings.Contains(outTTY.String(), "xops config import") {
		t.Fatalf("空列表 TTY 应展示引导指南: code=%d out=%q", code, outTTY.String())
	}
	rtPipe, outPipe, _ := newUXRuntime(t, emptyStub, domi18n.LocaleZh, false)
	if code := cmdasset.RunHosts(context.Background(), rtPipe, []string{"list"}); code != clikit.ExitOK || strings.TrimSpace(outPipe.String()) != "" {
		t.Fatalf("空列表非 TTY 应保持空白输出: code=%d out=%q", code, outPipe.String())
	}
}

func TestUXOverhaul_MultiProbeAndLocalizedResolveTrace(t *testing.T) {
	defer goleak.VerifyNone(t)
	g, rev := buildUXFixtureGraph(t)
	posixRes := mustUnmarshalJSON[engine.ShellProbeResult](t, `{"dialect":"posix","interpreter":"bash","os_family":"linux","probe_stage":2}`)
	winRes := mustUnmarshalJSON[engine.ShellProbeResult](t, `{"dialect":"powershell","interpreter":"powershell","os_family":"windows","probe_stage":1}`)
	stub := &uxOverhaulStub{
		renameManageStub: &renameManageStub{p3AssetStub: &p3AssetStub{nodes: g.Nodes()}, graph: g},
		rev:              rev,
		shellResByTarget: map[string]engine.ShellProbeResult{"ubuntu": posixRes, "win": winRes},
	}

	rt, out, _ := newUXRuntime(t, stub, domi18n.LocaleZh, false)
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"probe", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("single probe 失败: %d", code)
	}
	if !strings.Contains(out.String(), "[成功] ubuntu") || strings.Contains(out.String(), "探测完成") || strings.Contains(out.String(), "已保存=false") {
		t.Fatalf("单目标 probe 输出异常:\n%s", out.String())
	}

	out.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"probe", "ubuntu", "win"}); code != clikit.ExitOK {
		t.Fatalf("multi probe 失败: %d", code)
	}
	for _, want := range []string{"目标", "状态", "ubuntu", "win", "powershell", "探测完成：2 台成功，0 台失败"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("多目标 probe 输出缺少 %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "已保存=false") {
		t.Fatalf("未传 --save 时不应输出 已保存=false:\n%s", out.String())
	}
}

func TestUXOverhaul_ConfigImportAutoDetectAndCredsStatus(t *testing.T) {
	defer goleak.VerifyNone(t)
	g, rev := buildUXFixtureGraph(t)
	stub := &uxOverhaulStub{
		renameManageStub: &renameManageStub{p3AssetStub: &p3AssetStub{nodes: g.Nodes()}, graph: g},
		rev:              rev,
		vaultStatusResp:  mustDecodeStatus(t, `{"state":"locked","known_stores":["offline"],"unlock_mode":"key_file","non_interactive":true}`),
	}

	rt, out, errBuf := newUXRuntime(t, stub, domi18n.LocaleZh, false)
	if code := cmdasset.RunConfig(context.Background(), rt, []string{"import", "~/.ssh/config", "--plan"}); code != clikit.ExitOK {
		t.Fatalf("positional config import ~/.ssh/config 失败: code=%d stderr=%q", code, errBuf.String())
	}
	if stub.lastImportReq.Format != "openssh" {
		t.Fatalf("期望自动探测 openssh，实际=%q", stub.lastImportReq.Format)
	}
	if strings.Contains(out.String(), "已应用=false") {
		t.Fatalf("config import 计划输出含噪音:\n%q", out.String())
	}
	var diffBuf bytes.Buffer
	assetfmt.RenderImportReportText(rt.Loc(), &diffBuf, i18n.KeyCLIConfigImportLabelPlan, rev, false, inventory.ImportReport{
		SourceFormat: "openssh",
		AddCount:     1,
		Entries:      []inventory.ImportEntry{{Action: inventory.ImportActionAdd, AssetKind: "node", AssetID: "web-1", Reason: ""}},
	})
	if strings.Contains(diffBuf.String(), "web-1 \n") || !strings.Contains(diffBuf.String(), "  [add] node/web-1\n") {
		t.Fatalf("config import diff 行含尾随空格:\n%q", diffBuf.String())
	}

	rt.Hooks.ReadOperatorFile = func(_ context.Context, fp pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, _ int64) ([]byte, error) {
		switch fp.String() {
		case "/tmp/myhosts":
			return []byte("# comment\nHost app1\n  HostName 10.0.0.1\n  User ops\n"), nil
		case "/tmp/mycsv":
			return []byte("name,host,user\nweb1,10.0.0.2,ops\n"), nil
		default:
			return []byte("hello world nothing structured here\n"), nil
		}
	}
	if code := cmdasset.RunConfig(context.Background(), rt, []string{"import", "/tmp/myhosts", "--plan"}); code != clikit.ExitOK || stub.lastImportReq.Format != "openssh" {
		t.Fatalf("内容嗅探 openssh 失败: code=%d fmt=%q stderr=%q", code, stub.lastImportReq.Format, errBuf.String())
	}
	if code := cmdasset.RunConfig(context.Background(), rt, []string{"import", "/tmp/mycsv", "--plan"}); code != clikit.ExitOK || stub.lastImportReq.Format != "csv" {
		t.Fatalf("内容嗅探 csv 失败: code=%d fmt=%q stderr=%q", code, stub.lastImportReq.Format, errBuf.String())
	}
	errBuf.Reset()
	if code := cmdasset.RunConfig(context.Background(), rt, []string{"import", "/tmp/unknown.txt", "--plan"}); code != clikit.ExitUsage ||
		!strings.Contains(errBuf.String(), "openssh") || !strings.Contains(errBuf.String(), "csv") {
		t.Fatalf("未知格式应返回 ExitUsage 并列出 openssh/csv: code=%d stderr=%q", code, errBuf.String())
	}

	assertCredsKeyFileReadyAndInitWording(t, rt, stub, out)
}

func assertCredsKeyFileReadyAndInitWording(t *testing.T, rt *clikit.Runtime, stub *uxOverhaulStub, out *bytes.Buffer) {
	t.Helper()
	out.Reset()
	if code := cmdasset.RunVault(context.Background(), rt, []string{"status"}); code != clikit.ExitOK || !strings.Contains(out.String(), "待机（使用密钥文件按需自动解锁）") {
		t.Fatalf("zh creds status key_file 文案失配: code=%d out=%q", code, out.String())
	}
	rtEn, outEn, _ := newUXRuntime(t, stub, domi18n.LocaleEn, false)
	if code := cmdasset.RunVault(context.Background(), rtEn, []string{"status"}); code != clikit.ExitOK || !strings.Contains(outEn.String(), "ready (auto-unlock via key_file)") {
		t.Fatalf("en creds status key_file 文案失配: code=%d out=%q", code, outEn.String())
	}
	outEn.Reset()
	if code := cmdasset.RunVault(context.Background(), rtEn, []string{"status", "--json"}); code != clikit.ExitOK {
		t.Fatalf("creds status --json 失败: code=%d", code)
	}
	var stJSON map[string]any
	if err := jsonv2.Unmarshal(outEn.Bytes(), &stJSON); err != nil || stJSON["state"] != "locked" || stJSON["unlock_mode"] != "key_file" {
		t.Fatalf("creds status --json 契约不得改变: err=%v raw=%q", err, outEn.String())
	}
	out.Reset()
	if code := cmdasset.RunVault(context.Background(), rt, []string{"init"}); code != clikit.ExitOK || !strings.Contains(out.String(), "凭据库初始化完成") || strings.Contains(out.String(), "init 成功") {
		t.Fatalf("zh creds init 文案异常: code=%d out=%q", code, out.String())
	}
}

func TestUXOverhaul_HelpLineWidthAndNoJargon(t *testing.T) {
	defer goleak.VerifyNone(t)
	g, rev := buildUXFixtureGraph(t)
	stub := &uxOverhaulStub{
		renameManageStub: &renameManageStub{p3AssetStub: &p3AssetStub{nodes: g.Nodes()}, graph: g},
		rev:              rev,
	}
	jargon := []string{"FormatImporter", "OperatorReadFS", "PlanImport", "ApplyImport", "CAS"}
	cases := []struct {
		fn   func(context.Context, *clikit.Runtime, []string) int
		args []string
	}{
		{cmdasset.RunHosts, []string{"--help"}},
		{cmdasset.RunHosts, []string{"list", "--help"}},
		{cmdasset.RunHosts, []string{"add", "--help"}},
		{cmdasset.RunHosts, []string{"probe", "--help"}},
		{cmdasset.RunHosts, []string{"node", "--help"}},
		{cmdasset.RunHosts, []string{"node", "update", "--help"}},
		{cmdasset.RunHosts, []string{"host", "--help"}},
		{cmdasset.RunHosts, []string{"identity", "--help"}},
		{cmdasset.RunHosts, []string{"profile", "--help"}},
		{cmdasset.RunConfig, []string{"--help"}},
		{cmdasset.RunConfig, []string{"init", "--help"}},
		{cmdasset.RunInit, []string{"--help"}},
		{cmdasset.RunConfig, []string{"import", "--help"}},
		{cmdasset.RunVault, []string{"--help"}},
		{cmdasset.RunVault, []string{"status", "--help"}},
		{cmdasset.RunVault, []string{"migrate", "--help"}},
	}
	for _, loc := range []domi18n.Locale{domi18n.LocaleZh, domi18n.LocaleEn} {
		for _, tc := range cases {
			rt, out, errBuf := newUXRuntime(t, stub, loc, false)
			if code := tc.fn(context.Background(), rt, tc.args); code != clikit.ExitOK || out.Len() == 0 {
				t.Fatalf("help(%s) %v 失败: code=%d err=%q", loc, tc.args, code, errBuf.String())
			}
			assertHelpCleanAndCompact(t, loc, tc.args, out.String(), jargon)
		}
	}
}

func assertHelpCleanAndCompact(t *testing.T, loc domi18n.Locale, args []string, text string, jargon []string) {
	t.Helper()
	for _, bad := range jargon {
		if strings.Contains(text, bad) {
			t.Fatalf("help(%s) %v 泄露内部术语 %q:\n%s", loc, args, bad, text)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if w := termkit.VisibleWidth(line); w > 96 {
			t.Fatalf("help(%s) %v 行宽=%d 超出紧凑阈值 (<=96): %q", loc, args, w, line)
		}
	}
}

func TestUXOverhaul_HostsAddUserFlagAndMissingIdentityHint(t *testing.T) {
	defer goleak.VerifyNone(t)
	g, rev := buildUXFixtureGraph(t)
	stub := &uxOverhaulStub{
		renameManageStub: &renameManageStub{p3AssetStub: &p3AssetStub{nodes: g.Nodes()}, graph: g},
		rev:              rev,
	}

	rt, out, errBuf := newUXRuntime(t, stub, domi18n.LocaleEn, false)
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"add", "web1", "192.0.2.10", "--user", "deploy", "--tag", "prod"}); code != clikit.ExitOK {
		t.Fatalf("hosts add --user 失败: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	ident, hasIdent := stub.lastBundleReq.Identity.Get()
	if !hasIdent || ident.User().String() != "deploy" {
		t.Fatalf("hosts add --user 未生成 inline identity(user=deploy): has=%v req=%+v", hasIdent, stub.lastBundleReq)
	}

	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		rtMut, _, errMut := newUXRuntime(t, stub, loc, false)
		if code := cmdasset.RunHosts(context.Background(), rtMut, []string{"add", "web1", "deploy@192.0.2.10", "--user", "ops"}); code != clikit.ExitUsage {
			t.Fatalf("user@ 与 --user 混用(%s)应返回 ExitUsage，实际=%d err=%q", loc, code, errMut.String())
		}
		gotErr := errMut.String()
		if !strings.Contains(gotErr, "user@host") || !strings.Contains(gotErr, "--user") || strings.Contains(gotErr, "<invalid>") {
			t.Fatalf("user@ 与 --user 混用(%s)错误占位符异常: %q", loc, gotErr)
		}
	}

	assertHostsAddMissingIdentityHint(t, stub)
}

func assertHostsAddMissingIdentityHint(t *testing.T, stub *uxOverhaulStub) {
	t.Helper()
	stub.bundleErr = domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyInventoryNodeNoEffectiveIdentity, domi18n.BoundStr("id", "web1"))
	for _, tc := range []struct {
		loc  domi18n.Locale
		want []string
	}{
		{domi18n.LocaleEn, []string{"hint:", "user@host", "--user", "--identity", "hosts default-identity"}},
		{domi18n.LocaleZh, []string{"提示：", "user@host", "--user", "--identity", "hosts default-identity"}},
	} {
		rtLoc, _, errLoc := newUXRuntime(t, stub, tc.loc, false)
		if code := cmdasset.RunHosts(context.Background(), rtLoc, []string{"add", "web1", "192.0.2.10"}); code != clikit.ExitGeneral {
			t.Fatalf("hosts add(%s) 缺身份应返回 ExitGeneral，实际=%d", tc.loc, code)
		}
		for _, w := range tc.want {
			if !strings.Contains(errLoc.String(), w) {
				t.Fatalf("hosts add(%s) 缺少指引 %q:\n%s", tc.loc, w, errLoc.String())
			}
		}
	}
	rtJSON, outJSON, errJSON := newUXRuntime(t, stub, domi18n.LocaleEn, false)
	if code := cmdasset.RunHosts(context.Background(), rtJSON, []string{"add", "web1", "192.0.2.10", "--json"}); code != clikit.ExitGeneral {
		t.Fatalf("hosts add --json 缺身份应返回 ExitGeneral，实际=%d", code)
	}
	var env map[string]any
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &env); err != nil || errJSON.Len() != 0 {
		t.Fatalf("hosts add --json 应输出纯净 JSON 且 stderr 为空: err=%v stdout=%q stderr=%q", err, outJSON.String(), errJSON.String())
	}
}
