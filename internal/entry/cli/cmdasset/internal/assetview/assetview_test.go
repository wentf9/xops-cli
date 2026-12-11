package assetview_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type noopRunner struct{}

func (noopRunner) Close(context.Context) error { return nil }
func (noopRunner) RunSSH(context.Context, engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func buildViewGraph(t *testing.T) (inventory.Graph, engine.Revision) {
	t.Helper()
	hID, _ := inventory.ParseHostID("host-ubuntu")
	hAl, _ := inventory.ParseAlias("ub-host")
	ep, _ := netaddr.ParseEndpoint("192.0.2.10:2222")
	host, _ := inventory.NewHost(inventory.HostSpec{
		ID: hID, Endpoint: ep, Aliases: []inventory.Alias{hAl}, Description: "Ubuntu 主机",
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

func runWithViewRT(t *testing.T, locale domi18n.Locale, tty bool, fn func(*clikit.Runtime) int) (int, string) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out bytes.Buffer
	rt := &clikit.Runtime{
		Stdout:          &out,
		Stderr:          &bytes.Buffer{},
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(locale),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{
				Session: noopRunner{},
				StreamTTYCols: func(io.Writer) (int, bool) {
					if tty {
						return 100, true
					}
					return 0, false
				},
			}, nil
		},
	}
	code := rt.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitGeneral, false, func(clikit.EngineClients) int {
		return fn(rt)
	})
	return code, out.String()
}

func assertContainsTokens(t *testing.T, label, out string, wants []string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Fatalf("%s 缺少 %q:\n%s", label, want, out)
		}
	}
}

func TestAssetView_NodesTableWideAllSectionsAndCards(t *testing.T) {
	defer goleak.VerifyNone(t)
	g, rev := buildViewGraph(t)

	code, outZh := runWithViewRT(t, domi18n.LocaleZh, false, func(rt *clikit.Runtime) int {
		return assetview.RenderNodesList(rt, rev, g, g.Nodes(), false, false, false)
	})
	if code != clikit.ExitOK {
		t.Fatalf("RenderNodesList(zh) code=%d", code)
	}
	assertContainsTokens(t, "zh nodes table", outZh, []string{"别名", "节点 ID", "地址", "用户", "环境", "提权", "标签", "ubuntu", "node-ubuntu", "192.0.2.10:2222", "deploy", "posix/bash", "sudo", "prod"})

	code, outWide := runWithViewRT(t, domi18n.LocaleZh, false, func(rt *clikit.Runtime) int {
		return assetview.RenderNodesList(rt, rev, g, g.Nodes(), true, false, false)
	})
	if code != clikit.ExitOK {
		t.Fatalf("RenderNodesList(zh wide) code=%d", code)
	}
	assertContainsTokens(t, "zh nodes wide table", outWide, []string{"主机 ID", "身份 ID", "复用模板", "host-ubuntu", "id-ops", "linux-base"})

	code, outAll := runWithViewRT(t, domi18n.LocaleZh, false, func(rt *clikit.Runtime) int {
		return assetview.RenderAllAssets(rt, rev, g, g.Hosts(), g.Identities(), g.Profiles(), g.Nodes(), g.DefaultIdentity(), false, false)
	})
	if code != clikit.ExitOK {
		t.Fatalf("RenderAllAssets code=%d", code)
	}
	assertContainsTokens(t, "zh --kind all", outAll, []string{"节点 (1)", "复用模板 (1)", "主机 (1)", "身份 (1)", "node-ubuntu", "linux-base", "host-ubuntu", "id-ops"})

	code, outCard := runWithViewRT(t, domi18n.LocaleZh, false, func(rt *clikit.Runtime) int {
		return assetview.RenderGetNode(rt, rev, g, g.Nodes()[0], false)
	})
	if code != clikit.ExitOK {
		t.Fatalf("RenderGetNode code=%d", code)
	}
	assertContainsTokens(t, "zh node card", outCard, []string{"节点：", "node-ubuntu", "192.0.2.10:2222", "deploy", "SSH Agent", "Primary Ubuntu VM", "01234567"})

	assertEmptyNodesListTTY(t, rev)
}

func assertEmptyNodesListTTY(t *testing.T, rev engine.Revision) {
	t.Helper()
	emptyG, _ := inventory.NewGraph(inventory.GraphSpec{})
	code, outTTY := runWithViewRT(t, domi18n.LocaleZh, true, func(rt *clikit.Runtime) int {
		return assetview.RenderNodesList(rt, rev, emptyG, nil, false, false, false)
	})
	if code != clikit.ExitOK || !strings.Contains(outTTY, "xops hosts add") || !strings.Contains(outTTY, "xops config import") || !strings.Contains(outTTY, "xops tui") {
		t.Fatalf("空列表 TTY 引导异常: code=%d out=%q", code, outTTY)
	}
	code, outPipe := runWithViewRT(t, domi18n.LocaleZh, false, func(rt *clikit.Runtime) int {
		return assetview.RenderNodesList(rt, rev, emptyG, nil, false, false, false)
	})
	if code != clikit.ExitOK || strings.TrimSpace(outPipe) != "" {
		t.Fatalf("空列表非 TTY 应为空: code=%d out=%q", code, outPipe)
	}
}

func TestAssetView_ProbeSingleAndMultiRendering(t *testing.T) {
	defer goleak.VerifyNone(t)

	_, outSingle := runWithViewRT(t, domi18n.LocaleZh, false, func(rt *clikit.Runtime) int {
		assetview.RenderProbeHuman(rt, rt.Stdout, []assetview.ProbeItemRow{{
			Target: "node-ubuntu", DisplayTarget: "ubuntu", OK: true,
			OSFamily: "linux", Dialect: "posix", Interpreter: "bash", Duration: 120 * time.Millisecond,
		}}, 1, 0, 0, 120*time.Millisecond, false, false)
		return clikit.ExitOK
	})
	if !strings.Contains(outSingle, "[成功] ubuntu") || strings.Contains(outSingle, "探测完成") || strings.Contains(outSingle, "已保存=false") {
		t.Fatalf("单目标 probe 渲染异常:\n%s", outSingle)
	}

	_, outMulti := runWithViewRT(t, domi18n.LocaleZh, false, func(rt *clikit.Runtime) int {
		assetview.RenderProbeHuman(rt, rt.Stdout, []assetview.ProbeItemRow{
			{Target: "node-ubuntu", DisplayTarget: "ubuntu", OK: true, OSFamily: "linux", Dialect: "posix", Interpreter: "bash", Duration: 120 * time.Millisecond},
			{Target: "node-win", DisplayTarget: "win", OK: true, OSFamily: "windows", Dialect: "powershell", Interpreter: "powershell", Duration: 1450 * time.Millisecond},
		}, 2, 0, 0, 1450*time.Millisecond, false, false)
		return clikit.ExitOK
	})
	for _, want := range []string{"目标", "状态", "ubuntu", "win", "powershell", "120ms", "1.4s", "探测完成：2 台成功，0 台失败"} {
		if !strings.Contains(outMulti, want) {
			t.Fatalf("多目标 probe 表格缺少 %q:\n%s", want, outMulti)
		}
	}
	if strings.Contains(outMulti, "已保存=false") {
		t.Fatalf("未传 --save 不得出现 已保存=false:\n%s", outMulti)
	}

	step, err := domdns.NewTraceStep(domdns.TraceStepSpec{
		Tier: domdns.TierManaged, MatchKind: domdns.MatchNodeAlias, Input: "ubuntu", Resolved: "node-ubuntu",
	})
	if err != nil {
		t.Fatalf("NewTraceStep: %v", err)
	}
	tr, err := domdns.NewResolutionTrace([]domdns.TraceStep{step}, "")
	if err != nil {
		t.Fatalf("NewResolutionTrace: %v", err)
	}
	cat, _ := i18n.LoadCatalog()
	zhTrace := assetview.FormatLocalizedTraceLine(cat.For(domi18n.LocaleZh), tr)
	enTrace := assetview.FormatLocalizedTraceLine(cat.For(domi18n.LocaleEn), tr)
	if !strings.Contains(zhTrace, "解析路径：") || strings.Contains(zhTrace, "trace:") {
		t.Fatalf("zh trace 未本地化: %q", zhTrace)
	}
	if !strings.Contains(enTrace, "trace:") {
		t.Fatalf("en trace 格式异常: %q", enTrace)
	}
}

func TestAssetView_NodeJSONEnrichmentDirectAndInherited(t *testing.T) {
	defer goleak.VerifyNone(t)
	hID, _ := inventory.ParseHostID("host-1")
	ep, _ := netaddr.ParseEndpoint("192.0.2.50:2200")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-prof")
	user, _ := option.ParseUsername("admin")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: user, Auth: auth})
	profID, _ := inventory.ParseProfileID("prof-linux")
	profTag, _ := inventory.ParseTag("linux")
	lp, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	priv, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: profID, IdentityRef: algebraic.Some(idID), Execution: algebraic.Some(lp),
		Privilege: algebraic.Some(priv), Tags: []inventory.Tag{profTag},
	})
	nID, _ := inventory.ParseNodeID("node-inh")
	nAl, _ := inventory.ParseAlias("app1")
	nTag, _ := inventory.ParseTag("prod")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, Profiles: []inventory.ProfileID{profID},
		Aliases: []inventory.Alias{nAl}, Tags: []inventory.Tag{nTag}, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{prof}, Nodes: []inventory.Node{node},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	rev, _ := engine.ParseRevision("sha256:0123456789abcdef0123456789abcdef")

	type enrichedNode struct {
		ID        string   `json:"id"`
		Host      string   `json:"host"`
		Endpoint  string   `json:"endpoint"`
		User      string   `json:"user"`
		AuthKind  string   `json:"auth_kind"`
		Aliases   []string `json:"aliases"`
		Tags      []string `json:"tags"`
		Execution struct {
			LaunchDialect string `json:"launch_dialect"`
			Interpreter   string `json:"interpreter"`
		} `json:"execution"`
		Privilege struct {
			Method string `json:"method"`
		} `json:"privilege"`
	}
	assertNode := func(label string, got enrichedNode) {
		t.Helper()
		if got.ID != "node-inh" || got.Host != "host-1" || got.Endpoint != "192.0.2.50:2200" ||
			got.User != "admin" || got.AuthKind != "agent" ||
			!slices.Equal(got.Aliases, []string{"app1"}) ||
			!slices.Contains(got.Tags, "prod") || !slices.Contains(got.Tags, "linux") ||
			got.Execution.LaunchDialect != "posix" || got.Execution.Interpreter != "bash" ||
			got.Privilege.Method != "sudo" {
			t.Fatalf("%s enriched node mismatch: %+v", label, got)
		}
	}

	code, outList := runWithViewRT(t, domi18n.LocaleEn, false, func(rt *clikit.Runtime) int {
		return assetview.RenderNodesList(rt, rev, g, g.Nodes(), false, false, true)
	})
	if code != clikit.ExitOK {
		t.Fatalf("RenderNodesList(json) code=%d", code)
	}
	var listResp struct {
		OK    bool           `json:"ok"`
		Nodes []enrichedNode `json:"nodes"`
	}
	if err := jsonv2.Unmarshal([]byte(outList), &listResp); err != nil || !listResp.OK || len(listResp.Nodes) != 1 {
		t.Fatalf("unmarshal nodes list json: err=%v raw=%q", err, outList)
	}
	assertNode("list", listResp.Nodes[0])

	code, outGet := runWithViewRT(t, domi18n.LocaleEn, false, func(rt *clikit.Runtime) int {
		return assetview.RenderGetNode(rt, rev, g, g.Nodes()[0], true)
	})
	if code != clikit.ExitOK {
		t.Fatalf("RenderGetNode(json) code=%d", code)
	}
	var getResp struct {
		OK   bool         `json:"ok"`
		Node enrichedNode `json:"node"`
	}
	if err := jsonv2.Unmarshal([]byte(outGet), &getResp); err != nil || !getResp.OK {
		t.Fatalf("unmarshal get node json: err=%v raw=%q", err, outGet)
	}
	assertNode("get", getResp.Node)

	code, outAll := runWithViewRT(t, domi18n.LocaleEn, false, func(rt *clikit.Runtime) int {
		return assetview.RenderAllAssets(rt, rev, g, g.Hosts(), g.Identities(), g.Profiles(), g.Nodes(), g.DefaultIdentity(), false, true)
	})
	if code != clikit.ExitOK {
		t.Fatalf("RenderAllAssets(json) code=%d", code)
	}
	var allResp struct {
		OK    bool           `json:"ok"`
		Nodes []enrichedNode `json:"nodes"`
	}
	if err := jsonv2.Unmarshal([]byte(outAll), &allResp); err != nil || !allResp.OK || len(allResp.Nodes) != 1 {
		t.Fatalf("unmarshal all assets json: err=%v raw=%q", err, outAll)
	}
	assertNode("all", allResp.Nodes[0])
}

func TestAssetView_IsStdoutTTYAndUnifiedColorPolicy(t *testing.T) {
	defer goleak.VerifyNone(t)
	g, rev := buildViewGraph(t)

	rtHostTTY := &clikit.Runtime{
		Stdout:    &bytes.Buffer{},
		HostColor: termstyle.HostCaps{Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true}},
	}
	if !assetview.IsStdoutTTY(rtHostTTY) {
		t.Fatal("IsStdoutTTY should return true when HostColor.Stdout.IsTTY is true")
	}
	rtHookFalse := &clikit.Runtime{
		Stdout:    &bytes.Buffer{},
		HostColor: termstyle.HostCaps{Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true}},
		Hooks:     clikit.SubEntryHooks{StdoutIsTTY: func() bool { return false }},
	}
	if assetview.IsStdoutTTY(rtHookFalse) {
		t.Fatal("IsStdoutTTY should respect explicit Hooks.StdoutIsTTY=false")
	}
	if assetview.IsStdoutTTY(nil) {
		t.Fatal("IsStdoutTTY(nil) must fail-closed to false")
	}

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var outNoColor bytes.Buffer
	rtNoColor := &clikit.Runtime{
		Stdout:    &outNoColor,
		Stderr:    &bytes.Buffer{},
		Catalog:   cat,
		Localizer: cat.For(domi18n.LocaleEn),
		HostColor: termstyle.HostCaps{
			Env:    termstyle.EnvSnapshot{NoColor: "1"},
			Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		},
	}
	assetview.RenderNodesList(rtNoColor, rev, g, g.Nodes(), false, false, false)
	assetview.RenderGetNode(rtNoColor, rev, g, g.Nodes()[0], false)
	if strings.Contains(outNoColor.String(), "\x1b[") {
		t.Fatalf("NO_COLOR=1 on TTY must disable ANSI in assetview:\n%q", outNoColor.String())
	}

	var outAllTTY bytes.Buffer
	rtTTY := &clikit.Runtime{
		Stdout:    &outAllTTY,
		Stderr:    &bytes.Buffer{},
		Catalog:   cat,
		Localizer: cat.For(domi18n.LocaleEn),
		HostColor: termstyle.HostCaps{Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true}},
	}
	assetview.RenderAllAssets(rtTTY, rev, g, g.Hosts(), g.Identities(), g.Profiles(), g.Nodes(), g.DefaultIdentity(), false, false)
	if !strings.Contains(outAllTTY.String(), "\x1b[1m") || !strings.Contains(outAllTTY.String(), "\x1b[2m") {
		t.Fatalf("RenderAllAssets on TTY missing heading/table header ANSI:\n%q", outAllTTY.String())
	}

	var durJSON engine.DurabilityOutcome
	if err := jsonv2.Unmarshal([]byte(`{"status":"outcome_unknown","detail":"io timeout"}`), &durJSON); err != nil {
		t.Fatalf("unmarshal DurabilityOutcome: %v", err)
	}
	var warnColored, warnPlain bytes.Buffer
	assetview.WriteDurabilityWarningIfUncertain(cat.For(domi18n.LocaleEn), termstyle.NewStyler(termstyle.ProfileANSI16), &warnColored, durJSON)
	assetview.WriteDurabilityWarningIfUncertain(cat.For(domi18n.LocaleEn), termstyle.Disabled(), &warnPlain, durJSON)
	if !strings.Contains(warnColored.String(), "\x1b[33m") {
		t.Fatalf("durability warning should emit RoleWarn ANSI: %q", warnColored.String())
	}
	if strings.Contains(warnPlain.String(), "\x1b[") || warnPlain.Len() == 0 {
		t.Fatalf("disabled durability warning unexpected: %q", warnPlain.String())
	}
}
