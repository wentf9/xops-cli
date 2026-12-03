package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

// loopbackDNSStub 封装受 conc.Nursery 监督的回环 UDP A 记录桩与请求计数器（0 裸 go）。
type loopbackDNSStub struct {
	addr    string
	queries *atomic.Int64
}

func (s loopbackDNSStub) Queries() int64 { return s.queries.Load() }

// startLoopbackDNSStub 启动带请求计数的最小 RFC 1035 回环 UDP A 记录桩。
func startLoopbackDNSStub(t *testing.T, records map[string]netip.Addr) loopbackDNSStub {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(udp4): %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	counter := &atomic.Int64{}
	if err := n.Go(func(ctx context.Context) error {
		serveLoopbackDNSLoop(ctx, pc, records, counter)
		return nil
	}); err != nil {
		_ = pc.Close()
		_ = n.Close()
		t.Fatalf("Nursery.Go: %v", err)
	}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = n.Close()
	})
	return loopbackDNSStub{addr: pc.LocalAddr().String(), queries: counter}
}

func startLoopbackDNSServer(t *testing.T, records map[string]netip.Addr) string {
	t.Helper()
	return startLoopbackDNSStub(t, records).addr
}

func serveLoopbackDNSLoop(ctx context.Context, pc net.PacketConn, records map[string]netip.Addr, counter *atomic.Int64) {
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		nr, addr, rErr := pc.ReadFrom(buf)
		if rErr != nil {
			var ne net.Error
			if errors.As(rErr, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		counter.Add(1)
		if resp := buildTestDNSAResponse(buf[:nr], records); len(resp) > 0 {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

func buildTestDNSAResponse(req []byte, records map[string]netip.Addr) []byte {
	if len(req) < 12 {
		return nil
	}
	qname, endOff, ok := decodeTestQName(req, 12)
	if !ok || endOff+4 > len(req) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(req[endOff : endOff+2])
	qclass := binary.BigEndian.Uint16(req[endOff+2 : endOff+4])
	question := req[12 : endOff+4]

	resp := make([]byte, 12, 12+len(question)+16)
	copy(resp[0:2], req[0:2])
	binary.BigEndian.PutUint16(resp[4:6], 1)
	ip, found := records[strings.ToLower(strings.TrimSuffix(qname, "."))]
	if !found {
		binary.BigEndian.PutUint16(resp[2:4], 0x8183)
		return append(resp, question...)
	}
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	if qtype != 1 || qclass != 1 || !ip.Is4() {
		return append(resp, question...)
	}
	binary.BigEndian.PutUint16(resp[6:8], 1)
	resp = append(resp, question...)
	v4 := ip.As4()
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
	return append(resp, v4[:]...)
}

func decodeTestQName(msg []byte, off int) (string, int, bool) {
	var labels []string
	for off < len(msg) {
		l := int(msg[off])
		off++
		if l == 0 {
			return strings.Join(labels, "."), off, true
		}
		if l > 63 || off+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return "", 0, false
}

// TestUnifiedDNSResolution_ThreeTierPriorityAndOverrideE2E 端到端贯穿真实 YAMLInventoryStore、
// 多 Profile 组合、default_identity、顶层只读 adhoc_rules 与真实回环 UDP DNS 服务器，验证：
//  1. 严格 3 级优先级：Managed > AdHocRule > Unified DNS（含 routes 分流、search_domains 补全与 CLI --dns-server 覆写）；
//  2. 多 profiles 左高右低组合（options/execution/proxy/R-M1 成对原子提权/tags）与 default_identity 静态兜底；
//  3. ResolveSelection 聚合 Node.Tags ∪ Profile.Tags ∪ Host.Tags，ExcludeNodes 按别名与 user@host 命中继承身份节点。
func TestUnifiedDNSResolution_ThreeTierPriorityAndOverrideE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	cfgDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal":   netip.MustParseAddr("10.77.0.1"),
		"short.corp.internal": netip.MustParseAddr("10.77.0.9"),
	})
	routeDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"db.route.corp": netip.MustParseAddr("10.78.0.5"),
	})
	overrideDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal": netip.MustParseAddr("10.88.0.2"),
	})

	cfgYAML := buildThreeTierAndProfilesConfigYAML(cfgDNSAddr, routeDNSAddr)
	writeConfigYAML(t, xopsHome, cfgYAML)

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	assertManagedPriorityAndMultiProfiles(t, ctx, rt.engine)
	assertCustomDNSRoutesAndSelection(t, ctx, rt.engine)

	// CLI --dns-server 覆写优先级高于 XOPS_DNS_SERVERS 与 config.yaml dns:（应命中 10.88.0.2）。
	t.Setenv("XOPS_DNS_SERVERS", cfgDNSAddr)
	rtCLI, err := wireRuntime(ctx, cli.EngineInitOptions{
		DNSServers: []string{overrideDNSAddr},
	}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI --dns-server): %v", err)
	}
	defer func() { _ = rtCLI.Close(ctx) }()
	assertResolvedCustomDNSAddr(t, ctx, rtCLI.engine, "app.corp.internal", "10.88.0.2")
}

func buildThreeTierAndProfilesConfigYAML(cfgDNSAddr, routeDNSAddr string) string {
	return `version: 2
revision: 1
dns:
  servers:
    - "` + cfgDNSAddr + `"
  routes:
    - domains: ["route.corp"]
      servers: ["` + routeDNSAddr + `"]
  search_domains: ["corp.internal"]
  fallback_to_system: false
  timeout: 2s
options:
  connect_timeout: 30s
adhoc_rules:
  - name: prod-canary-cidr
    cidrs: ["198.51.100.0/24"]
    domains: ["canary.internal"]
    profile: prof-adhoc
inventory:
  default_identity: id-default
  known_stores: [offline]
  profiles:
    prof-high:
      proxy:
        kind: jump
        hops: [bastion]
      execution:
        launch_dialect: csh
        interpreter: csh
        login: disabled
      options:
        server_alive_interval: 15s
      privilege:
        method: sudo
      tags: [team-a]
    prof-low:
      identity: id-prof
      execution:
        launch_dialect: fish
        interpreter: fish
        login: disabled
      options:
        server_alive_interval: 45s
        server_alive_count_max: 5
      privilege:
        method: sudo
      privilege_password_ref:
        store: offline
        item: prof-low-sudo
      tags: [prof-tier-b]
    prof-adhoc:
      identity: id-adhoc
      tags: [adhoc-tag]
  hosts:
    h-bastion:
      address: 10.90.0.254
      port: 22
    h-web:
      address: 198.51.100.10
      port: 22
      aliases: [h-web-alias]
      tags: [host-tier-a]
    h-app:
      address: 10.90.0.2
      port: 22
    h-def:
      address: 10.90.0.3
      port: 22
  identities:
    id-default:
      user: defops
      auth:
        kind: agent
    id-deploy:
      user: deploy
      auth:
        kind: agent
    id-prof:
      user: profuser
      auth:
        kind: agent
    id-adhoc:
      user: ops-adhoc
      auth:
        kind: agent
  nodes:
    bastion:
      host: h-bastion
      identity: id-deploy
    prod-web:
      host: h-web
      identity: id-deploy
      aliases: [web-alias]
      tags: [node-web]
    multi-prof:
      host: h-app
      profiles: [prof-high, prof-low]
      options:
        connect_timeout: 5s
      tags: [node-app]
    def-id-node:
      host: h-def
`
}

func assertManagedPriorityAndMultiProfiles(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	// 1. Managed 节点 ID / 节点别名 / Host 别名均命中 TierManaged，且即使 Host IP 落入 adhoc_rules CIDR 亦完全免疫。
	for _, spec := range []string{"prod-web", "web-alias", "h-web-alias"} {
		res, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target: spec, AllowDNSResolve: true, AllowAdHocRules: true,
		})
		if err != nil {
			t.Fatalf("ResolveTarget(%q): %v", spec, err)
		}
		if res.NodeID() != "prod-web" || res.OriginKind() != option.OriginManaged || res.Trace().PrimaryTier() != domdns.TierManaged || res.MatchedAdHocProfile().IsSome() {
			t.Fatalf("Managed(%q) 必须命中 TierManaged 且免疫 AdHocRules: node=%s origin=%s tier=%s prof=%v",
				spec, res.NodeID(), res.OriginKind(), res.Trace().PrimaryTier(), res.MatchedAdHocProfile())
		}
	}

	// 2. 多 profiles 左高右低组合：CLI > Node > prof-high > prof-low > Global + R-M1 成对原子提权。
	resMulti, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "multi-prof", CLIOptions: option.UnsetOptionLayer().WithForwardAgent(true), AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(multi-prof): %v", err)
	}
	assertMultiProfileComposition(t, resMulti)

	// 3. 省略 identity 且无 profile 时静态兜底命中 inventory.default_identity（defops）。
	resDef, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "def-id-node", AllowAdHocRules: true})
	if err != nil {
		t.Fatalf("ResolveTarget(def-id-node): %v", err)
	}
	leafDef, _ := resDef.Plan().Target()
	if leafDef.Username().String() != "defops" {
		t.Fatalf("default_identity 兜底失配: got=%s want=defops", leafDef.Username())
	}
}

func assertMultiProfileComposition(t *testing.T, res engine.ResolvedTarget) {
	t.Helper()
	leaf, _ := res.Plan().Target()
	if res.Plan().Len() != 2 || leaf.Username().String() != "profuser" {
		t.Fatalf("multi-prof 跳板与继承身份失配: hops=%d user=%s", res.Plan().Len(), leaf.Username())
	}
	tr := leaf.Transport()
	ct, hasCT := tr.ConnectTimeout().Get()
	if !tr.ForwardAgent() || !hasCT || ct.Std() != 5*time.Second || tr.ServerAliveInterval().Std() != 15*time.Second || tr.ServerAliveCountMax() != 5 {
		t.Fatalf("4 槽策略组合失配: fa=%v ct=(%v,%v) sai=%v sacm=%d",
			tr.ForwardAgent(), ct, hasCT, tr.ServerAliveInterval(), tr.ServerAliveCountMax())
	}
	if execOpt, ok := res.NodeExecution().Get(); !ok || execOpt.Dialect() != execution.DialectCsh {
		t.Fatalf("multi-prof Execution 期望继承左侧 prof-high(csh)，实际=(%v,%v)", execOpt, ok)
	}
	if !res.Privilege().IsSome() || res.PrivilegePasswordRef().IsSome() {
		t.Fatalf("R-M1 成对原子提权违背：prof-high 未设密码引用不得从 prof-low 拼接: priv=%v ref=%v",
			res.Privilege(), res.PrivilegePasswordRef())
	}
	var gotTags []string
	for _, tg := range res.EffectiveTags() {
		gotTags = append(gotTags, tg.String())
	}
	if !slices.Equal(gotTags, []string{"node-app", "prof-tier-b", "team-a"}) {
		t.Fatalf("multi-prof EffectiveTags 失配: got=%v", gotTags)
	}
}

func assertCustomDNSRoutesAndSelection(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	// Unified DNS：默认自定义服务器、routes 权威分流与 search_domains 短名展开。
	assertResolvedCustomDNSAddr(t, ctx, eng, "app.corp.internal", "10.77.0.1")
	assertResolvedCustomDNSAddr(t, ctx, eng, "db.route.corp", "10.78.0.5")
	assertResolvedCustomDNSAddr(t, ctx, eng, "short", "10.77.0.9")

	// ResolveSelection 聚合 Host.Tags / Profile.Tags，且 ExcludeNodes 支持别名与 user@host 命中继承身份节点。
	hostTag, _ := inventory.ParseTag("host-tier-a")
	selHost, err := eng.ResolveSelection(ctx, engine.SelectionRequest{
		Tags: []inventory.Tag{hostTag}, AllowDNSResolve: true, AllowAdHocRules: true,
	})
	if err != nil || len(selHost.Items()) != 1 || selHost.Items()[0].NodeID.String() != "prod-web" {
		t.Fatalf("ResolveSelection(Host.Tags) 失配: items=%+v err=%v", selHost.Items(), err)
	}
	if _, err := eng.ResolveSelection(ctx, engine.SelectionRequest{
		Tags: []inventory.Tag{hostTag}, ExcludeNodes: []string{"web-alias"}, AllowDNSResolve: true, AllowAdHocRules: true,
	}); err == nil {
		t.Fatal("ExcludeNodes 按别名 web-alias 应排除 prod-web")
	}

	profTag, _ := inventory.ParseTag("prof-tier-b")
	selProf, err := eng.ResolveSelection(ctx, engine.SelectionRequest{
		Tags: []inventory.Tag{profTag}, AllowDNSResolve: true, AllowAdHocRules: true,
	})
	if err != nil || len(selProf.Items()) != 1 || selProf.Items()[0].NodeID.String() != "multi-prof" {
		t.Fatalf("ResolveSelection(Profile.Tags) 失配: items=%+v err=%v", selProf.Items(), err)
	}
	if _, err := eng.ResolveSelection(ctx, engine.SelectionRequest{
		Tags: []inventory.Tag{profTag}, ExcludeNodes: []string{"profuser@10.90.0.2"}, AllowDNSResolve: true, AllowAdHocRules: true,
	}); err == nil {
		t.Fatal("ExcludeNodes 按 user@host 必须命中经 Profile 继承身份的 multi-prof 并排除")
	}
}

func assertResolvedCustomDNSAddr(t *testing.T, ctx context.Context, eng *engine.Engine, target, wantIP string) {
	t.Helper()
	res, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: target, AllowDNSResolve: true, ProbeDNSAddress: true, AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(%q) 失败: %v", target, err)
	}
	view := res.Trace().ToView()
	if view.FinalTier != domdns.TierCustomDNS.String() || len(view.Steps) == 0 || !strings.Contains(strings.Join(view.Steps[len(view.Steps)-1].Addrs, ","), wantIP) {
		t.Fatalf("Custom DNS(%q) 期望 %s，实际 trace=%+v", target, wantIP, view)
	}
}

// TestUnifiedDNSOverride_EmptyOrCommaOnlyFailsClosed 验证：
//  1. 非空白 XOPS_DNS_SERVERS（如 ",,," 或 " , , "）拆分后无有效条目时严格失败关闭，绝不静默回落 config.yaml；
//  2. 显式传入 opts.DNSServers（如 [""] 或 [",,,"]）拆分后无有效条目时严格失败关闭；
//  3. 纯空白 XOPS_DNS_SERVERS="" 视为未覆写并正常回落 config.yaml dns:；
//  4. 合法 CLI --dns-server 仍优先于损坏的 XOPS_DNS_SERVERS。
func TestUnifiedDNSOverride_EmptyOrCommaOnlyFailsClosed(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	cfgDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal": netip.MustParseAddr("10.77.0.1"),
	})
	cliDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal": netip.MustParseAddr("10.88.0.2"),
	})
	cfgYAML := "version: 2\nrevision: 1\ndns:\n  servers:\n    - \"" + cfgDNSAddr + "\"\n  fallback_to_system: false\n  timeout: 2s\n"
	writeConfigYAML(t, xopsHome, cfgYAML)

	for _, badEnv := range []string{",,,", " , , "} {
		t.Setenv("XOPS_DNS_SERVERS", badEnv)
		assertWireRuntimeDNSOverrideFails(t, ctx, cli.EngineInitOptions{}, "XOPS_DNS_SERVERS="+badEnv)
	}

	t.Setenv("XOPS_DNS_SERVERS", cfgDNSAddr)
	for _, badCLI := range [][]string{{""}, {"   "}, {",,,"}, {"", " , "}} {
		assertWireRuntimeDNSOverrideFails(t, ctx, cli.EngineInitOptions{
			DNSServers: badCLI,
		}, "opts.DNSServers")
	}

	t.Setenv("XOPS_DNS_SERVERS", ",,,")
	rtCLI, err := wireRuntime(ctx, cli.EngineInitOptions{
		DNSServers: []string{cliDNSAddr},
	}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("合法 CLI --dns-server 应覆盖损坏的 XOPS_DNS_SERVERS: %v", err)
	}
	defer func() { _ = rtCLI.Close(ctx) }()
	assertResolvedCustomDNSAddr(t, ctx, rtCLI.engine, "app.corp.internal", "10.88.0.2")

	t.Setenv("XOPS_DNS_SERVERS", "   ")
	rtFallback, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("空白 XOPS_DNS_SERVERS 应回落 config.yaml: %v", err)
	}
	defer func() { _ = rtFallback.Close(ctx) }()
	assertResolvedCustomDNSAddr(t, ctx, rtFallback.engine, "app.corp.internal", "10.77.0.1")
}

func assertWireRuntimeDNSOverrideFails(t *testing.T, ctx context.Context, opts cli.EngineInitOptions, label string) {
	t.Helper()
	rt, err := wireRuntime(ctx, opts, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if rt != nil {
		_ = rt.Close(ctx)
	}
	if !errors.Is(err, engine.ErrInvalidConfig) || !errors.Is(err, domdns.ErrInvalidConfig) {
		t.Fatalf("%s 必须 fail-closed 返回 ErrInvalidConfig，实际=%v", label, err)
	}
}
