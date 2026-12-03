package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

// startLoopbackDNSServer 在受 conc.Nursery 监督的回环 UDP 端口上启动最小 RFC 1035 A 记录应答桩（0 裸 go）。
func startLoopbackDNSServer(t *testing.T, records map[string]netip.Addr) string {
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
	if err := n.Go(func(ctx context.Context) error {
		serveLoopbackDNSLoop(ctx, pc, records)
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
	return pc.LocalAddr().String()
}

func serveLoopbackDNSLoop(ctx context.Context, pc net.PacketConn, records map[string]netip.Addr) {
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
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
	ip, found := records[strings.ToLower(strings.TrimSuffix(qname, "."))]
	if !found {
		binary.BigEndian.PutUint16(resp[2:4], 0x8183) // QR=1, RD=1, RA=1, NXDOMAIN
		return append(resp, question...)
	}
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // NOERROR
	if qtype != 1 || qclass != 1 || !ip.Is4() {
		return append(resp, question...)
	}
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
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
// 顶层只读 adhoc_rules / profiles 与真实回环 UDP 自定义 DNS 服务器，验证 ADR-021 收敛后的解析优先级：
//  1. 严格优先级：Managed > AdHocRule > Custom DNS > System DNS；
//  2. Managed 节点 ID / 节点别名 / Host 别名均命中 TierManaged（并忽略同名 ~/.ssh/config）；
//  3. CLI 模式命中顶层 adhoc_rules（CIDR 与域名后缀）并继承对应 Profile，MCP 模式物理禁用 AdHocRules；
//  4. 自定义 DNS（config.yaml dns:）与 CLI --dns-server 覆写优先级（CLI > XOPS_DNS_SERVERS > config.yaml dns）；
//  5. 统一选择器 ResolveSelection 聚合 Node.Tags ∪ Profile.Tags ∪ Host.Tags 且零 DNS 排除规则最高优先。
func TestUnifiedDNSResolution_ThreeTierPriorityAndOverrideE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	cfgDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal": netip.MustParseAddr("10.77.0.1"),
	})
	overrideDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal": netip.MustParseAddr("10.88.0.2"),
	})

	// 写入真实 ~/.xops/config.yaml：配置顶层 dns:、adhoc_rules: 与托管资产（含 profiles / 别名 / Host 标签）。
	cfgYAML := "version: 2\nrevision: 1\ndns:\n  servers:\n    - \"" + cfgDNSAddr + "\"\n  fallback_to_system: false\n  timeout: 2s\nadhoc_rules:\n  - name: prod-canary-cidr\n    cidrs: [\"198.51.100.0/24\"]\n    domains: [\"canary.internal\"]\n    profile: prof-adhoc\ninventory:\n  profiles:\n    prof-adhoc:\n      identity: id-adhoc\n      tags: [prof-tier-b]\n  hosts:\n    h-web:\n      address: 10.90.0.1\n      port: 22\n      aliases: [h-web-alias]\n      tags: [host-tier-a]\n  identities:\n    id-deploy:\n      user: deploy\n      auth:\n        kind: agent\n    id-adhoc:\n      user: ops-adhoc\n      auth:\n        kind: agent\n  nodes:\n    prod-web:\n      host: h-web\n      identity: id-deploy\n      aliases: [web-alias]\n      tags: [node-web]\n"
	if err := os.WriteFile(filepath.Join(xopsHome.String(), "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("WriteFile(config.yaml): %v", err)
	}

	// 1) 默认 config.yaml dns: + adhoc_rules: 装配，验证 CLI 三级穿透与优先级。
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	assertManagedAndAdHocRules(t, ctx, rt.engine)
	assertCustomDNSAndSelection(t, ctx, rt.engine)

	// 2) MCP 模式物理关闭 AllowAdHocRules：相同 CIDR 目标不得命中 adhoc_rules。
	rtMCP, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	defer func() { _ = rtMCP.Close(ctx) }()
	if rtMCP.engineCfg.AllowAdHocRules {
		t.Fatal("MCP 模式必须强制 AllowAdHocRules == false")
	}
	resMCP, err := rtMCP.engine.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "deploy@198.51.100.40", AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("MCP ResolveTarget(198.51.100.40) 失败: %v", err)
	}
	if resMCP.MatchedAdHocProfile().IsSome() || resMCP.Trace().PrimaryTier() == domdns.TierAdHocRule {
		t.Fatalf("MCP 模式严禁命中 AdHocRules: profile=%v tier=%s", resMCP.MatchedAdHocProfile(), resMCP.Trace().PrimaryTier())
	}

	// 3) CLI --dns-server 覆写优先级高于 XOPS_DNS_SERVERS 与 config.yaml dns:（应命中 10.88.0.2）。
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

func assertManagedAndAdHocRules(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	for _, spec := range []string{"prod-web", "web-alias", "h-web-alias"} {
		res, rErr := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target: spec, AllowDNSResolve: true, AllowAdHocRules: true,
		})
		if rErr != nil {
			t.Fatalf("ResolveTarget(%q) 失败: %v", spec, rErr)
		}
		if res.NodeID() != "prod-web" || res.OriginKind() != option.OriginManaged || res.Trace().PrimaryTier() != domdns.TierManaged {
			t.Fatalf("ResolveTarget(%q) 未命中 Managed 层: node=%s origin=%s tier=%s", spec, res.NodeID(), res.OriginKind(), res.Trace().PrimaryTier())
		}
	}
	resAdHoc, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "198.51.100.40", AllowDNSResolve: true, AllowAdHocRules: true,
	})
	if err != nil || resAdHoc.OriginKind() != option.OriginAdHoc || resAdHoc.Trace().PrimaryTier() != domdns.TierAdHocRule {
		t.Fatalf("CIDR AdHocRule 198.51.100.40 解析失配: origin=%s tier=%s err=%v", resAdHoc.OriginKind(), resAdHoc.Trace().PrimaryTier(), err)
	}
	hopAdHoc, _ := resAdHoc.Plan().Target()
	if hopAdHoc.Endpoint().Host().String() != "198.51.100.40" || hopAdHoc.Username().String() != "ops-adhoc" {
		t.Fatalf("CIDR AdHocRule 端点/用户失配: ep=%s user=%s", hopAdHoc.Endpoint(), hopAdHoc.Username())
	}
}

func assertCustomDNSAndSelection(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	assertResolvedCustomDNSAddr(t, ctx, eng, "app.corp.internal", "10.77.0.1")
	hostTag, _ := inventory.ParseTag("host-tier-a")
	selHit, err := eng.ResolveSelection(ctx, engine.SelectionRequest{
		Tags: []inventory.Tag{hostTag}, AllowDNSResolve: true, AllowAdHocRules: true,
	})
	if err != nil || len(selHit.Items()) != 1 || selHit.Items()[0].NodeID.String() != "prod-web" {
		t.Fatalf("ResolveSelection(Host.Tags=host-tier-a) 失配: items=%+v err=%v", selHit.Items(), err)
	}
	if _, err := eng.ResolveSelection(ctx, engine.SelectionRequest{
		Tags: []inventory.Tag{hostTag}, ExcludeNodes: []string{"web-alias"}, AllowDNSResolve: true, AllowAdHocRules: true,
	}); err == nil {
		t.Fatal("ExcludeNodes 按别名 web-alias 应排除 prod-web 并返回无目标错误")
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
		t.Fatalf("Custom DNS 溯源期望 %s，实际 trace=%+v", wantIP, view)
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
	if err := os.WriteFile(filepath.Join(xopsHome.String(), "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("WriteFile(config.yaml): %v", err)
	}

	// 1. XOPS_DNS_SERVERS=",,," 与 " , , " 必须 fail-closed 返回 ErrInvalidConfig。
	for _, badEnv := range []string{",,,", " , , "} {
		t.Setenv("XOPS_DNS_SERVERS", badEnv)
		assertWireRuntimeDNSOverrideFails(t, ctx, cli.EngineInitOptions{}, "XOPS_DNS_SERVERS="+badEnv)
	}

	// 2. CLI opts.DNSServers 为 [""] 或 [",,,"] 时必须 fail-closed（即使 XOPS_DNS_SERVERS 合法）。
	t.Setenv("XOPS_DNS_SERVERS", cfgDNSAddr)
	for _, badCLI := range [][]string{{""}, {"   "}, {",,,"}, {"", " , "}} {
		assertWireRuntimeDNSOverrideFails(t, ctx, cli.EngineInitOptions{
			DNSServers: badCLI,
		}, "opts.DNSServers")
	}

	// 3. 合法 CLI --dns-server 优先于损坏的 XOPS_DNS_SERVERS=",,,"。
	t.Setenv("XOPS_DNS_SERVERS", ",,,")
	rtCLI, err := wireRuntime(ctx, cli.EngineInitOptions{
		DNSServers: []string{cliDNSAddr},
	}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("合法 CLI --dns-server 应覆盖损坏的 XOPS_DNS_SERVERS: %v", err)
	}
	defer func() { _ = rtCLI.Close(ctx) }()
	assertResolvedCustomDNSAddr(t, ctx, rtCLI.engine, "app.corp.internal", "10.88.0.2")

	// 4. 空白 XOPS_DNS_SERVERS="" 视为未设置，正常回落 config.yaml。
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
