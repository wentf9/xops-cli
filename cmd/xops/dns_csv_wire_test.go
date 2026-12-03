package main

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

// TestDNSOverrideCSV_StrictSegmentsAndLeadingZeroPorts 验证 P2-8 DNS CSV 严格单源收敛：
//  1. XOPS_DNS_SERVERS 与 CLI opts.DNSServers 中任一含空段（如 "1.1.1.1,,8.8.8.8"、",1.1.1.1"、"1.1.1.1,"、","）
//     或前导零端口（如 "1.1.1.1:053"）一律失败关闭，且错误同时满足 engine.ErrInvalidConfig、domdns.ErrInvalidConfig 与 domdns.ErrInvalidServer；
//  2. XOPS_DNS_SERVERS 整体为空串或纯空白时维持回落 config.yaml 契约；
//  3. 合法多条目 CSV 覆盖经 WithOverrideServerSpecs 生效并清空静态 routes，确保覆盖一致生效。
func TestDNSOverrideCSV_StrictSegmentsAndLeadingZeroPorts(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	cfgDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal": netip.MustParseAddr("10.77.0.1"),
	})
	routeDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"db.route.corp": netip.MustParseAddr("10.78.0.5"),
	})
	overrideDNSAddr := startLoopbackDNSServer(t, map[string]netip.Addr{
		"app.corp.internal": netip.MustParseAddr("10.88.0.9"),
		"db.route.corp":     netip.MustParseAddr("10.88.0.10"),
	})
	cfgYAML := "version: 2\nrevision: 1\ndns:\n  servers:\n    - \"" + cfgDNSAddr + "\"\n  routes:\n    - domains:\n        - \"route.corp\"\n      servers:\n        - \"" + routeDNSAddr + "\"\n  fallback_to_system: false\n  timeout: 2s\n"
	writeConfigYAML(t, xopsHome, cfgYAML)

	badCSVInputs := []string{
		",",
		"1.1.1.1,,8.8.8.8",
		"1.1.1.1, ,8.8.8.8",
		",1.1.1.1",
		"1.1.1.1,",
		"1.1.1.1:053",
		overrideDNSAddr + ",," + cfgDNSAddr,
	}
	for _, badEnv := range badCSVInputs {
		t.Run("env_"+badEnv, func(t *testing.T) {
			t.Setenv("XOPS_DNS_SERVERS", badEnv)
			assertWireDNSInvalidServerAndConfig(t, ctx, cli.EngineInitOptions{}, "XOPS_DNS_SERVERS="+badEnv)
		})
	}

	t.Setenv("XOPS_DNS_SERVERS", cfgDNSAddr)
	for _, badCLI := range badCSVInputs {
		t.Run("cli_"+badCLI, func(t *testing.T) {
			assertWireDNSInvalidServerAndConfig(t, ctx, cli.EngineInitOptions{
				DNSServers: []string{badCLI},
			}, "opts.DNSServers="+badCLI)
		})
	}

	// 整体空串或纯空白环境变量仍正常回落 config.yaml。
	for _, blankEnv := range []string{"", "   \t "} {
		t.Setenv("XOPS_DNS_SERVERS", blankEnv)
		rtFallback, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
		if err != nil {
			t.Fatalf("空白 XOPS_DNS_SERVERS=%q 应回落 config.yaml: %v", blankEnv, err)
		}
		assertResolvedCustomDNSAddr(t, ctx, rtFallback.engine, "app.corp.internal", "10.77.0.1")
		_ = rtFallback.Close(ctx)
	}

	// 合法多条目 CSV 环境变量覆盖经 WithOverrideServerSpecs 生效并清空静态 routes。
	t.Setenv("XOPS_DNS_SERVERS", " "+overrideDNSAddr+" , "+cfgDNSAddr+" ")
	rtEnv, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("合法多条目 XOPS_DNS_SERVERS 装配失败: %v", err)
	}
	defer func() { _ = rtEnv.Close(ctx) }()
	assertResolvedCustomDNSAddr(t, ctx, rtEnv.engine, "app.corp.internal", "10.88.0.9")
	assertResolvedCustomDNSAddr(t, ctx, rtEnv.engine, "db.route.corp", "10.88.0.10")
}

func assertWireDNSInvalidServerAndConfig(t *testing.T, ctx context.Context, opts cli.EngineInitOptions, label string) {
	t.Helper()
	rt, err := wireRuntime(ctx, opts, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if rt != nil {
		_ = rt.Close(ctx)
	}
	if !errors.Is(err, engine.ErrInvalidConfig) || !errors.Is(err, domdns.ErrInvalidConfig) || !errors.Is(err, domdns.ErrInvalidServer) {
		t.Fatalf("%s 必须同时返回 engine.ErrInvalidConfig + domdns.ErrInvalidConfig + domdns.ErrInvalidServer，实际=%v", label, err)
	}
}
