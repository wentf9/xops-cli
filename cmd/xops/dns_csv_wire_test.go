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
	cfgYAML := "version: 2\nrevision: 1\ndns:\n  servers:\n    - \"" + cfgDNSAddr +
		"\"\n  routes:\n    - domains:\n        - \"route.corp\"\n      servers:\n        - \"" + routeDNSAddr + "\"\n  fallback_to_system: false\n  timeout: 2s\n"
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

	for _, blankEnv := range []string{"", "   \t "} {
		t.Setenv("XOPS_DNS_SERVERS", blankEnv)
		rtFallback, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
		if err != nil {
			t.Fatalf("空白 XOPS_DNS_SERVERS=%q 应回落 config.yaml: %v", blankEnv, err)
		}
		assertResolvedCustomDNSAddr(t, ctx, rtFallback.engine, "app.corp.internal", "10.77.0.1")
		_ = rtFallback.Close(ctx)
	}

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
