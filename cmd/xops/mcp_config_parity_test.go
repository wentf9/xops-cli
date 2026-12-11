package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
)

func newParityMCPEngine(t *testing.T) (*wiredRuntime, func()) {
	t.Helper()
	setupInitializedRootEnv(t)
	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	return rt, func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close: %v", cErr)
		}
	}
}

func decodeMCPYAMLSnippet(snippet string) error {
	raw := "version: 2\ninventory: {}\nmcp:\n" + snippet
	_, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte(raw))
	return err
}

func tryNewMCPServer(t *testing.T, rt *wiredRuntime, cfg engine.MCPConfig) error {
	t.Helper()
	srv, err := rt.engine.NewMCPServer(cfg)
	if err == nil && srv != nil {
		if cErr := srv.Close(context.Background()); cErr != nil {
			t.Errorf("srv.Close: %v", cErr)
		}
	}
	return err
}

func TestMCPConfigParity_PublicURLAcrossMergeYAMLAndEngine(t *testing.T) {
	defer goleak.VerifyNone(t)
	rt, cleanup := newParityMCPEngine(t)
	defer cleanup()

	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"valid_https", "https://mcp.example.com", false},
		{"valid_http_port", "http://127.0.0.1:8080", false},
		{"valid_ipv6", "https://[2001:db8::1]:8443", false},
		{"reject_subpath", "https://mcp.example.com/api", true},
		{"reject_query", "https://mcp.example.com?foo=bar", true},
		{"reject_fragment", "https://mcp.example.com#frag", true},
		{"reject_userinfo", "https://user:pass@mcp.example.com", true},
		{"reject_underscore_host", "https://bad_host.example.com", true},
		{"reject_bidi_rlo", "https://mcp\u202e.example.com", true},
		{"reject_ftp_scheme", "ftp://mcp.example.com", true},
		{"reject_trailing_space", "https://mcp.example.com ", true},
		{"reject_control_newline", "https://mcp.example.com\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				PublicURL: algebraic.Some(tc.url),
			})
			yamlErr := decodeMCPYAMLSnippet(fmt.Sprintf("  public_url: %q\n", tc.url))
			engErr := tryNewMCPServer(t, rt, engine.MCPConfig{PublicURL: tc.url})
			assertThreeWayVerdict(t, "public_url "+tc.name, tc.wantErr, mergeErr, yamlErr, engErr)
		})
	}
}

func TestMCPConfigParity_LimitsAcrossMergeYAMLAndEngine(t *testing.T) {
	defer goleak.VerifyNone(t)
	rt, cleanup := newParityMCPEngine(t)
	defer cleanup()

	msgCases := []struct {
		name    string
		val     int64
		wantErr bool
	}{
		{"msg_min_valid", 1, false},
		{"msg_max_valid", engine.MCPMaxMessageBytes, false},
		{"msg_negative", -1, true},
		{"msg_over_max", engine.MCPMaxMessageBytes + 1, true},
	}
	for _, tc := range msgCases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				MaxMessageBytes: algebraic.Some(tc.val),
			})
			yamlErr := decodeMCPYAMLSnippet(fmt.Sprintf("  max_message_bytes: %d\n", tc.val))
			engErr := tryNewMCPServer(t, rt, engine.MCPConfig{MaxMessageBytes: tc.val})
			assertThreeWayVerdict(t, tc.name, tc.wantErr, mergeErr, yamlErr, engErr)
		})
	}

	chunkCases := []struct {
		name    string
		val     int64
		wantErr bool
	}{
		{"chunk_min_valid", engine.MCPMinHTTPChunkSize, false},
		{"chunk_max_valid", engine.MCPMaxHTTPChunkSize, false},
		{"chunk_below_min", engine.MCPMinHTTPChunkSize - 1, true},
		{"chunk_negative", -64, true},
		{"chunk_over_max", engine.MCPMaxHTTPChunkSize + 1, true},
	}
	for _, tc := range chunkCases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				HTTPChunkSize: algebraic.Some(tc.val),
			})
			yamlErr := decodeMCPYAMLSnippet(fmt.Sprintf("  http_chunk_size: %d\n", tc.val))
			engErr := tryNewMCPServer(t, rt, engine.MCPConfig{HTTPChunkSize: tc.val})
			assertThreeWayVerdict(t, tc.name, tc.wantErr, mergeErr, yamlErr, engErr)
		})
	}

	authCases := []struct {
		name    string
		val     int
		wantErr bool
	}{
		{"auth_min_valid", 1, false},
		{"auth_max_valid", engine.MCPMaxAuthConcurrency, false},
		{"auth_negative", -1, true},
		{"auth_over_max", engine.MCPMaxAuthConcurrency + 1, true},
	}
	for _, tc := range authCases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				MaxAuthConcurrency: algebraic.Some(tc.val),
			})
			yamlErr := decodeMCPYAMLSnippet(fmt.Sprintf("  max_auth_concurrency: %d\n", tc.val))
			engErr := tryNewMCPServer(t, rt, engine.MCPConfig{MaxAuthConcurrency: tc.val})
			assertThreeWayVerdict(t, tc.name, tc.wantErr, mergeErr, yamlErr, engErr)
		})
	}
}

func TestMCPConfigParity_ListenEnvAndStrictTextAcrossMergeAndYAML(t *testing.T) {
	defer goleak.VerifyNone(t)

	listenCases := []struct {
		name    string
		addr    string
		wantErr bool
	}{
		{"valid_loopback_v4", "127.0.0.1:8080", false},
		{"valid_loopback_v6", "[::1]:9443", false},
		{"valid_ephemeral_port0", "127.0.0.1:0", false},
		{"reject_no_port", "127.0.0.1", true},
		{"reject_bad_port", "127.0.0.1:99999", true},
		{"reject_control", "127.0.0.1:8080\r", true},
		{"reject_bidi", "127.0.0.1\u202e:8080", true},
	}
	for _, tc := range listenCases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				ListenAddr: algebraic.Some(tc.addr),
			})
			yamlErr := decodeMCPYAMLSnippet(fmt.Sprintf("  listen: %q\n", tc.addr))
			assertTwoWayVerdict(t, "listen "+tc.name, tc.wantErr, mergeErr, yamlErr)
		})
	}

	envCases := []struct {
		name    string
		envName string
		wantErr bool
	}{
		{"valid_posix", "XOPS_MCP_TOKEN_1", false},
		{"valid_leading_underscore", "_MCP_TOK", false},
		{"reject_leading_digit", "1MCP_TOKEN", true},
		{"reject_hyphen", "XOPS-TOKEN", true},
		{"reject_space", "XOPS TOKEN", true},
		{"reject_unicode", "XOPS_令牌", true},
		{"reject_equals", "XOPS=1", true},
	}
	for _, tc := range envCases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				Auth: mcpcmd.AuthSource{TokenEnv: algebraic.Some(tc.envName)},
			})
			yamlErr := decodeMCPYAMLSnippet(fmt.Sprintf("  auth:\n    token_env: %q\n", tc.envName))
			assertTwoWayVerdict(t, "token_env "+tc.name, tc.wantErr, mergeErr, yamlErr)
		})
	}

	strictCases := []struct {
		name    string
		val     string
		wantErr bool
	}{
		{"valid_origin", "https://console.example.com", false},
		{"reject_blank", "   ", true},
		{"reject_control_bel", "https://a\x07.example.com", true},
		{"reject_bidi_lri", "https://\u2066example.com", true},
		{"reject_zero_width", "https://\u200bexample.com", true},
	}
	for _, tc := range strictCases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				HTTPAllowedOrigins:    []string{tc.val},
				HTTPAllowedOriginsSet: true,
			})
			yamlErr := decodeMCPYAMLSnippet(fmt.Sprintf("  allowed_origins: [%q]\n", tc.val))
			assertTwoWayVerdict(t, "allowed_origins "+tc.name, tc.wantErr, mergeErr, yamlErr)
		})
	}
}

func assertTwoWayVerdict(t *testing.T, label string, wantErr bool, mergeErr, yamlErr error) {
	t.Helper()
	if (mergeErr != nil) != wantErr || (yamlErr != nil) != wantErr {
		t.Fatalf("%s 裁决漂移 (wantErr=%v): mcpcmd=%v yamlcodec=%v", label, wantErr, mergeErr, yamlErr)
	}
}

func assertThreeWayVerdict(t *testing.T, label string, wantErr bool, mergeErr, yamlErr, engErr error) {
	t.Helper()
	if (mergeErr != nil) != wantErr || (yamlErr != nil) != wantErr || (engErr != nil) != wantErr {
		t.Fatalf("%s 三层裁决漂移 (wantErr=%v): mcpcmd=%v yamlcodec=%v engine=%v", label, wantErr, mergeErr, yamlErr, engErr)
	}
}

func TestMCPConfigParity_EnabledToolsAcrossMergeYAMLAndEngine(t *testing.T) {
	defer goleak.VerifyNone(t)
	rt, cleanup := newParityMCPEngine(t)
	defer cleanup()

	cases := []struct {
		name    string
		tools   []string
		yamlVal string
		wantErr bool
	}{
		{"core_preset", []string{"core"}, "[core]", false},
		{"all_preset", []string{"all"}, "[all]", false},
		{"core_plus_gui", []string{"core", "gui"}, "[core, gui]", false},
		{"custom_subset", []string{"nodes", "terminal_exec", "file"}, "[nodes, terminal_exec, file]", false},
		{"reject_empty", []string{}, "[]", true},
		{"reject_unknown", []string{"bogus"}, "[bogus]", true},
		{"reject_blank", []string{"   "}, `["   "]`, true},
		{"reject_bidi", []string{"nodes\u202e"}, `["nodes\u202e"]`, true},
		{"reject_control", []string{"nodes\n"}, `["nodes\n"]`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, mergeErr := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{
				EnabledTools:    tc.tools,
				EnabledToolsSet: true,
			})
			yamlErr := decodeMCPYAMLSnippet("  enabled_tools: " + tc.yamlVal + "\n")
			engErr := tryNewMCPServer(t, rt, engine.MCPConfig{EnabledTools: tc.tools})
			assertThreeWayVerdict(t, "enabled_tools "+tc.name, tc.wantErr, mergeErr, yamlErr, engErr)
		})
	}

	t.Run("wire_precedence_default_yaml_cli", func(t *testing.T) {
		assertWireEnabledToolsPrecedence(t, rt)
	})
}

func assertWireEnabledToolsPrecedence(t *testing.T, rt *wiredRuntime) {
	t.Helper()
	baseRT := mcpLaunchRuntime{
		Env:           rt.engineCfg.Runtime.Env,
		Entropy:       rt.engineCfg.Runtime.Entropy,
		ScopedFS:      rt.engineCfg.Runtime.ScopedFS,
		VaultRouter:   rt.vaultRouter,
		VaultKeyFiles: rt.vaultKeyFiles,
		SSHKeyFiles:   rt.sshKeyFiles,
		HomeDir:       rt.homeDir,
		StateDir:      rt.stateDir,
	}
	defLaunch, err := prepareMCPLaunchWithRuntime(baseRT, cli.MCPStartRequest{}, cli.BuildInfo{})
	if err != nil {
		t.Fatalf("default prepareMCPLaunchWithRuntime: %v", err)
	}
	if !slices.Equal(defLaunch.ServerCfg.EnabledTools, engine.MCPDefaultCoreToolNames()) {
		t.Fatalf("默认 wire EnabledTools 期望 6 核心工具（不含 gui），实际=%v", defLaunch.ServerCfg.EnabledTools)
	}

	yamlRT := baseRT
	yamlRT.MCPDoc = &store.MCPConfigDTO{EnabledTools: []string{"all"}}
	yamlLaunch, err := prepareMCPLaunchWithRuntime(yamlRT, cli.MCPStartRequest{}, cli.BuildInfo{})
	if err != nil {
		t.Fatalf("yaml all prepareMCPLaunchWithRuntime: %v", err)
	}
	if !slices.Equal(yamlLaunch.ServerCfg.EnabledTools, engine.MCPAllToolNames()) {
		t.Fatalf("YAML enabled_tools=[all] 期望 7 工具，实际=%v", yamlLaunch.ServerCfg.EnabledTools)
	}

	cliLaunch, err := prepareMCPLaunchWithRuntime(yamlRT, cli.MCPStartRequest{
		Overrides: mcpcmd.LaunchOptions{
			EnabledTools:    []string{"nodes", "terminal_exec", "file"},
			EnabledToolsSet: true,
		},
	}, cli.BuildInfo{})
	if err != nil {
		t.Fatalf("cli override prepareMCPLaunchWithRuntime: %v", err)
	}
	wantSubset := []string{"nodes", "terminal_exec", "file"}
	if !slices.Equal(cliLaunch.ServerCfg.EnabledTools, wantSubset) {
		t.Fatalf("CLI --tools 覆盖 YAML 失配: got=%v want=%v", cliLaunch.ServerCfg.EnabledTools, wantSubset)
	}
}
