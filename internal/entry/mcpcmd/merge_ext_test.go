package mcpcmd_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestResolveLaunchOptions_DefaultsAndYAMLPreservation(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1) YAML 与 CLI 均未配置时，默认回退至 stdio + 回环安全基线。
	defRes, err := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{})
	if err != nil {
		t.Fatalf("默认空配置 ResolveLaunchOptions 失败: %v", err)
	}
	if defRes.Transport != mcpcmd.TransportStdio || defRes.ListenAddr != "" || defRes.AllowNonLoopbackHTTP || defRes.AuthKind != mcpcmd.TokenSourceNone {
		t.Fatalf("默认配置异常: %+v", defRes)
	}

	// 2) 仅 YAML 指定 http 且未设 ListenAddr 时自动补全 DefaultHTTPListenAddr。
	httpDef, err := mcpcmd.ResolveLaunchOptions(mcpcmd.LaunchOptions{
		Transport: algebraic.Some(mcpcmd.TransportHTTP),
	}, mcpcmd.LaunchOptions{})
	if err != nil || httpDef.ListenAddr != mcpcmd.DefaultHTTPListenAddr {
		t.Fatalf("HTTP 默认监听地址异常: err=%v addr=%q", err, httpDef.ListenAddr)
	}

	// 3) CLI 未指定维度必须完整保留 YAML 基线，不得被 CLI 零值覆盖。
	yamlBase := buildFullYAMLLaunchOptions(t)
	preserved, err := mcpcmd.ResolveLaunchOptions(yamlBase, mcpcmd.LaunchOptions{})
	if err != nil {
		t.Fatalf("YAML 基线保留失败: %v", err)
	}
	if preserved.Transport != mcpcmd.TransportHTTP ||
		preserved.ListenAddr != "127.0.0.1:9100" ||
		preserved.PublicURL != "https://yaml.example.com/mcp" ||
		!preserved.AllowNonLoopbackHTTP ||
		len(preserved.HTTPAllowedOrigins) != 1 || preserved.HTTPAllowedOrigins[0] != "https://console.yaml.test" ||
		len(preserved.HTTPAllowedHosts) != 1 || preserved.HTTPAllowedHosts[0] != "yaml.example.com" ||
		preserved.MaxHTTPSessions != 24 ||
		preserved.MaxTrackedHandles != 128 ||
		preserved.MaxMessageBytes != 2097152 ||
		preserved.HTTPChunkSize != 131072 ||
		preserved.MaxAuthConcurrency != 12 ||
		!preserved.PruneSupersededJournals ||
		!preserved.FailOnCorruptJournal ||
		preserved.AuthKind != mcpcmd.TokenSourceRef {
		t.Fatalf("YAML 基线字段未被完整保留: %+v", preserved)
	}
	if ref, ok := preserved.Auth.TokenRef.Get(); !ok || ref.String() != "offline/mcp-token" {
		t.Fatalf("YAML TokenRef 丢失: ok=%v ref=%s", ok, ref)
	}
}

func TestResolveLaunchOptions_CLIOverridesYAMLAndApplyToServerConfig(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlBase := buildFullYAMLLaunchOptions(t)
	cliArtDir, _ := pathalg.ParseLocalDir("/tmp/cli-artifacts")
	cliOverrides := mcpcmd.LaunchOptions{
		ListenAddr:              algebraic.Some(" 0.0.0.0:9200 "),
		PublicURL:               algebraic.Some(" https://cli.example.com/mcp "),
		ArtifactRoot:            algebraic.Some(cliArtDir),
		AllowNonLoopbackHTTP:    algebraic.Some(false),
		HTTPAllowedOrigins:      nil,
		HTTPAllowedOriginsSet:   true,
		HTTPAllowedHosts:        []string{"cli.example.com"},
		HTTPAllowedHostsSet:     true,
		MaxHTTPSessions:         algebraic.Some(64),
		PruneSupersededJournals: algebraic.Some(false),
		Auth: mcpcmd.AuthSource{
			TokenEnv: algebraic.Some(" XOPS_CLI_MCP_TOKEN "),
		},
	}

	resolved, err := mcpcmd.ResolveLaunchOptions(yamlBase, cliOverrides)
	if err != nil {
		t.Fatalf("CLI 覆写 YAML 失败: %v", err)
	}
	if resolved.Transport != mcpcmd.TransportHTTP ||
		resolved.ListenAddr != "0.0.0.0:9200" ||
		resolved.PublicURL != "https://cli.example.com/mcp" ||
		resolved.AllowNonLoopbackHTTP ||
		len(resolved.HTTPAllowedOrigins) != 0 ||
		len(resolved.HTTPAllowedHosts) != 1 || resolved.HTTPAllowedHosts[0] != "cli.example.com" ||
		resolved.MaxHTTPSessions != 64 ||
		resolved.MaxTrackedHandles != 128 ||
		resolved.PruneSupersededJournals ||
		!resolved.FailOnCorruptJournal ||
		resolved.AuthKind != mcpcmd.TokenSourceEnv {
		t.Fatalf("CLI > YAML 合并结果异常: %+v", resolved)
	}
	if envName, ok := resolved.Auth.TokenEnv.Get(); !ok || envName != "XOPS_CLI_MCP_TOKEN" {
		t.Fatalf("CLI TokenEnv 覆盖异常: ok=%v val=%q", ok, envName)
	}
	if resolved.Auth.TokenRef.IsSome() {
		t.Fatalf("CLI 覆盖 Auth 后不得残留 YAML TokenRef: %+v", resolved.Auth)
	}

	// 验证 ApplyToServerConfig 保留 base 既有的 ServerName/ServerVersion 并投影合并配置。
	baseCfg := engine.MCPConfig{ServerName: "xops-custom", ServerVersion: "2.9.0"}
	applied := resolved.ApplyToServerConfig(baseCfg)
	if applied.ServerName != "xops-custom" || applied.ServerVersion != "2.9.0" ||
		applied.PublicURL != "https://cli.example.com/mcp" ||
		applied.AllowNonLoopbackHTTP ||
		applied.MaxHTTPSessions != 64 ||
		applied.MaxTrackedHandles != 128 ||
		applied.MaxMessageBytes != 2097152 ||
		applied.HTTPChunkSize != 131072 ||
		applied.MaxAuthConcurrency != 12 ||
		applied.PruneSupersededJournals ||
		!applied.FailOnCorruptJournal {
		t.Fatalf("ApplyToServerConfig 投影异常: %+v", applied)
	}
	if d, ok := applied.TransferRoot.Get(); !ok || d.String() != "/tmp/yaml-transfer" {
		t.Fatalf("TransferRoot 应继承 YAML: ok=%v dir=%s", ok, d)
	}
	if d, ok := applied.ArtifactRoot.Get(); !ok || d.String() != "/tmp/cli-artifacts" {
		t.Fatalf("ArtifactRoot 应由 CLI 覆盖: ok=%v dir=%s", ok, d)
	}
}

func TestResolveLaunchOptions_FailClosedValidationAndI18n(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)
	validRef, _ := secret.ParseRef("offline/tok")

	assertTokenSourceKindHelpers(t)

	// 1) 三类 Bearer 令牌来源在 YAML 或 CLI 任一层互斥冲突均严格失败关闭。
	conflictSources := []mcpcmd.AuthSource{
		{TokenRef: algebraic.Some(validRef), TokenFile: algebraic.Some("/tmp/tok")},
		{TokenFile: algebraic.Some("/tmp/tok"), TokenEnv: algebraic.Some("XOPS_TOK")},
		{TokenRef: algebraic.Some(validRef), TokenEnv: algebraic.Some("XOPS_TOK")},
	}
	for _, auth := range conflictSources {
		assertResolveErrorI18n(t, enLoc, zhLoc, mcpcmd.LaunchOptions{Auth: auth}, mcpcmd.LaunchOptions{}, mcpcmd.ErrInvalidConfig)
		assertResolveErrorI18n(t, enLoc, zhLoc, mcpcmd.LaunchOptions{}, mcpcmd.LaunchOptions{Auth: auth}, mcpcmd.ErrInvalidConfig)
	}

	// 2) 各端点、令牌与限额字段非法值均严格失败关闭并满足中英双语渲染一致。
	var zeroTransport mcpcmd.TransportKind
	var zeroDir pathalg.LocalDir
	var zeroRef secret.Ref
	invalidOpts := []struct {
		name string
		opt  mcpcmd.LaunchOptions
		want error
	}{
		{"invalid_transport", mcpcmd.LaunchOptions{Transport: algebraic.Some(zeroTransport)}, mcpcmd.ErrInvalidTransport},
		{"blank_listen", mcpcmd.LaunchOptions{ListenAddr: algebraic.Some("   ")}, mcpcmd.ErrInvalidConfig},
		{"ftp_public_url", mcpcmd.LaunchOptions{PublicURL: algebraic.Some("ftp://example.com")}, mcpcmd.ErrInvalidConfig},
		{"userinfo_public_url", mcpcmd.LaunchOptions{PublicURL: algebraic.Some("https://u:p@example.com")}, mcpcmd.ErrInvalidConfig},
		{"ctrl_public_url", mcpcmd.LaunchOptions{PublicURL: algebraic.Some("https://example.com/\n")}, mcpcmd.ErrInvalidConfig},
		{"zero_transfer_root", mcpcmd.LaunchOptions{TransferRoot: algebraic.Some(zeroDir)}, mcpcmd.ErrInvalidConfig},
		{"zero_artifact_root", mcpcmd.LaunchOptions{ArtifactRoot: algebraic.Some(zeroDir)}, mcpcmd.ErrInvalidConfig},
		{"zero_token_ref", mcpcmd.LaunchOptions{Auth: mcpcmd.AuthSource{TokenRef: algebraic.Some(zeroRef)}}, mcpcmd.ErrInvalidConfig},
		{"blank_token_file", mcpcmd.LaunchOptions{Auth: mcpcmd.AuthSource{TokenFile: algebraic.Some("  ")}}, mcpcmd.ErrInvalidConfig},
		{"ctrl_token_file", mcpcmd.LaunchOptions{Auth: mcpcmd.AuthSource{TokenFile: algebraic.Some("/tmp/a\x00b")}}, mcpcmd.ErrInvalidConfig},
		{"eq_token_env", mcpcmd.LaunchOptions{Auth: mcpcmd.AuthSource{TokenEnv: algebraic.Some("A=B")}}, mcpcmd.ErrInvalidConfig},
		{"space_token_env", mcpcmd.LaunchOptions{Auth: mcpcmd.AuthSource{TokenEnv: algebraic.Some("BAD VAR")}}, mcpcmd.ErrInvalidConfig},
		{"zero_header_timeout", mcpcmd.LaunchOptions{HTTPReadHeaderTimeout: algebraic.Some(algebraic.ZeroDuration())}, mcpcmd.ErrInvalidConfig},
		{"zero_shutdown_timeout", mcpcmd.LaunchOptions{HTTPShutdownTimeout: algebraic.Some(algebraic.ZeroDuration())}, mcpcmd.ErrInvalidConfig},
		{"zero_max_sessions", mcpcmd.LaunchOptions{MaxHTTPSessions: algebraic.Some(0)}, mcpcmd.ErrInvalidConfig},
		{"zero_max_handles", mcpcmd.LaunchOptions{MaxTrackedHandles: algebraic.Some(0)}, mcpcmd.ErrInvalidConfig},
		{"zero_max_msg_bytes", mcpcmd.LaunchOptions{MaxMessageBytes: algebraic.Some(int64(0))}, mcpcmd.ErrInvalidConfig},
		{"zero_chunk_size", mcpcmd.LaunchOptions{HTTPChunkSize: algebraic.Some(int64(0))}, mcpcmd.ErrInvalidConfig},
		{"zero_auth_conc", mcpcmd.LaunchOptions{MaxAuthConcurrency: algebraic.Some(0)}, mcpcmd.ErrInvalidConfig},
	}
	for _, tc := range invalidOpts {
		t.Run(tc.name, func(t *testing.T) {
			assertResolveErrorI18n(t, enLoc, zhLoc, tc.opt, mcpcmd.LaunchOptions{}, tc.want)
		})
	}
}

func TestRun_HTTPPreparedSummaryIncludesPublicURL(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newFakeMCPServer()
	var stderr bytes.Buffer
	err = mcpcmd.Run(ctx, mcpcmd.Config{
		ServerFactory: func(engine.MCPConfig) (mcpcmd.MCPServerContract, error) { return srv, nil },
		Transport:     mcpcmd.TransportHTTP,
		Listener:      ln,
		Stderr:        &stderr,
		ServerConfig:  engine.MCPConfig{PublicURL: "https://mcp.example.com/api"},
		OnPrepared:    func(engine.MCPStartupReport) { cancel() },
	})
	if err != nil {
		t.Fatalf("mcpcmd.Run(HTTP with PublicURL) 失败: %v", err)
	}
	if !strings.Contains(stderr.String(), "public_url=https://mcp.example.com/api") {
		t.Fatalf("就绪摘要缺少 public_url: %q", stderr.String())
	}
}

func buildFullYAMLLaunchOptions(t *testing.T) mcpcmd.LaunchOptions {
	t.Helper()
	tDir, err := pathalg.ParseLocalDir("/tmp/yaml-transfer")
	if err != nil {
		t.Fatalf("ParseLocalDir transfer: %v", err)
	}
	aDir, err := pathalg.ParseLocalDir("/tmp/yaml-artifact")
	if err != nil {
		t.Fatalf("ParseLocalDir artifact: %v", err)
	}
	ref, err := secret.ParseRef("offline/mcp-token")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	return mcpcmd.LaunchOptions{
		Transport:               algebraic.Some(mcpcmd.TransportHTTP),
		ListenAddr:              algebraic.Some("127.0.0.1:9100"),
		PublicURL:               algebraic.Some("https://yaml.example.com/mcp"),
		TransferRoot:            algebraic.Some(tDir),
		ArtifactRoot:            algebraic.Some(aDir),
		AllowNonLoopbackHTTP:    algebraic.Some(true),
		HTTPAllowedOrigins:      []string{"https://console.yaml.test"},
		HTTPAllowedOriginsSet:   true,
		HTTPAllowedHosts:        []string{"yaml.example.com"},
		HTTPAllowedHostsSet:     true,
		HTTPReadHeaderTimeout:   algebraic.Some(algebraic.FromStdDuration(8 * time.Second)),
		HTTPShutdownTimeout:     algebraic.Some(algebraic.FromStdDuration(12 * time.Second)),
		MaxHTTPSessions:         algebraic.Some(24),
		MaxTrackedHandles:       algebraic.Some(128),
		MaxMessageBytes:         algebraic.Some(int64(2097152)),
		HTTPChunkSize:           algebraic.Some(int64(131072)),
		MaxAuthConcurrency:      algebraic.Some(12),
		PruneSupersededJournals: algebraic.Some(true),
		FailOnCorruptJournal:    algebraic.Some(true),
		Auth:                    mcpcmd.AuthSource{TokenRef: algebraic.Some(ref)},
	}
}

func assertTokenSourceKindHelpers(t *testing.T) {
	t.Helper()
	cases := []struct {
		k     mcpcmd.TokenSourceKind
		valid bool
		str   string
	}{
		{mcpcmd.TokenSourceNone, true, "none"},
		{mcpcmd.TokenSourceRef, true, "token_ref"},
		{mcpcmd.TokenSourceFile, true, "token_file"},
		{mcpcmd.TokenSourceEnv, true, "token_env"},
	}
	for _, tc := range cases {
		if tc.k.IsValid() != tc.valid || tc.k.String() != tc.str {
			t.Fatalf("TokenSourceKind(%d): valid=%v str=%q", tc.k, tc.k.IsValid(), tc.k.String())
		}
	}
}

func assertResolveErrorI18n(
	t *testing.T,
	enLoc, zhLoc *i18n.Localizer,
	yamlBase, cliOverrides mcpcmd.LaunchOptions,
	wantSentinel error,
) {
	t.Helper()
	_, err := mcpcmd.ResolveLaunchOptions(yamlBase, cliOverrides)
	if !errors.Is(err, wantSentinel) {
		t.Fatalf("期望 sentinel %v，实际=%v", wantSentinel, err)
	}
	if enLoc.RenderError(err) != err.Error() {
		t.Fatalf("EN 渲染与 Error() 不一致: render=%q err=%q", enLoc.RenderError(err), err.Error())
	}
	if zh := zhLoc.RenderError(err); zh == "" || zh == err.Error() {
		t.Fatalf("ZH 本地化错误异常: %q", zh)
	}
}
