package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TestM2E2E_MCPSandboxExclusionFailClosed 验证 MCP 启动期沙箱互斥硬校验（含直接命中、嵌套子目录、
// 符号链接绕过、兄弟前缀不误报与中英双语错误一致）。
func TestM2E2E_MCPSandboxExclusionFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	base := t.TempDir()
	transferRaw := filepath.Join(base, "sandbox_transfer")
	artifactRaw := filepath.Join(base, "sandbox_artifact")
	siblingRaw := filepath.Join(base, "sandbox_transfer2")
	for _, d := range []string{transferRaw, filepath.Join(artifactRaw, "nested"), siblingRaw} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}
	transferDir, _ := pathalg.ParseLocalDir(transferRaw)
	artifactDir, _ := pathalg.ParseLocalDir(artifactRaw)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)

	cases := []struct {
		name      string
		keyFiles  []string
		tokenFile string
		wantErr   bool
	}{
		{"key_in_transfer", []string{filepath.Join(transferRaw, "vault.key")}, "", true},
		{"key_in_artifact_sub", []string{filepath.Join(artifactRaw, "nested", "vault.key")}, "", true},
		{"token_in_transfer", nil, filepath.Join(transferRaw, "mcp.token"), true},
		{"token_in_artifact_sub", nil, filepath.Join(artifactRaw, "nested", "mcp.token"), true},
		{"sibling_prefix_allowed", []string{filepath.Join(siblingRaw, "vault.key")}, filepath.Join(siblingRaw, "mcp.token"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertSandboxExclusionCase(t, tc.keyFiles, tc.tokenFile, transferDir, artifactDir, tc.wantErr, enLoc, zhLoc)
		})
	}
	if runtime.GOOS != "windows" {
		assertUnixSandboxSymlinkExclusion(t, base, transferRaw, artifactRaw, siblingRaw, transferDir, artifactDir)
	}
}

func assertSandboxExclusionCase(
	t *testing.T,
	keyFiles []string,
	tokenFile string,
	transferDir, artifactDir pathalg.LocalDir,
	wantErr bool,
	enLoc, zhLoc *i18n.Localizer,
) {
	t.Helper()
	err := validateMCPSandboxExclusion(keyFiles, tokenFile, algebraic.Some(transferDir), algebraic.Some(artifactDir))
	if !wantErr {
		if err != nil {
			t.Fatalf("合法兄弟目录不应误报: %v", err)
		}
		return
	}
	if !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("期望 ErrInvalidConfig，实际=%v", err)
	}
	if enLoc.RenderError(err) != err.Error() {
		t.Fatalf("EN 渲染与 Error() 不一致: render=%q err=%q", enLoc.RenderError(err), err.Error())
	}
	if zh := zhLoc.RenderError(err); !strings.Contains(zh, "禁止位于") {
		t.Fatalf("ZH 错误本地化缺失: %q", zh)
	}
}

func assertUnixSandboxSymlinkExclusion(
	t *testing.T,
	base, transferRaw, artifactRaw, siblingRaw string,
	transferDir, artifactDir pathalg.LocalDir,
) {
	t.Helper()
	// Unix 符号链接绕过防线：父目录软链指向 TransferRoot、文件软链指向 ArtifactRoot 均须 fail-closed 拦截。
	linkDir := filepath.Join(base, "evil_link_dir")
	if err := os.Symlink(transferRaw, linkDir); err != nil {
		t.Fatalf("Symlink(linkDir): %v", err)
	}
	if err := validateMCPSandboxExclusion([]string{filepath.Join(linkDir, "sub", "vault.key")}, "", algebraic.Some(transferDir), algebraic.Some(artifactDir)); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("父目录符号链接绕过 key_file 必须 fail-closed，实际=%v", err)
	}
	realTarget := filepath.Join(artifactRaw, "nested", "real.token")
	if err := os.WriteFile(realTarget, []byte("tok"), 0o600); err != nil {
		t.Fatalf("WriteFile(real.token): %v", err)
	}
	linkFile := filepath.Join(siblingRaw, "sym.token")
	if err := os.Symlink(realTarget, linkFile); err != nil {
		t.Fatalf("Symlink(linkFile): %v", err)
	}
	if err := validateMCPSandboxExclusion(nil, linkFile, algebraic.Some(transferDir), algebraic.Some(artifactDir)); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("文件符号链接绕过 token_file 必须 fail-closed，实际=%v", err)
	}
}

// TestM2E2E_MCPMergeAndBearerTokenHTTPAuthE2E 端到端实测真实 HTTP MCP 服务：
//  1. CLI > config.yaml mcp > default 合并 + token_file（含 LF 尾换行，走 secret.Verifier）鉴权 + 并发排空 LIFO 停机；
//  2. token_ref（经 key_file 自动解锁 offline_aead Vault + SecretBox.Equal）鉴权；
//  3. CLI --token-env 覆写 YAML token_file 鉴权；
//  4. 沙箱命中、空令牌与宽权限令牌文件启动期 fail-closed 拒载。
func TestM2E2E_MCPMergeAndBearerTokenHTTPAuthE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("merge_and_token_file_http_auth_race_shutdown", testMCPMergeAndTokenFileHTTPAuth)
	t.Run("token_ref_via_keyfile_vault_http_auth", testMCPTokenRefViaKeyFileVaultHTTPAuth)
	t.Run("cli_token_env_overrides_yaml_token_file", testMCPCLITokenEnvOverridesYAML)
	t.Run("startup_fail_closed_sandbox_and_bad_tokens", testMCPStartupFailClosedCases)
	t.Run("lifo_shutdown_order_engine_before_verifier_wipe", testMCPLIFOShutdownOrderDirect)
}

func testMCPMergeAndTokenFileHTTPAuth(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	const wantToken = "MCPFile!Bearer#Secret-4096"
	tokenPath := writeOwnerOnlySecretFile(t, xopsHome, "mcp.token", []byte(wantToken+"\n"))

	transferRaw := filepath.Join(t.TempDir(), "mcp-transfers")
	if err := os.MkdirAll(transferRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll(transfer): %v", err)
	}
	cfgYAML := "version: 2\n" +
		"mcp:\n" +
		"  transport: http\n" +
		"  listen: 127.0.0.1:19999\n" +
		"  public_url: https://yaml.example.com\n" +
		"  transfer_root: '" + strings.ReplaceAll(filepath.ToSlash(transferRaw), "'", "''") + "'\n" +
		"  max_sessions: 16\n" +
		"  max_auth_concurrency: 4\n" +
		"  auth:\n" +
		"    token_file: '" + strings.ReplaceAll(tokenPath, "'", "''") + "'\n"
	writeConfigYAML(t, xopsHome, cfgYAML)

	listenAddr := reserveEphemeralLoopbackAddr(t)
	// CLI 仅覆写 --listen 与 --public-url；YAML 中的 transport=http 与 auth.token_file 必须无损保留。
	args := []string{"mcp", "--listen", listenAddr, "--public-url", "https://cli.example.com"}
	stderr := runMCPHTTPAndVerifyBearer(t, args, listenAddr, wantToken, "wrong-file-token", true)
	if !strings.Contains(stderr, "public_url=https://cli.example.com") {
		t.Fatalf("CLI --public-url 覆写未生效: stderr=%q", stderr)
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func testMCPTokenRefViaKeyFileVaultHTTPAuth(t *testing.T) {
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()
	const wantToken = "MCPVaultRef!Bearer#Secret-7721"

	keyDir, err := homeDir.JoinComponent("mcpkeys")
	if err != nil {
		t.Fatalf("JoinComponent(mcpkeys): %v", err)
	}
	writeOwnerOnlySecretFile(t, keyDir, "mcpvault.key", random32Bytes(t))
	vaultDir, err := xopsHome.JoinComponent("mcp_vault")
	if err != nil {
		t.Fatalf("JoinComponent(mcp_vault): %v", err)
	}
	seedKeyFileVault(t, ctx, vaultDir, keyDir, mustRootedDest(t, "mcpvault.key"), "mcpvault", "http_token", wantToken)

	cfgYAML := `version: 2
vault:
  default_store: mcpvault
  stores:
    mcpvault:
      kind: offline_aead
      path: mcp_vault
      unlock: key_file
      key_file: ~/mcpkeys/mcpvault.key
mcp:
  transport: http
  auth:
    token_ref:
      store: mcpvault
      item: http_token
`
	writeConfigYAML(t, xopsHome, cfgYAML)

	listenAddr := reserveEphemeralLoopbackAddr(t)
	runMCPHTTPAndVerifyBearer(t, []string{"mcp", "--listen", listenAddr}, listenAddr, wantToken, "wrong-vault-token", false)
	assertZeroRemainingLocks(t, xopsHome)
}

func testMCPCLITokenEnvOverridesYAML(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	const (
		yamlToken = "YAMLFileToken-ShouldNotMatch"
		envToken  = "CLIEnvToken!Override#8831"
	)
	tokenPath := writeOwnerOnlySecretFile(t, xopsHome, "yaml.token", []byte(yamlToken+"\r\n"))
	t.Setenv("XOPS_E2E_MCP_TOKEN", "  "+envToken+"\r\n")

	cfgYAML := "version: 2\n" +
		"mcp:\n" +
		"  transport: http\n" +
		"  auth:\n" +
		"    token_file: '" + strings.ReplaceAll(tokenPath, "'", "''") + "'\n"
	writeConfigYAML(t, xopsHome, cfgYAML)

	listenAddr := reserveEphemeralLoopbackAddr(t)
	args := []string{"mcp", "--listen", listenAddr, "--token-env", "XOPS_E2E_MCP_TOKEN"}
	runMCPHTTPAndVerifyBearer(t, args, listenAddr, envToken, yamlToken, false)
	assertZeroRemainingLocks(t, xopsHome)
}

func testMCPStartupFailClosedCases(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	transferRaw := filepath.Join(t.TempDir(), "sandbox-t")
	if err := os.MkdirAll(transferRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	transferDir, _ := pathalg.ParseLocalDir(transferRaw)

	// 1. token_file 位于 transfer_root 内 -> 启动 fail-closed。
	inSandboxTok := writeOwnerOnlySecretFile(t, transferDir, "inside.token", []byte("secret-tok\n"))
	var out1, err1 bytes.Buffer
	code1 := runProcessWithContext(
		context.Background(),
		[]string{"mcp", "--transport", "http", "--listen", "127.0.0.1:0", "--transfer-root", transferRaw, "--token-file", inSandboxTok},
		strings.NewReader(""), &out1, &err1,
	)
	if code1 == 0 || !strings.Contains(err1.String(), "must not reside inside") {
		t.Fatalf("沙箱内 token_file 必须启动失败: code=%d stderr=%q", code1, err1.String())
	}

	// 2. 纯空白 token_file -> 启动 fail-closed。
	blankTok := writeOwnerOnlySecretFile(t, xopsHome, "blank.token", []byte("   \r\n"))
	var out2, err2 bytes.Buffer
	code2 := runProcessWithContext(
		context.Background(),
		[]string{"mcp", "--transport", "http", "--listen", "127.0.0.1:0", "--token-file", blankTok},
		strings.NewReader(""), &out2, &err2,
	)
	if code2 == 0 || !strings.Contains(err2.String(), "must not be empty") {
		t.Fatalf("空白 token_file 必须启动失败: code=%d stderr=%q", code2, err2.String())
	}

	// 3. 空环境变量 token_env -> 启动 fail-closed。
	t.Setenv("XOPS_E2E_EMPTY_TOKEN", "  \n")
	var out3, err3 bytes.Buffer
	code3 := runProcessWithContext(
		context.Background(),
		[]string{"mcp", "--transport", "http", "--listen", "127.0.0.1:0", "--token-env", "XOPS_E2E_EMPTY_TOKEN"},
		strings.NewReader(""), &out3, &err3,
	)
	if code3 == 0 || !strings.Contains(err3.String(), "must not be empty") {
		t.Fatalf("空 token_env 必须启动失败: code=%d stderr=%q", code3, err3.String())
	}

	// 4. Unix 宽权限 0644 token_file -> ReadVerifiedPrivateFile 句柄级拒绝。
	if runtime.GOOS != "windows" {
		wideTok := filepath.Join(t.TempDir(), "wide.token")
		if err := os.WriteFile(wideTok, []byte("secret-wide\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(wide.token): %v", err)
		}
		if err := os.Chmod(wideTok, 0o644); err != nil {
			t.Fatalf("Chmod(0644): %v", err)
		}
		var out4, err4 bytes.Buffer
		code4 := runProcessWithContext(
			context.Background(),
			[]string{"mcp", "--transport", "http", "--listen", "127.0.0.1:0", "--token-file", wideTok},
			strings.NewReader(""), &out4, &err4,
		)
		if code4 == 0 {
			t.Fatalf("宽权限 0644 token_file 必须启动失败: code=%d stderr=%q", code4, err4.String())
		}
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func testMCPLIFOShutdownOrderDirect(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()
	tokPath := writeOwnerOnlySecretFile(t, xopsHome, "lifo.token", []byte("lifo-secret-token\r\n"))
	cfgYAML := "version: 2\n" +
		"mcp:\n" +
		"  transport: http\n" +
		"  auth:\n" +
		"    token_file: '" + strings.ReplaceAll(tokPath, "'", "''") + "'\n"
	writeConfigYAML(t, xopsHome, cfgYAML)

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	launch, err := prepareMCPLaunch(rt, cli.MCPStartRequest{}, currentBuildInfo())
	if err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("prepareMCPLaunch: %v", err)
	}
	if launch.verifier == nil || !launch.verifier.IsValid() {
		_ = rt.Close(ctx)
		t.Fatal("token_file 必须产出有效 *secret.Verifier")
	}
	v := launch.verifier
	rt.shutdown.AddBefore("engine", "mcp_token_verifier", func(context.Context) error {
		v.Wipe()
		return nil
	})
	var stages []string
	rt.shutdown.onStage = func(stage string) { stages = append(stages, stage) }
	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	wantStages := []string{"engine", "mcp_token_verifier", "vault", "store", "audit", "sys"}
	if !slices.Equal(stages, wantStages) {
		t.Fatalf("MCP LIFO 停机顺序失配（engine 必须先于 mcp_token_verifier）: got=%v want=%v", stages, wantStages)
	}
	if v.IsValid() {
		t.Fatal("停机后 Verifier 必须已 Wipe 失效")
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func reserveEphemeralLoopbackAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen 127.0.0.1:0: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func runMCPHTTPAndVerifyBearer(
	t *testing.T,
	args []string,
	listenAddr, goodToken, badToken string,
	stressCancelRace bool,
) string {
	t.Helper()
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := newSignalLineWriter("")
	stderr := newSignalLineWriter("xops-mcp: ready transport=http")
	exitCode := -1

	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			exitCode = runProcessWithContext(runCtx, args, strings.NewReader(""), stdout, stderr)
			return nil
		}); gErr != nil {
			return gErr
		}
		if wErr := waitSignalWithTimeout(stderr.readyCh, 10*time.Second); wErr != nil {
			cancel()
			return wErr
		}
		vErr := verifyHTTPBearerEndpoints("http://"+listenAddr, goodToken, badToken)
		if vErr == nil && stressCancelRace {
			// 并发发起在途鉴权请求并同步触发优雅停机，经 -race 实证 MCPServer.Close 排空严先于 verifier.Wipe()。
			vErr = exerciseConcurrentAuthDuringShutdown("http://"+listenAddr+"/mcp", goodToken, cancel)
		} else {
			cancel()
		}
		return vErr
	})
	if err != nil || exitCode != 0 {
		t.Fatalf("MCP HTTP Bearer 鉴权 E2E 失败: err=%v exitCode=%d stdout=%q stderr=%q", err, exitCode, stdout.String(), stderr.String())
	}
	return stderr.String()
}

func verifyHTTPBearerEndpoints(baseURL, goodToken, badToken string) error {
	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()

	// 1. /healthz 无需令牌，等待就绪返回 200。
	if err := waitHealthzOK(client, baseURL+"/healthz"); err != nil {
		return err
	}
	// 2. 缺令牌、错令牌与查询串令牌均须返回 401。
	if code, _, err := postMCPInitWithAuth(client, baseURL+"/mcp", ""); err != nil || code != http.StatusUnauthorized {
		return errors.New("missing bearer token did not return 401")
	}
	if code, _, err := postMCPInitWithAuth(client, baseURL+"/mcp", badToken); err != nil || code != http.StatusUnauthorized {
		return errors.New("wrong bearer token did not return 401")
	}
	if code, _, err := postMCPInitWithAuth(client, baseURL+"/mcp?token="+goodToken, goodToken); err != nil || code != http.StatusUnauthorized {
		return errors.New("query token param did not return 401")
	}
	// 3. 合法 Bearer 令牌返回 200 并包含 JSON-RPC protocolVersion。
	code, body, err := postMCPInitWithAuth(client, baseURL+"/mcp", goodToken)
	if err != nil || code != http.StatusOK || !strings.Contains(body, `"protocolVersion"`) {
		return errors.New("valid bearer token initialize failed: " + body)
	}
	return nil
}

func exerciseConcurrentAuthDuringShutdown(mcpURL, goodToken string, cancel context.CancelFunc) error {
	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	return conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		started := make(chan struct{}, 6)
		for range 6 {
			if err := n.Go(func(context.Context) error {
				started <- struct{}{}
				for range 5 {
					_, _, _ = postMCPInitWithAuth(client, mcpURL, goodToken)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		for range 6 {
			<-started
		}
		cancel()
		return nil
	})
}

func waitHealthzOK(client *http.Client, healthURL string) error {
	for range 50 {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, healthURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			tm := time.NewTimer(20 * time.Millisecond)
			<-tm.C
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		tm := time.NewTimer(20 * time.Millisecond)
		<-tm.C
	}
	return context.DeadlineExceeded
}

func postMCPInitWithAuth(client *http.Client, mcpURL, bearer string) (int, string, error) {
	const initReq = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"m2-auth","version":"1.0"}}}`
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, mcpURL, strings.NewReader(initReq))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	raw, rErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(raw), rErr
}
