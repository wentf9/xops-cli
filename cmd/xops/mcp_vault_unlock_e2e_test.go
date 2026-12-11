package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type mcpUnlockFakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *mcpUnlockFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *mcpUnlockFakeClock) Since(t time.Time) time.Duration {
	return c.Now().Sub(t)
}

func (c *mcpUnlockFakeClock) NewTimer(d time.Duration) ports.Timer {
	return sys.NewSystemClock().NewTimer(d)
}

func (c *mcpUnlockFakeClock) Sleep(ctx context.Context, d time.Duration) error {
	return sys.NewSystemClock().Sleep(ctx, d)
}

func (c *mcpUnlockFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type mcpUnlockLoopbackSSH struct {
	ln         net.Listener
	nursery    *conc.Nursery
	hostSigner ssh.Signer
	wantUser   string
	wantPass   string

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	closeOnce sync.Once
}

func startMCPUnlockLoopbackSSH(t *testing.T, wantUser, wantPass string) *mcpUnlockLoopbackSSH {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(host): %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(host): %v", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen 127.0.0.1:0: %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	srv := &mcpUnlockLoopbackSSH{
		ln:         ln,
		nursery:    n,
		hostSigner: signer,
		wantUser:   wantUser,
		wantPass:   wantPass,
		conns:      make(map[net.Conn]struct{}),
	}
	if err := n.Go(func(context.Context) error {
		srv.acceptLoop()
		return nil
	}); err != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("start loopback SSH acceptLoop: %v", err)
	}
	return srv
}

func (s *mcpUnlockLoopbackSSH) portString(t *testing.T) string {
	t.Helper()
	_, port, err := net.SplitHostPort(s.ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	return port
}

func (s *mcpUnlockLoopbackSSH) knownHostsLine(t *testing.T) string {
	t.Helper()
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.hostSigner.PublicKey())))
	return fmt.Sprintf("[127.0.0.1]:%s %s\n", s.portString(t), pub)
}

func (s *mcpUnlockLoopbackSSH) Close() {
	s.closeOnce.Do(func() {
		_ = s.ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		_ = s.nursery.Close()
	})
}

func (s *mcpUnlockLoopbackSSH) acceptLoop() {
	for {
		raw, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.trackConn(raw, true)
		if gErr := s.nursery.Go(func(context.Context) error {
			defer s.trackConn(raw, false)
			s.serveConn(raw)
			return nil
		}); gErr != nil {
			s.trackConn(raw, false)
			_ = raw.Close()
			return
		}
	}
}

func (s *mcpUnlockLoopbackSSH) trackConn(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
}

func (s *mcpUnlockLoopbackSSH) serveConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if meta.User() == s.wantUser && string(pass) == s.wantPass {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad password")
		},
	}
	cfg.AddHostKey(s.hostSigner)
	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sConn.Close() }()

	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			ssh.DiscardRequests(reqs)
			return nil
		}); err != nil {
			return err
		}
		for newCh := range chans {
			if newCh.ChannelType() != "session" {
				_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
				continue
			}
			ch, chReqs, accErr := newCh.Accept()
			if accErr != nil {
				continue
			}
			_ = n.Go(func(context.Context) error {
				serveMCPUnlockSSHChannel(ch, chReqs)
				return nil
			})
		}
		return nil
	})
}

func serveMCPUnlockSSHChannel(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range reqs {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
		_, _ = io.WriteString(ch, "exec:"+payload.Command+"\n")
		var status [4]byte
		binary.BigEndian.PutUint32(status[:], 0)
		_, _ = ch.SendRequest("exit-status", false, status[:])
		return
	}
}

func seedPassphraseVault(
	t *testing.T,
	ctx context.Context,
	vaultDir pathalg.LocalDir,
	storeName, masterPass string,
	items map[string]string,
) {
	t.Helper()
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:   osfs.NewScopedRootFS(),
		RootDir:    vaultDir,
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{storeName},
		UnlockMode: offline.UnlockModePassphrase,
	})
	if err != nil {
		t.Fatalf("offline.NewVault(%s): %v", storeName, err)
	}
	defer func() { _ = v.Close() }()

	if err := secret.WithBytes([]byte(masterPass), func(box *secret.SecretBox) error {
		return v.Init(ctx, box)
	}); err != nil {
		t.Fatalf("Init(%s): %v", storeName, err)
	}
	for itemName, val := range items {
		ref, rErr := secret.NewRef(storeName, itemName)
		if rErr != nil {
			t.Fatalf("NewRef(%s/%s): %v", storeName, itemName, rErr)
		}
		if err := secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
			return v.PutAndVerify(ctx, ref, box)
		}); err != nil {
			t.Fatalf("PutAndVerify(%s/%s): %v", storeName, itemName, err)
		}
	}
}

func writeMCPPassphraseSSHConfig(
	t *testing.T,
	homeDir, xopsHome pathalg.LocalDir,
	srv *mcpUnlockLoopbackSSH,
	idleTTLYAML string,
) {
	t.Helper()
	sshDir, err := homeDir.JoinComponent(".ssh")
	if err != nil {
		t.Fatalf("JoinComponent(.ssh): %v", err)
	}
	khPath := writeOwnerOnlySecretFile(t, sshDir, "known_hosts", []byte(srv.knownHostsLine(t)))
	ttlLine := ""
	if idleTTLYAML != "" {
		ttlLine = "      unlock_idle_ttl: " + idleTTLYAML + "\n"
	}
	cfg := fmt.Sprintf(`version: 2
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault
      unlock: passphrase
%s      prompt_timeout: 5s
      unlock_timeout: 10s
policy:
  mcp_default: strict_agent
  guardrail:
    approval_threshold: dangerous
options:
  strict_host_key_checking: "yes"
  user_known_hosts_files:
    state: set
    items:
      - %q
inventory:
  known_stores:
    - offline
  hosts:
    h-loop:
      address: 127.0.0.1
      port: %s
  identities:
    id-loop:
      user: %s
      auth:
        kind: password
        password_ref:
          store: offline
          item: ssh-pw
  nodes:
    n-loop:
      host: h-loop
      identity: id-loop
`, ttlLine, khPath, srv.portString(t), srv.wantUser)
	writeConfigYAML(t, xopsHome, cfg)
}

func assertNoVaultAgentSock(t *testing.T, xopsHome pathalg.LocalDir) {
	t.Helper()
	sock := filepath.Join(filepath.FromSlash(xopsHome.String()), "run", "va.sock")
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("MCP 模式严禁创建或连接 va.sock: path=%s err=%v", sock, err)
	}
}

func TestMCPVaultUnlock_RuntimeInvariantsAndClockPersistence(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("configured_idle_ttl_overridden_to_zero_readonly_and_wiped_on_close", testMCPUnlockConfiguredIdleTTLAndWipe)
	t.Run("default_adapter_and_clock_advance_never_expire_mcp_passphrase", testMCPUnlockDefaultAdapterAndClockPersistence)
}

func testMCPUnlockConfiguredIdleTTLAndWipe(t *testing.T) {
	ctx := context.Background()
	const masterPass = "MCPInvariant!Pass#2026"
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	srv := startMCPUnlockLoopbackSSH(t, "ops", "ssh-pw-1")
	defer srv.Close()

	vaultDir, _ := xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", masterPass, map[string]string{
		"mcp-tok": "Bearer!Token#1",
		"ssh-pw":  "ssh-pw-1",
	})
	writeMCPPassphraseSSHConfig(t, homeDir, xopsHome, srv, "5m")

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	offV := assertMCPRuntimeSandboxedPassphraseVault(t, rt)
	assertMCPStartupStdinUnlockReadOnlyAndWipe(t, ctx, rt, offV, xopsHome, masterPass)
}

func assertMCPRuntimeSandboxedPassphraseVault(t *testing.T, rt *wiredRuntime) *offline.Vault {
	t.Helper()
	if rt.engineCfg.Runtime.Interaction != nil || rt.engineCfg.Security.Approver != nil || rt.engineCfg.Runtime.OperatorReadFS != nil {
		_ = rt.Close(context.Background())
		t.Fatal("MCP 运行时严禁暴露 Interaction/Approver/OperatorReadFS")
	}
	ctrl, err := rt.engineCfg.Vault.ControlRouter.ControlFor("offline")
	if err != nil {
		_ = rt.Close(context.Background())
		t.Fatalf("ControlFor(offline): %v", err)
	}
	offV, ok := ctrl.(*offline.Vault)
	if !ok {
		_ = rt.Close(context.Background())
		t.Fatalf("期望 *offline.Vault，实际=%T", ctrl)
	}
	if offV.UnlockIdleTTL() != 0 || offV.HasSessionCache() || !offV.ReadOnly() || !offV.NonInteractive() {
		_ = rt.Close(context.Background())
		t.Fatalf("MCP passphrase 离线库参数违例: ttl=%v cache=%v ro=%v nonInter=%v",
			offV.UnlockIdleTTL(), offV.HasSessionCache(), offV.ReadOnly(), offV.NonInteractive())
	}
	return offV
}

func assertMCPStartupStdinUnlockReadOnlyAndWipe(
	t *testing.T,
	ctx context.Context,
	rt *wiredRuntime,
	offV *offline.Vault,
	xopsHome pathalg.LocalDir,
	masterPass string,
) {
	t.Helper()
	var stderrBuf bytes.Buffer
	req := cli.MCPStartRequest{
		Overrides:             mcpcmd.LaunchOptions{Transport: algebraic.Some(mcpcmd.TransportHTTP)},
		UnlockPassphraseStdin: true,
		Stdin:                 strings.NewReader(masterPass + "\n"),
		Stderr:                &stderrBuf,
	}
	if err := unlockMCPStartupVaults(ctx, rt, req, nil); err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("unlockMCPStartupVaults: %v", err)
	}
	if !strings.Contains(stderrBuf.String(), "unlocked vault store=offline") {
		_ = rt.Close(ctx)
		t.Fatalf("缺少解锁成功日志: stderr=%q", stderrBuf.String())
	}
	ref, _ := secret.NewRef("offline", "mcp-tok")
	assertMCPUnlockedReadOnlySecret(t, ctx, rt, ref, "Bearer!Token#1")
	assertNoVaultAgentSock(t, xopsHome)

	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	stAfter, err := offV.Status(ctx)
	if err != nil || stAfter.State() != ports.VaultStateLocked {
		t.Fatalf("rt.Close 后内存必须清零恢复 VaultStateLocked: state=%v err=%v", stAfter.State(), err)
	}
	if rErr := offV.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(rErr, ports.ErrVaultLocked) {
		t.Fatalf("rt.Close 后 WithSecret 必须返回 ErrVaultLocked，实际=%v", rErr)
	}
}

func assertMCPUnlockedReadOnlySecret(t *testing.T, ctx context.Context, rt *wiredRuntime, ref secret.Ref, wantSecret string) {
	t.Helper()
	var gotMatch bool
	if err := rt.vaultRouter.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte(wantSecret), func(want *secret.SecretBox) error {
			gotMatch = box.Equal(want)
			return nil
		})
	}); err != nil || !gotMatch {
		_ = rt.Close(ctx)
		t.Fatalf("解锁后读取密文失败: err=%v matched=%v", err, gotMatch)
	}
	putErr := secret.WithBytes([]byte("blocked"), func(box *secret.SecretBox) error {
		return rt.vaultRouter.PutAndVerify(ctx, ref, box)
	})
	if !errors.Is(putErr, ports.ErrPermissionDenied) {
		_ = rt.Close(ctx)
		t.Fatalf("MCP 解锁后 PutAndVerify 必须仍返回 ErrPermissionDenied，实际=%v", putErr)
	}
	if delErr := rt.vaultRouter.Delete(ctx, ref); !errors.Is(delErr, ports.ErrPermissionDenied) {
		_ = rt.Close(ctx)
		t.Fatalf("MCP 解锁后 Delete 必须仍返回 ErrPermissionDenied，实际=%v", delErr)
	}
}

func testMCPUnlockDefaultAdapterAndClockPersistence(t *testing.T) {
	ctx := context.Background()
	const masterPass = "MCPInvariant!Pass#2026"
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	vaultDir, _ := xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", masterPass, map[string]string{"item": "v1"})

	fc := &mcpUnlockFakeClock{now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	deps := vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: xopsHome,
		HomeDir:  homeDir,
		Clock:    fc,
		Env:      sys.NewHomeAwareEnv(sys.NewSystemEnv()),
		Entropy:  sys.NewCryptoEntropy(),
		Mode:     runtimeModeMCP,
	}
	defW, err := buildDefaultVaultAdapters(ctx, "offline", nil, deps)
	if err != nil {
		t.Fatalf("BuildDefaultVaultAdapters(MCP): %v", err)
	}
	defer func() { _ = defW.Router.Close() }()
	defOff, ok := defW.Control.(*offline.Vault)
	if !ok || defOff.UnlockIdleTTL() != 0 || defOff.HasSessionCache() || !defOff.ReadOnly() {
		t.Fatalf("BuildDefaultVaultAdapters(MCP) 参数违例: ok=%v ttl=%v cache=%v ro=%v",
			ok, defOff.UnlockIdleTTL(), defOff.HasSessionCache(), defOff.ReadOnly())
	}

	fiveMin := algebraic.FromStdDuration(5 * time.Minute)
	dto := store.VaultStoreDTO{
		Kind:          "offline_aead",
		Path:          "vault",
		Unlock:        "passphrase",
		UnlockIdleTTL: &fiveMin,
	}
	v, _, err := instantiateOfflineVault("offline", dto, deps)
	if err != nil {
		t.Fatalf("InstantiateOfflineVault(MCP): %v", err)
	}
	defer func() { _ = v.Close() }()
	if v.UnlockIdleTTL() != 0 {
		t.Fatalf("InstantiateOfflineVault(MCP passphrase) UnlockIdleTTL=%v，期望 0", v.UnlockIdleTTL())
	}
	if err := secret.WithBytes([]byte(masterPass), func(box *secret.SecretBox) error {
		return v.Unlock(ctx, box)
	}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	fc.Advance(24 * time.Hour)
	st, err := v.Status(ctx)
	if err != nil || st.State() != ports.VaultStateUnlocked {
		t.Fatalf("推进时钟 24h 后 MCP passphrase 库必须保持 Unlocked: state=%v err=%v", st.State(), err)
	}
	ref, _ := secret.NewRef("offline", "item")
	if err := v.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); err != nil {
		t.Fatalf("推进时钟 24h 后 WithSecret 失败: %v", err)
	}
}

func TestMCPVaultUnlock_HTTPStdinAndTokenRefLoopbackSSHE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()

	const (
		masterPass = "HTTPStdin!Master#2026"
		mcpToken   = "MCPPassVault!Bearer#9901"
		sshPass    = "LoopbackPass!SSH#4401"
	)
	srv := startMCPUnlockLoopbackSSH(t, "deploy", sshPass)
	defer srv.Close()

	vaultDir, _ := xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", masterPass, map[string]string{
		"mcp-tok": mcpToken,
		"ssh-pw":  sshPass,
	})
	writeMCPPassphraseSSHConfig(t, homeDir, xopsHome, srv, "5m")

	listenAddr := reserveEphemeralLoopbackAddr(t)
	baseURL := "http://" + listenAddr
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := newSignalLineWriter("")
	stderr := newSignalLineWriter("xops-mcp: ready transport=http")
	exitCode := -1

	args := []string{
		"--lang", "en",
		"mcp", "--transport", "http", "--listen", listenAddr,
		"--token-ref", "offline/mcp-tok",
		"--unlock-passphrase-stdin",
	}
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			exitCode = runProcessWithContext(runCtx, args, strings.NewReader(masterPass+"\r\n"), stdout, stderr)
			return nil
		}); gErr != nil {
			return gErr
		}
		if wErr := waitSignalWithTimeout(stderr.readyCh, 10*time.Second); wErr != nil {
			cancel()
			return wErr
		}
		defer cancel()
		return verifyMCPHTTPUnlockedAuthAndExec(baseURL, mcpToken, "n-loop", "echo mcp-http-unlocked-ok")
	})
	if err != nil || exitCode != 0 {
		t.Fatalf("HTTP --unlock-passphrase-stdin E2E 失败: err=%v exitCode=%d stdout=%q stderr=%q",
			err, exitCode, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "xops-mcp: unlocked vault store=offline") {
		t.Fatalf("stderr 缺少解锁日志: %q", stderr.String())
	}
	assertNoVaultAgentSock(t, xopsHome)
	assertZeroRemainingLocks(t, xopsHome)
}

func verifyMCPHTTPUnlockedAuthAndExec(baseURL, token, nodeID, command string) error {
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	if err := waitHealthzOK(client, baseURL+"/healthz"); err != nil {
		return err
	}
	if code, _, err := postMCPInitWithAuth(client, baseURL+"/mcp", ""); err != nil || code != http.StatusUnauthorized {
		return fmt.Errorf("missing token got status=%d err=%w", code, err)
	}
	if code, _, err := postMCPInitWithAuth(client, baseURL+"/mcp", "wrong-token"); err != nil || code != http.StatusUnauthorized {
		return fmt.Errorf("wrong token got status=%d err=%w", code, err)
	}
	sid, err := initMCPHTTPBearerSession(client, baseURL+"/mcp", token)
	if err != nil {
		return err
	}
	return callMCPHTTPExecTool(client, baseURL+"/mcp", token, sid, nodeID, command)
}

func initMCPHTTPBearerSession(client *http.Client, mcpURL, token string) (string, error) {
	const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"mcp-unlock-e2e","version":"1.0"}}}`
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, mcpURL, strings.NewReader(initBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || sid == "" || !strings.Contains(string(body), `"protocolVersion"`) {
		return "", fmt.Errorf("initialize status=%d sid=%q body=%s", resp.StatusCode, sid, string(body))
	}
	return sid, nil
}

func callMCPHTTPExecTool(client *http.Client, mcpURL, token, sid, nodeID, command string) error {
	payload, err := jsonv2.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "terminal_exec",
			"arguments": map[string]any{"action": "exec", "target": nodeID, "command": command},
		},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, mcpURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	raw, rErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if rErr != nil {
		return rErr
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "exec:"+command) || strings.Contains(string(raw), `"isError":true`) {
		return fmt.Errorf("terminal_exec status=%d body=%s", resp.StatusCode, string(raw))
	}
	return nil
}

func TestMCPVaultUnlock_StdioEnvPureStdoutLoopbackSSHE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()

	const (
		masterPass = "StdioEnv!Master#2026"
		sshPass    = "StdioLoop!SSH#5501"
		envName    = "XOPS_TEST_MCP_VAULT_PASS"
	)
	srv := startMCPUnlockLoopbackSSH(t, "deploy", sshPass)
	defer srv.Close()

	vaultDir, _ := xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", masterPass, map[string]string{"ssh-pw": sshPass})
	writeMCPPassphraseSSHConfig(t, homeDir, xopsHome, srv, "")
	t.Setenv(envName, masterPass)

	const initReq = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"stdio-unlock","version":"1.0"}}}`
	const notifReq = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	const callReq = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"terminal_exec","arguments":{"action":"exec","target":"n-loop","command":"echo mcp-stdio-env-ok"}}}`

	var outBuf, errBuf bytes.Buffer
	code := runProcessWithContext(
		ctx,
		[]string{"--lang", "en", "mcp", "--transport", "stdio", "--unlock-passphrase-env", envName},
		strings.NewReader(initReq+"\n"+notifReq+"\n"+callReq+"\n"),
		&outBuf,
		&errBuf,
	)
	if code != 0 {
		t.Fatalf("stdio --unlock-passphrase-env 退出异常: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "unlocked vault store=offline") {
		t.Fatalf("stderr 缺少解锁成功日志: %q", errBuf.String())
	}
	assertPureJSONRPCStdoutAndExecOK(t, outBuf.Bytes(), "exec:echo mcp-stdio-env-ok")
	assertNoVaultAgentSock(t, xopsHome)
	assertZeroRemainingLocks(t, xopsHome)
}

func assertPureJSONRPCStdoutAndExecOK(t *testing.T, stdout []byte, wantSub string) {
	t.Helper()
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	byID := make(map[int]map[string]any)
	lineCount := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lineCount++
		var frame map[string]any
		if err := jsonv2.Unmarshal([]byte(line), &frame); err != nil {
			t.Fatalf("stdio stdout 被非 JSON-RPC 内容污染: err=%v line=%q", err, line)
		}
		if frame["jsonrpc"] != "2.0" {
			t.Fatalf("stdio stdout 行非 JSON-RPC 2.0: %q", line)
		}
		if idF, ok := frame["id"].(float64); ok {
			byID[int(idF)] = frame
		}
	}
	if err := sc.Err(); err != nil || lineCount < 2 {
		t.Fatalf("stdio stdout 读取异常: lines=%d err=%v raw=%q", lineCount, err, string(stdout))
	}
	if byID[1] == nil || byID[1]["error"] != nil {
		t.Fatalf("stdio initialize 失败: %+v", byID[1])
	}
	rawCall, _ := jsonv2.Marshal(byID[2])
	if !strings.Contains(string(rawCall), wantSub) || strings.Contains(string(rawCall), `"isError":true`) {
		t.Fatalf("stdio tools/call 未成功执行期望命令: got=%s", string(rawCall))
	}
}

func TestMCPVaultUnlock_NegativeAndBoundaryCases(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("yaml_stdio_with_stdin_flag_returns_exit_usage", testMCPUnlockYAMLStdioForbidsStdin)
	t.Run("tty_unavailable_env_stdin_and_wrong_passphrase", testMCPUnlockSourceValidationAndWrongPass)
	t.Run("multistore_unknown_keyfile_uninit_and_no_stores", testMCPUnlockStoreSelectionErrors)
	t.Run("headless_locked_warns_and_continues", testMCPUnlockHeadlessWarnLocked)
}

func testMCPUnlockYAMLStdioForbidsStdin(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()
	vaultDir, _ := xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", "pass1", map[string]string{"k": "v"})

	for _, tc := range []struct {
		name string
		cfg  string
	}{
		{
			"explicit_yaml_stdio",
			"version: 2\nmcp:\n  transport: stdio\nvault:\n  default_store: offline\n" +
				"  stores:\n    offline:\n      kind: offline_aead\n      path: vault\n      unlock: passphrase\n",
		},
		{"default_implicit_stdio", "version: 2\nvault:\n  default_store: offline\n  stores:\n    offline:\n      kind: offline_aead\n      path: vault\n      unlock: passphrase\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeConfigYAML(t, xopsHome, tc.cfg)
			var outBuf, errBuf bytes.Buffer
			code := runProcessWithContext(ctx, []string{"--lang", "en", "mcp", "--unlock-passphrase-stdin"}, strings.NewReader("pass1\n"), &outBuf, &errBuf)
			if code != clikit.ExitUsage || !strings.Contains(errBuf.String(), "--unlock-passphrase-stdin cannot be used with --transport stdio") {
				t.Fatalf("%s 期望 ExitUsage(%d)，实际 code=%d stderr=%q", tc.name, clikit.ExitUsage, code, errBuf.String())
			}
		})
	}
}

func testMCPUnlockSourceValidationAndWrongPass(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()
	vaultDir, _ := xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", "Boundary!Master#2026", map[string]string{"k": "v"})
	writeConfigYAML(t, xopsHome, `version: 2
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault
      unlock: passphrase
`)
	assertMCPUnlockTTYUnavailableCases(t, ctx)
	assertMCPUnlockEnvAndStdinBounds(t, ctx)
	assertMCPUnlockWrongPassFailsBeforeBind(t, ctx)
}

func assertMCPUnlockTTYUnavailableCases(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, transport := range []string{"http", "stdio"} {
		var outBuf, errBuf bytes.Buffer
		code := runProcessWithContext(ctx, []string{"--lang", "en", "mcp", "--transport", transport, "--unlock-vault"}, strings.NewReader(""), &outBuf, &errBuf)
		if code == 0 || !strings.Contains(errBuf.String(), "no interactive TTY available") {
			t.Fatalf("--unlock-vault (%s) 无 TTY 必须 fail-fast: code=%d stderr=%q", transport, code, errBuf.String())
		}
	}
	rtTTY, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	ttyErr := unlockMCPStartupVaults(ctx, rtTTY, cli.MCPStartRequest{
		Overrides:   mcpcmd.LaunchOptions{Transport: algebraic.Some(mcpcmd.TransportHTTP)},
		UnlockVault: true,
		Stdin:       strings.NewReader(""),
		Stderr:      io.Discard,
	}, nil)
	_ = rtTTY.Close(ctx)
	if !errors.Is(ttyErr, engine.ErrInteractionUnavailable) {
		t.Fatalf("--unlock-vault 无 TTY 期望 engine.ErrInteractionUnavailable，实际=%v", ttyErr)
	}
}

func assertMCPUnlockEnvAndStdinBounds(t *testing.T, ctx context.Context) {
	t.Helper()
	t.Setenv("XOPS_TEST_EMPTY_PASS", "")
	for _, envName := range []string{"XOPS_TEST_UNSET_PASS_999", "XOPS_TEST_EMPTY_PASS"} {
		var outBuf, errBuf bytes.Buffer
		code := runProcessWithContext(ctx, []string{"--lang", "en", "mcp", "--transport", "stdio", "--unlock-passphrase-env", envName}, strings.NewReader(""), &outBuf, &errBuf)
		if code == 0 || !strings.Contains(errBuf.String(), "is unset or empty") {
			t.Fatalf("env=%s 必须报错: code=%d stderr=%q", envName, code, errBuf.String())
		}
	}
	for _, emptyIn := range []string{"", "\n", "\r\n"} {
		var outBuf, errBuf bytes.Buffer
		code := runProcessWithContext(ctx, []string{"--lang", "en", "mcp", "--transport", "http", "--unlock-passphrase-stdin"}, strings.NewReader(emptyIn), &outBuf, &errBuf)
		if code == 0 || !strings.Contains(errBuf.String(), "must not be empty") {
			t.Fatalf("empty stdin %q 必须报错: code=%d stderr=%q", emptyIn, code, errBuf.String())
		}
	}
	for _, bigIn := range []string{strings.Repeat("a", 1025) + "\n", strings.Repeat("b", 2048)} {
		var outBuf, errBuf bytes.Buffer
		code := runProcessWithContext(ctx, []string{"--lang", "en", "mcp", "--transport", "http", "--unlock-passphrase-stdin"}, strings.NewReader(bigIn), &outBuf, &errBuf)
		if code == 0 || !strings.Contains(errBuf.String(), "exceeds maximum length of 1024 bytes") {
			t.Fatalf("oversized stdin (len=%d) 必须报错: code=%d stderr=%q", len(bigIn), code, errBuf.String())
		}
	}
	var exactOut, exactErr bytes.Buffer
	exactCode := runProcessWithContext(ctx, []string{
		"--lang",
		"en",
		"mcp",
		"--transport",
		"http",
		"--unlock-passphrase-stdin",
	}, strings.NewReader(strings.Repeat("x", 1024)+"\r\n"), &exactOut, &exactErr)
	if exactCode == 0 || strings.Contains(exactErr.String(), "exceeds maximum length") {
		t.Fatalf("exact 1024B stdin 不应触发超长错误: code=%d stderr=%q", exactCode, exactErr.String())
	}
}

func assertMCPUnlockWrongPassFailsBeforeBind(t *testing.T, ctx context.Context) {
	t.Helper()
	var lc net.ListenConfig
	busyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen busy: %v", err)
	}
	defer func() { _ = busyLn.Close() }()
	var wrongOut, wrongErr bytes.Buffer
	wrongCode := runProcessWithContext(
		ctx,
		[]string{"--lang", "en", "mcp", "--transport", "http", "--listen", busyLn.Addr().String(), "--unlock-passphrase-stdin"},
		strings.NewReader("definitely-wrong-passphrase\n"),
		&wrongOut,
		&wrongErr,
	)
	if wrongCode == 0 || strings.Contains(wrongErr.String(), "ready transport=http") || strings.Contains(wrongErr.String(), "address already in use") {
		t.Fatalf("错误口令必须在绑定端口前 fail-fast 返回认证失败: code=%d stderr=%q", wrongCode, wrongErr.String())
	}
}

func testMCPUnlockStoreSelectionErrors(t *testing.T) {
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()

	dirA, _ := xopsHome.JoinComponent("vault_a")
	dirB, _ := xopsHome.JoinComponent("vault_b")
	dirKF, _ := xopsHome.JoinComponent("vault_kf")
	keyDir, _ := homeDir.JoinComponent("keys")
	writeOwnerOnlySecretFile(t, keyDir, "kf.key", random32Bytes(t))

	seedPassphraseVault(t, ctx, dirA, "off_a", "passA!2026", map[string]string{"a": "1"})
	seedPassphraseVault(t, ctx, dirB, "off_b", "passB!2026", map[string]string{"b": "2"})
	seedKeyFileVault(t, ctx, dirKF, keyDir, mustRootedDest(t, "kf.key"), "kf_store", "k", "3")

	writeConfigYAML(t, xopsHome, `version: 2
vault:
  default_store: off_a
  stores:
    off_a:
      kind: offline_aead
      path: vault_a
      unlock: passphrase
    off_b:
      kind: offline_aead
      path: vault_b
      unlock: passphrase
    uninit_pass:
      kind: offline_aead
      path: vault_uninit
      unlock: passphrase
    kf_store:
      kind: offline_aead
      path: vault_kf
      unlock: key_file
      key_file: ~/keys/kf.key
`)

	t.Setenv("XOPS_TEST_MULTI_PASS", "passB!2026")

	// 1. Multi-store without --unlock-store -> KeyCmdMCPUnlockMultiStoreNeedFlag.
	var out1, err1 bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang",
		"en",
		"mcp",
		"--transport",
		"stdio",
		"--unlock-passphrase-env",
		"XOPS_TEST_MULTI_PASS",
	}, strings.NewReader(""), &out1, &err1); code == 0 || !strings.Contains(err1.String(), "off_a, off_b") {
		t.Fatalf("多库未指定 --unlock-store 必须报错并列出库名: code=%d stderr=%q", code, err1.String())
	}

	// 2. Multi-store WITH --unlock-store off_b -> unlocks off_b and succeeds!
	var out2, err2 bytes.Buffer
	const initReq = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"multi","version":"1.0"}}}`
	if code := runProcessWithContext(ctx, []string{
		"--lang",
		"en",
		"mcp",
		"--transport",
		"stdio",
		"--unlock-store",
		"off_b",
		"--unlock-passphrase-env",
		"XOPS_TEST_MULTI_PASS",
	}, strings.NewReader(initReq+"\n"), &out2, &err2); code != 0 || !strings.Contains(err2.String(), "unlocked vault store=off_b") {
		t.Fatalf("指定 --unlock-store off_b 必须成功解锁: code=%d stdout=%q stderr=%q", code, out2.String(), err2.String())
	}

	// 3. Unknown --unlock-store -> KeyCmdMCPUnlockStoreNotFound.
	var out3, err3 bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang",
		"en",
		"mcp",
		"--transport",
		"stdio",
		"--unlock-store",
		"ghost_store",
		"--unlock-passphrase-env",
		"XOPS_TEST_MULTI_PASS",
	}, strings.NewReader(""), &out3, &err3); code == 0 || !strings.Contains(err3.String(), "ghost_store is not configured") {
		t.Fatalf("未知 --unlock-store 必须报错: code=%d stderr=%q", code, err3.String())
	}

	// 4. key_file --unlock-store -> KeyCmdMCPUnlockStoreNotPassphrase.
	var out4, err4 bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang",
		"en",
		"mcp",
		"--transport",
		"stdio",
		"--unlock-store",
		"kf_store",
		"--unlock-passphrase-env",
		"XOPS_TEST_MULTI_PASS",
	}, strings.NewReader(""), &out4, &err4); code == 0 || !strings.Contains(err4.String(), "does not use passphrase unlock mode") {
		t.Fatalf("key_file --unlock-store 必须报错: code=%d stderr=%q", code, err4.String())
	}

	// 5. Uninitialized passphrase --unlock-store -> ports.ErrNotFound.
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	uErr := unlockMCPStartupVaults(ctx, rt, cli.MCPStartRequest{
		Overrides:           mcpcmd.LaunchOptions{Transport: algebraic.Some(mcpcmd.TransportStdio)},
		UnlockStores:        []string{"uninit_pass"},
		UnlockPassphraseEnv: "XOPS_TEST_MULTI_PASS",
	}, nil)
	_ = rt.Close(ctx)
	if !errors.Is(uErr, ports.ErrNotFound) {
		t.Fatalf("未初始化 --unlock-store 期望 ports.ErrNotFound，实际=%v", uErr)
	}

	// 6. Zero locked passphrase stores with explicit --unlock-passphrase-env -> KeyCmdMCPUnlockNoPassphraseStores.
	writeConfigYAML(t, xopsHome, `version: 2
vault:
  default_store: kf_store
  stores:
    kf_store:
      kind: offline_aead
      path: vault_kf
      unlock: key_file
      key_file: ~/keys/kf.key
`)
	var out6, err6 bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang",
		"en",
		"mcp",
		"--transport",
		"stdio",
		"--unlock-passphrase-env",
		"XOPS_TEST_MULTI_PASS",
	}, strings.NewReader(""), &out6, &err6); code == 0 || !strings.Contains(err6.String(), "no locked passphrase offline vault stores") {
		t.Fatalf("无锁定口令库却显式传 env 必须报错: code=%d stderr=%q", code, err6.String())
	}
}

func testMCPUnlockHeadlessWarnLocked(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()
	vaultDir, _ := xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", "WarnPass!2026", map[string]string{"k": "v"})
	writeConfigYAML(t, xopsHome, `version: 2
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault
      unlock: passphrase
`)

	const initReq = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"warn-e2e","version":"1.0"}}}`
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "xops-mcp: warning: passphrase vault store(s) [offline] remain locked"},
		{"zh", "xops-mcp: 警告：passphrase 离线凭据库 [offline] 仍处于锁定状态"},
	} {
		var outBuf, errBuf bytes.Buffer
		code := runProcessWithContext(ctx, []string{"--lang", tc.lang, "mcp", "--transport", "stdio"}, strings.NewReader(initReq+"\n"), &outBuf, &errBuf)
		if code != 0 {
			t.Fatalf("无解锁标志启动(%s)不应阻塞或失败: code=%d stdout=%q stderr=%q", tc.lang, code, outBuf.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), tc.want) {
			t.Fatalf("无解锁标志启动(%s) stderr 缺少告警 %q: got=%q", tc.lang, tc.want, errBuf.String())
		}
		if !strings.Contains(outBuf.String(), `"protocolVersion"`) {
			t.Fatalf("无解锁标志启动(%s) stdout 应正常返回 initialize: %q", tc.lang, outBuf.String())
		}
		// Verify catalog localizer parity for DisplayKeys.
		cat, cErr := i18n.LoadCatalog()
		if cErr != nil {
			t.Fatalf("LoadCatalog: %v", cErr)
		}
		loc := domi18n.LocaleEn
		if tc.lang == "zh" {
			loc = domi18n.LocaleZh
		}
		rendered := cat.For(loc).T(i18n.KeyCmdMCPUnlockWarnLocked, i18n.BoundStr("stores", "offline"))
		if !strings.Contains(errBuf.String(), rendered) {
			t.Fatalf("stderr 告警与本地化目录渲染不一致(%s): want=%q got=%q", tc.lang, rendered, errBuf.String())
		}
	}
	assertNoVaultAgentSock(t, xopsHome)
	assertZeroRemainingLocks(t, xopsHome)
}
