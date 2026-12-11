//go:build e2e

package main_test

import (
	"bufio"
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func shortE2EMuxSocketPath(t *testing.T, name string) string {
	t.Helper()
	parent := os.TempDir()
	if runtime.GOOS != "windows" && len(parent) >= 40 {
		parent = "/tmp"
	}
	dir, err := os.MkdirTemp(parent, "xm-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func reserveFreeLoopbackAddr(t *testing.T) string {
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

func TestE2E_CompiledBinarySCPAndSFTP(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-full'")
	clientSigner, keyPEM := generateE2EEd25519Key(t)
	srv := startFullE2ESSHServer(t, clientSigner.PublicKey())
	defer srv.Close()

	iso := newIsolatedOwnerOnlyEnv(t)
	keyPath := writeRootFile(t, iso.sshDir, "id_sftp", keyPEM)
	portStr := srv.portString(t)

	stdout, stderr, code, err := runCompiledXops(
		binPath, iso.env, strings.NewReader("hello-sftp-v2"),
		"sftp", "write", "-p", portStr, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new",
		"--create-parents", "127.0.0.1", "/srv/hello.txt",
	)
	if err != nil || code != 0 {
		t.Fatalf("sftp write 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(
		binPath, iso.env, nil,
		"sftp", "read", "-p", portStr, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"127.0.0.1", "/srv/hello.txt",
	)
	if err != nil || code != 0 || stdout != "hello-sftp-v2" {
		t.Fatalf("sftp read 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	shellIn := strings.NewReader("pwd\nls /srv\ncat /srv/hello.txt\nlpwd\nlls\nexit\n")
	stdout, stderr, code, err = runCompiledXops(
		binPath, iso.env, shellIn,
		"sftp", "-p", portStr, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"127.0.0.1",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "hello.txt") || !strings.Contains(stdout, "hello-sftp-v2") {
		t.Fatalf("交互式 sftp shell 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	xferDir := filepath.Join(filepath.FromSlash(iso.homeDir.String()), "xfer")
	if err := os.MkdirAll(xferDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(xfer): %v", err)
	}
	srcLocal := filepath.Join(xferDir, "up.txt")
	if err := os.WriteFile(srcLocal, []byte("scp-e2e-payload-9876"), 0o600); err != nil {
		t.Fatalf("WriteFile(up.txt): %v", err)
	}
	stdout, stderr, code, err = runCompiledXops(
		binPath, iso.env, nil,
		"scp", "-P", portStr, "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"--symlink-policy", "follow_operator_source",
		srcLocal, "deploy@127.0.0.1:/srv/up.txt",
	)
	if err != nil || code != 0 {
		t.Fatalf("scp 上传失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(
		binPath, iso.env, nil,
		"scp", "-P", portStr, "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"--local-root", xferDir,
		"deploy@127.0.0.1:/srv/up.txt", "down.txt",
	)
	if err != nil || code != 0 {
		t.Fatalf("scp 下载失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	gotDL, err := os.ReadFile(filepath.Join(xferDir, "down.txt"))
	if err != nil || string(gotDL) != "scp-e2e-payload-9876" {
		t.Fatalf("scp 下载内容失配: got=%q err=%v", string(gotDL), err)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

func TestE2E_CompiledBinaryTunnelLocalForward(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-full'")
	clientSigner, keyPEM := generateE2EEd25519Key(t)
	srv := startFullE2ESSHServer(t, clientSigner.PublicKey())
	defer srv.Close()

	iso := newIsolatedOwnerOnlyEnv(t)
	keyPath := writeRootFile(t, iso.sshDir, "id_tun", keyPEM)
	portStr := srv.portString(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath,
		"tunnel", "--json", "-p", portStr, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new",
		"-L", "127.0.0.1:0:10.99.0.1:8080", "127.0.0.1",
	)
	cmd.Env = iso.env
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start tunnel: %v", err)
	}

	line, err := bufio.NewReader(stdoutPipe).ReadBytes('\n')
	if err != nil {
		terminateChildOnEarlyFailure(cmd, cancel)
		_ = cmd.Wait()
		t.Fatalf("读取 tunnel 就绪 JSON 失败: %v stderr=%q", err, stderrBuf.String())
	}
	var ready struct {
		OK       bool `json:"ok"`
		Forwards []struct {
			BindAddr string `json:"bind_addr"`
		} `json:"forwards"`
	}
	if err := jsonv2.Unmarshal(line, &ready); err != nil || !ready.OK || len(ready.Forwards) != 1 || ready.Forwards[0].BindAddr == "" {
		terminateChildOnEarlyFailure(cmd, cancel)
		_ = cmd.Wait()
		t.Fatalf("tunnel 就绪 JSON 异常: raw=%q err=%v", string(line), err)
	}

	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", ready.Forwards[0].BindAddr)
	if err != nil {
		terminateChildOnEarlyFailure(cmd, cancel)
		_ = cmd.Wait()
		t.Fatalf("拨号本地隧道端口失败: %v", err)
	}
	_, _ = io.WriteString(conn, "ping-tunnel\n")
	reply, rErr := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if rErr != nil || reply != "fwd[10.99.0.1:8080]:ping-tunnel\n" {
		terminateChildOnEarlyFailure(cmd, cancel)
		_ = cmd.Wait()
		t.Fatalf("隧道回显失配: reply=%q err=%v stderr=%q", reply, rErr, stderrBuf.String())
	}
	stopChildAndVerifyShutdown(t, binPath, iso.env, iso.xopsHome, cmd, cancel, "tunnel", stderrBuf.String)
}

func TestE2E_CompiledBinaryMuxDaemonReuseAndFinitePersist(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-full'")
	clientSigner, keyPEM := generateE2EEd25519Key(t)
	srv := startFullE2ESSHServer(t, clientSigner.PublicKey())
	defer srv.Close()

	iso := newIsolatedOwnerOnlyEnv(t)
	keyPath := writeRootFile(t, iso.sshDir, "id_mux", keyPEM)
	portStr := srv.portString(t)
	sockPath := shortE2EMuxSocketPath(t, "cm.sock")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	daemonCmd := exec.CommandContext(ctx, binPath,
		"mux", "daemon", "-p", portStr, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new",
		"-o", "ControlPersist=30s", "-S", sockPath, "127.0.0.1",
	)
	daemonCmd.Env = iso.env
	outPipe, err := daemonCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var daemonErr bytes.Buffer
	daemonCmd.Stderr = &daemonErr
	if err := daemonCmd.Start(); err != nil {
		t.Fatalf("Start mux daemon: %v", err)
	}
	banner, err := bufio.NewReader(outPipe).ReadString('\n')
	if err != nil || !strings.Contains(banner, "mux daemon ready (master)") {
		terminateChildOnEarlyFailure(daemonCmd, cancel)
		_ = daemonCmd.Wait()
		t.Fatalf("mux daemon 未输出就绪横幅: banner=%q err=%v stderr=%q", banner, err, daemonErr.String())
	}

	stdout, stderr, code, err := runCompiledXops(
		binPath, iso.env, nil,
		"mux", "check", "-p", portStr, "-l", "deploy", "-S", sockPath, "127.0.0.1",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "master running") {
		terminateChildOnEarlyFailure(daemonCmd, cancel)
		_ = daemonCmd.Wait()
		t.Fatalf("mux check 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	dialsBefore := srv.dialCount.Load()
	stdout, stderr, code, err = runCompiledXops(
		binPath, iso.env, nil,
		"ssh", "-p", portStr, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "ControlMaster=auto", "-o", "ControlPath="+sockPath,
		"127.0.0.1", "via-mux-daemon",
	)
	if err != nil || code != 0 || stdout != "exec:via-mux-daemon\n" {
		terminateChildOnEarlyFailure(daemonCmd, cancel)
		_ = daemonCmd.Wait()
		t.Fatalf("mux 复用 ssh 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if srv.dialCount.Load() != dialsBefore {
		terminateChildOnEarlyFailure(daemonCmd, cancel)
		_ = daemonCmd.Wait()
		t.Fatalf("mux 复用期间不应触发新 SSH 拨号: before=%d after=%d", dialsBefore, srv.dialCount.Load())
	}

	stdout, stderr, code, err = runCompiledXops(
		binPath, iso.env, nil,
		"mux", "exit", "-p", portStr, "-l", "deploy", "-S", sockPath, "127.0.0.1",
	)
	if err != nil || code != 0 {
		terminateChildOnEarlyFailure(daemonCmd, cancel)
		_ = daemonCmd.Wait()
		t.Fatalf("mux exit 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if err := daemonCmd.Wait(); err != nil {
		t.Fatalf("mux daemon 收到 -O exit 后期望退出码 0，实际=%v stderr=%q", err, daemonErr.String())
	}

	idleSock := shortE2EMuxSocketPath(t, "cm-idle.sock")
	idleCtx, idleCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer idleCancel()
	idleCmd := exec.CommandContext(idleCtx, binPath,
		"mux", "daemon", "-p", portStr, "-l", "deploy", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "ControlPersist=1s", "-S", idleSock, "127.0.0.1",
	)
	idleCmd.Env = iso.env
	var idleOut, idleErr bytes.Buffer
	idleCmd.Stdout = &idleOut
	idleCmd.Stderr = &idleErr
	if err := idleCmd.Run(); err != nil {
		t.Fatalf("有限 ControlPersist=1s 守护进程空闲回收应退出码 0，实际=%v stdout=%q stderr=%q", err, idleOut.String(), idleErr.String())
	}
	if !strings.Contains(idleOut.String(), "persist=1s") {
		t.Fatalf("有限 ControlPersist 守护进程输出应包含 persist=1s，实际=%q", idleOut.String())
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

func TestE2E_CompiledBinaryMCPStdioAndHTTP(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-full'")
	iso := newIsolatedOwnerOnlyEnv(t)

	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1.0"}}}` + "\n"
	assertMCPStdioLoopback(t, binPath, iso.env, initReq)
	assertNoRemainingLocks(t, iso.xopsHome)
	assertMCPHTTPLoopback(t, binPath, iso.env, iso.xopsHome, initReq)
}

func assertMCPStdioLoopback(t *testing.T, binPath string, env []string, initReq string) {
	t.Helper()
	listReq := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n"
	assertMCPStdioDefaultCore(t, binPath, env, initReq, listReq)
	assertMCPStdioToolsAll(t, binPath, env, initReq, listReq)
	assertMCPStdioToolsSubset(t, binPath, env, initReq, listReq)
	if _, _, badCode, _ := runCompiledXops(binPath, env, strings.NewReader(""), "mcp", "--transport", "stdio", "--tools", "bogus"); badCode == 0 {
		t.Fatal("mcp --tools bogus 必须非零退出")
	}
}

func assertMCPStdioDefaultCore(t *testing.T, binPath string, env []string, initReq, listReq string) {
	t.Helper()
	callGUIReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gui","arguments":{"action":"list_sessions"}}}` + "\n"
	stdout, stderr, code, err := runCompiledXops(
		binPath, env, strings.NewReader(initReq+listReq+callGUIReq),
		"mcp", "--transport", "stdio",
	)
	if err != nil || code != 0 {
		t.Fatalf("mcp stdio 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if !strings.Contains(stderr, "xops-mcp: ready transport=stdio") {
		t.Fatalf("mcp stdio stderr 应输出就绪摘要，实际=%q", stderr)
	}
	byID := indexE2EResponsesByID(t, stdout, 3)
	if !strings.Contains(byID[1], `"protocolVersion"`) {
		t.Fatalf("mcp stdio initialize 响应失配: %q", byID[1])
	}
	wantCore := []string{"nodes", "terminal_exec", "terminal_session", "file", "transfer", "tunnel"}
	if got := parseE2EToolListNames(t, byID[2]); !slices.Equal(got, wantCore) {
		t.Fatalf("默认 xops mcp tools/list 期望 6 核心工具（不含 gui），实际=%v line=%q", got, byID[2])
	}
	if !strings.Contains(byID[3], `-32602`) || !strings.Contains(byID[3], `tool \"gui\" is disabled`) {
		t.Fatalf("默认 xops mcp 调用禁用工具 gui 应失败关闭 (-32602)，实际=%q", byID[3])
	}
}

func assertMCPStdioToolsAll(t *testing.T, binPath string, env []string, initReq, listReq string) {
	t.Helper()
	stdoutAll, stderrAll, codeAll, errAll := runCompiledXops(
		binPath, env, strings.NewReader(initReq+listReq),
		"mcp", "--transport", "stdio", "--tools", "all",
	)
	if errAll != nil || codeAll != 0 {
		t.Fatalf("mcp --tools all 失败: code=%d err=%v stdout=%q stderr=%q", codeAll, errAll, stdoutAll, stderrAll)
	}
	byID := indexE2EResponsesByID(t, stdoutAll, 2)
	wantAll := []string{"nodes", "terminal_exec", "terminal_session", "file", "transfer", "tunnel", "gui"}
	if !slices.Equal(parseE2EToolListNames(t, byID[2]), wantAll) {
		t.Fatalf("mcp --tools all tools/list 期望 7 工具，实际 stdout=%q", stdoutAll)
	}
}

func assertMCPStdioToolsSubset(t *testing.T, binPath string, env []string, initReq, listReq string) {
	t.Helper()
	callTunnelReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tunnel","arguments":{"action":"list"}}}` + "\n"
	stdoutSub, stderrSub, codeSub, errSub := runCompiledXops(
		binPath, env, strings.NewReader(initReq+listReq+callTunnelReq),
		"mcp", "--transport", "stdio", "--tools", "nodes,terminal_exec,file",
	)
	if errSub != nil || codeSub != 0 {
		t.Fatalf("mcp --tools subset 失败: code=%d err=%v stdout=%q stderr=%q", codeSub, errSub, stdoutSub, stderrSub)
	}
	byID := indexE2EResponsesByID(t, stdoutSub, 3)
	wantSub := []string{"nodes", "terminal_exec", "file"}
	if !slices.Equal(parseE2EToolListNames(t, byID[2]), wantSub) {
		t.Fatalf("mcp --tools subset tools/list 期望 3 工具，实际 stdout=%q", stdoutSub)
	}
	if !strings.Contains(byID[3], `-32602`) || !strings.Contains(byID[3], `tool \"tunnel\" is disabled`) {
		t.Fatalf("mcp --tools subset 调用禁用工具 tunnel 应失败关闭 (-32602)，实际=%q", byID[3])
	}
}

func indexE2EResponsesByID(t *testing.T, stdout string, wantCount int) map[int]string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != wantCount {
		t.Fatalf("mcp stdio JSON-RPC 响应行数失配: got=%d want=%d stdout=%q", len(lines), wantCount, stdout)
	}
	out := make(map[int]string, len(lines))
	for _, line := range lines {
		var env struct {
			ID int `json:"id"`
		}
		if err := jsonv2.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("Unmarshal JSON-RPC id 失败: %v line=%q", err, line)
		}
		out[env.ID] = line
	}
	return out
}

func parseE2EToolListNames(t *testing.T, line string) []string {
	t.Helper()
	var resp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := jsonv2.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("Unmarshal tools/list line 失败: %v line=%q", err, line)
	}
	names := make([]string, 0, len(resp.Result.Tools))
	for _, tool := range resp.Result.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func assertMCPHTTPLoopback(t *testing.T, binPath string, env []string, xopsHome pathalg.LocalDir, initReq string) {
	t.Helper()
	listenAddr := reserveFreeLoopbackAddr(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	httpCmd := exec.CommandContext(ctx, binPath, "mcp", "--transport", "http", "--listen", listenAddr)
	httpCmd.Env = env
	errPipe, err := httpCmd.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe: %v", err)
	}
	if err := httpCmd.Start(); err != nil {
		t.Fatalf("Start mcp http: %v", err)
	}

	readyLine, err := bufio.NewReader(errPipe).ReadString('\n')
	if err != nil || !strings.Contains(readyLine, "xops-mcp: ready transport=http") {
		terminateChildOnEarlyFailure(httpCmd, cancel)
		_ = httpCmd.Wait()
		t.Fatalf("mcp http 未就绪: line=%q err=%v", readyLine, err)
	}

	statusCode, respBody, reqErr := postMCPHTTPWithRetry(ctx, "http://"+listenAddr+"/mcp", initReq)
	if reqErr != nil || statusCode != http.StatusOK || !strings.Contains(string(respBody), `"protocolVersion"`) {
		terminateChildOnEarlyFailure(httpCmd, cancel)
		_ = httpCmd.Wait()
		t.Fatalf("mcp http POST /mcp 失败: status=%d body=%q reqErr=%v", statusCode, string(respBody), reqErr)
	}
	stopChildAndVerifyShutdown(t, binPath, env, xopsHome, httpCmd, cancel, "mcp http", func() string { return readyLine })
}

func postMCPHTTPWithRetry(ctx context.Context, url, payload string) (int, []byte, error) {
	var respBody []byte
	var statusCode int
	err := conc.RunWait(ctx, func(wCtx context.Context, _ *conc.Nursery) error {
		client := &http.Client{Timeout: 3 * time.Second}
		defer client.CloseIdleConnections()
		for range 50 {
			code, body, doErr := doSingleMCPHTTPPost(wCtx, client, url, payload)
			if doErr == nil {
				statusCode, respBody = code, body
				return nil
			}
			if waitErr := waitShortBackoff(wCtx, 20*time.Millisecond); waitErr != nil {
				return waitErr
			}
		}
		return io.ErrUnexpectedEOF
	})
	return statusCode, respBody, err
}

func doSingleMCPHTTPPost(ctx context.Context, client *http.Client, url, payload string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, rErr := io.ReadAll(resp.Body)
	return resp.StatusCode, body, rErr
}

func waitShortBackoff(ctx context.Context, d time.Duration) error {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C:
		return nil
	}
}

func TestE2E_CompiledBinaryHostsConfigImportAndAuditQuery(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-full'")
	iso := newIsolatedOwnerOnlyEnv(t)

	assertConfigImportE2E(t, binPath, iso.homeDir.String(), iso.env)
	assertHostsCRUDE2E(t, binPath, iso.env)
	assertAuditQueryE2E(t, binPath, iso.env)
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertConfigImportE2E(t *testing.T, binPath, homeDir string, env []string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, "config", "formats", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"csv"`) || !strings.Contains(stdout, `"openssh"`) {
		t.Fatalf("config formats 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	csvFile := filepath.Join(filepath.FromSlash(homeDir), "hosts.csv")
	if err := os.WriteFile(csvFile, []byte("alias,address,port,user\nweb-csv,10.10.0.1,2222,ops\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(hosts.csv): %v", err)
	}
	stdout, stderr, code, err = runCompiledXops(
		binPath, env, nil,
		"config", "import", "--format", "csv", "--file", csvFile, "--symlink-policy", "follow_operator_source", "--json",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, `"ok":true`) {
		t.Fatalf("config import csv 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	sshCfgFile := filepath.Join(filepath.FromSlash(homeDir), "import_ssh.cfg")
	if err := os.WriteFile(sshCfgFile, []byte("Host app-ssh\n  HostName 10.10.0.2\n  Port 22\n  User deploy\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(import_ssh.cfg): %v", err)
	}
	stdout, stderr, code, err = runCompiledXops(
		binPath, env, nil,
		"config", "import", "--format", "openssh", "--file", sshCfgFile, "--symlink-policy", "follow_operator_source", "--json",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, `"ok":true`) {
		t.Fatalf("config import openssh 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertHostsCRUDE2E(t *testing.T, binPath string, env []string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(
		binPath, env, nil,
		"hosts", "host", "add", "--id", "h-manual", "--address", "10.20.0.5:22", "--json",
	)
	if err != nil || code != 0 {
		t.Fatalf("hosts host add 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, "hosts", "list", "--kind", "all", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, "web-csv") || !strings.Contains(stdout, "app-ssh") || !strings.Contains(stdout, "h-manual") {
		t.Fatalf("hosts list 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, "hosts", "host", "delete", "h-manual", "--json")
	if err != nil || code != 0 {
		t.Fatalf("hosts host delete 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertAuditQueryE2E(t *testing.T, binPath string, env []string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, "audit", "list", "--json")
	if err != nil || code != 0 {
		t.Fatalf("audit list 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	var auditRes struct {
		TotalMatched int `json:"total_matched"`
		Entries      []struct {
			Phase   string `json:"phase"`
			Outcome string `json:"outcome"`
		} `json:"entries"`
	}
	if err := jsonv2.Unmarshal([]byte(stdout), &auditRes); err != nil || auditRes.TotalMatched < 2 || len(auditRes.Entries) < 2 {
		t.Fatalf("audit list 返回记录数不足: stdout=%q err=%v", stdout, err)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, "audit", "tail", "--limit", "2", "--json")
	if err != nil || code != 0 {
		t.Fatalf("audit tail 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, "audit", "reconcile", "--json")
	if err != nil || code != 0 {
		t.Fatalf("audit reconcile 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}
