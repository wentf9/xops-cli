package main_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

// seedCrossKeyFileVault 在跨平台隔离目录内初始化 key_file 离线凭据库并写入初始凭据。
func seedCrossKeyFileVault(t *testing.T, iso isolatedTestEnv, dirName, storeName, keyFileName string, items map[string]string) string {
	t.Helper()
	ctx := context.Background()
	rootFS := osfs.NewScopedRootFS()
	keyBytes := make([]byte, offline.KeyFileBytes)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	keyPath := writeRootFile(t, iso.xopsHome, keyFileName, keyBytes)
	keyDest, err := pathalg.ParseLocalRootedDest(keyFileName)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	vDir, err := iso.xopsHome.JoinComponent(dirName)
	if err != nil {
		t.Fatalf("JoinComponent(%s): %v", dirName, err)
	}
	if err := rootFS.EnsureRoot(vDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(%s): %v", dirName, err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:   rootFS,
		RootDir:    vDir,
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{storeName},
		UnlockMode: offline.UnlockModeKeyFile,
		KeyFile:    offline.KeyFileSpec{RootDir: iso.xopsHome, FileName: keyDest},
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	defer func() { _ = v.Lock(context.Background()) }()
	if err := v.InitWithKeyFile(ctx); err != nil {
		t.Fatalf("InitWithKeyFile: %v", err)
	}
	for name, val := range items {
		ref, rErr := secret.NewRef(storeName, name)
		if rErr != nil {
			t.Fatalf("secret.NewRef: %v", rErr)
		}
		if pErr := secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
			return v.PutAndVerify(ctx, ref, box)
		}); pErr != nil {
			t.Fatalf("PutAndVerify(%s): %v", name, pErr)
		}
	}
	return keyPath
}

// buildInteractiveCrossEngine 构造绑定真实编译 xops --kdf-helper、可交互流与 YAML 配置同步器的全平台 Engine 实例。
func buildInteractiveCrossEngine(
	t *testing.T,
	iso isolatedTestEnv,
	binPath, storeName, vaultDirName string,
	unlockMode offline.UnlockMode,
	keyFileName string,
	streamInput string,
) (*engine.Engine, func()) {
	t.Helper()
	scopedFS := osfs.NewScopedRootFS()
	entropy := sys.NewCryptoEntropy()
	clk := sys.NewSystemClock()
	proc := sys.NewSystemProcess()

	kdfSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        binPath,
		Args:           []string{"--kdf-helper"},
		MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec(--kdf-helper): %v", err)
	}
	vDir, err := iso.xopsHome.JoinComponent(vaultDirName)
	if err != nil {
		t.Fatalf("JoinComponent(%s): %v", vaultDirName, err)
	}
	vSpec := offline.Spec{
		ScopedFS:   scopedFS,
		RootDir:    vDir,
		Entropy:    entropy,
		Clock:      clk,
		StoreNames: []string{storeName},
		UnlockMode: unlockMode,
		KDFProcess: proc,
		KDFSpec:    kdfSpec,
	}
	if unlockMode == offline.UnlockModeKeyFile {
		kd, kErr := pathalg.ParseLocalRootedDest(keyFileName)
		if kErr != nil {
			t.Fatalf("ParseLocalRootedDest(%s): %v", keyFileName, kErr)
		}
		vSpec.KeyFile = offline.KeyFileSpec{RootDir: iso.xopsHome, FileName: kd}
	}
	ov, err := offline.NewVault(vSpec)
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	router, err := vault.NewRouterVault(vault.RouterSpec{
		DefaultStoreName: storeName,
		Stores:           map[string]ports.SecretVault{storeName: ov},
	})
	if err != nil {
		t.Fatalf("NewRouterVault: %v", err)
	}
	ctrlRouter, err := vault.NewControlRouter(vault.ControlRouterSpec{
		Controls: map[string]ports.VaultControlPort{storeName: ov},
	})
	if err != nil {
		t.Fatalf("NewControlRouter: %v", err)
	}
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: scopedFS, RootDir: iso.xopsHome})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	procID, err := ports.NewProcessInstanceIDFrom(entropy)
	if err != nil {
		t.Fatalf("NewProcessInstanceIDFrom: %v", err)
	}
	auditSink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: scopedFS, RootDir: iso.xopsHome, ProcessID: procID})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	reconciler, err := audit.NewFileReconciler(audit.ReconcilerSpec{ScopedFS: scopedFS, RootDir: iso.xopsHome})
	if err != nil {
		_ = auditSink.Close()
		t.Fatalf("NewFileReconciler: %v", err)
	}
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In: strings.NewReader(streamInput), Out: io.Discard, Interactive: true,
	})
	if err != nil {
		_ = auditSink.Close()
		t.Fatalf("NewStreamInteraction: %v", err)
	}
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	runDir, _ := iso.xopsHome.JoinComponent("run")
	eng, err := engine.New(engine.Config{
		Profile:                 engine.PolicyProfileDirectOperator,
		Guardrail:               engine.GuardrailConfig{ApprovalThreshold: security.RiskDangerous},
		Clock:                   clk,
		Entropy:                 entropy,
		AuditSink:               auditSink,
		Reconciler:              reconciler,
		ScopedFS:                scopedFS,
		OperatorReadFS:          osfs.NewOperatorReadFS(),
		HomeDir:                 algebraic.Some(iso.homeDir),
		Env:                     sys.NewSystemEnv(),
		Process:                 proc,
		Interaction:             ui,
		Vault:                   router,
		VaultControl:            ov,
		VaultControlRouter:      ctrlRouter,
		VaultUnlockConfigSyncer: invStore,
		DefaultVaultStore:       storeName,
		DoctorConfigDir:         algebraic.Some(iso.xopsHome),
		DoctorConfigFile:        algebraic.Some(cfgDest),
		DoctorRunDir:            algebraic.Some(runDir),
		DoctorVaultDirs:         []engine.VaultDirSpec{{StoreName: storeName, Dir: vDir}},
		InventoryStore:          invStore,
		KnownStores:             []string{storeName},
	})
	if err != nil {
		_ = router.Close()
		_ = auditSink.Close()
		t.Fatalf("engine.New: %v", err)
	}
	cleanup := func() {
		_ = eng.Close(context.Background())
		_ = router.Close()
		_ = auditSink.Close()
	}
	return eng, cleanup
}

// mcpStdioSession 封装编译后 `xops mcp --transport stdio` 长驻子进程的单步 JSON-RPC 往返驱动。
type mcpStdioSession struct {
	t      *testing.T
	cmd    *exec.Cmd
	cancel context.CancelFunc
	stdin  io.WriteCloser
	reader *bufio.Reader
	stderr *bytes.Buffer
	nextID int
}

func startMCPStdioSession(t *testing.T, binPath string, env []string, extraArgs ...string) *mcpStdioSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	args := append([]string{"mcp", "--transport", "stdio"}, extraArgs...)
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Env = env
	inPipe, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatalf("StdinPipe: %v", err)
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("StdoutPipe: %v", err)
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("Start mcp stdio: %v", err)
	}
	s := &mcpStdioSession{
		t: t, cmd: cmd, cancel: cancel, stdin: inPipe,
		reader: bufio.NewReader(outPipe), stderr: &errBuf,
	}
	t.Cleanup(s.Close)
	return s
}

func (s *mcpStdioSession) Close() {
	if s.stdin != nil {
		_ = s.stdin.Close()
		s.stdin = nil
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Wait()
		s.cmd = nil
	}
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
}

func (s *mcpStdioSession) callRPC(method string, params any) map[string]any {
	s.t.Helper()
	s.nextID++
	req := map[string]any{"jsonrpc": "2.0", "id": s.nextID, "method": method, "params": params}
	raw, err := jsonv2.Marshal(req)
	if err != nil {
		s.t.Fatalf("Marshal RPC: %v", err)
	}
	if _, err := s.stdin.Write(append(raw, '\n')); err != nil {
		s.t.Fatalf("Write RPC(%s): %v stderr=%q", method, err, s.stderr.String())
	}
	line, err := s.reader.ReadBytes('\n')
	if err != nil {
		s.t.Fatalf("Read RPC(%s): %v stderr=%q", method, err, s.stderr.String())
	}
	var resp map[string]any
	if err := jsonv2.Unmarshal(line, &resp); err != nil {
		s.t.Fatalf("Unmarshal RPC(%s): %v raw=%q", method, err, string(line))
	}
	if resp["error"] != nil {
		s.t.Fatalf("RPC(%s) 返回错误: %v", method, resp["error"])
	}
	return resp
}

func (s *mcpStdioSession) callTool(name string, arguments map[string]any) map[string]any {
	s.t.Helper()
	resp := s.callRPC("tools/call", map[string]any{"name": name, "arguments": arguments})
	resMap, ok := resp["result"].(map[string]any)
	if !ok {
		s.t.Fatalf("tools/call(%s) 缺少 result: %+v", name, resp)
	}
	if isErr, _ := resMap["isError"].(bool); isErr {
		s.t.Fatalf("tools/call(%s) 返回 isError=true: %+v", name, resMap)
	}
	content, _ := resMap["content"].([]any)
	if len(content) == 0 {
		s.t.Fatalf("tools/call(%s) 空 content: %+v", name, resMap)
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	var out map[string]any
	if err := jsonv2.Unmarshal([]byte(text), &out); err != nil {
		s.t.Fatalf("Unmarshal tool(%s) text: %v raw=%q", name, err, text)
	}
	return out
}

// buildProbeAndBigExecHandler 返回支持 ProbeShell 两阶段协议与 S10 大输出折叠的跨平台回环 SSH exec 处理函数。
func buildProbeAndBigExecHandler() func(string) string {
	bigOut := strings.Repeat("mcp-line-0123456789abcdef\n", 100)
	return func(cmd string) string {
		switch {
		case strings.Contains(cmd, "__XOPS_DIALECT_POSIX__"):
			return "__XOPS_DIALECT_POSIX__:Linux:/bin/bash\n"
		case strings.Contains(cmd, "__XOPS_INTERP__"):
			return "__XOPS_INTERP__:bash\n__XOPS_INTERP__:sh\n__XOPS_INTERP_END__\n"
		case strings.Contains(cmd, "EMIT_BIG_OUTPUT"):
			return bigOut
		default:
			return fmt.Sprintf("exec:%s\n", cmd)
		}
	}
}

func assertMCPTerminalExecSpill(t *testing.T, sess *mcpStdioSession, artifactRoot string) {
	t.Helper()
	// 1. local_artifact 折叠落盘。
	loc := sess.callTool("terminal_exec", map[string]any{
		"action": "exec", "target": "mcp-node", "command": "EMIT_BIG_OUTPUT",
		"max_inline_bytes": 1024, "spill_mode": "local_artifact",
	})
	artPath, _ := loc["artifact_path"].(string)
	if loc["folded"] != true || loc["spill_mode"] != "local_artifact" || artPath == "" {
		t.Fatalf("S10 local_artifact 响应失配: %+v", loc)
	}
	if raw, err := os.ReadFile(filepath.Join(artifactRoot, artPath)); err != nil || len(raw) < 2000 {
		t.Fatalf("S10 local_artifact 文件未落盘或内容不足: len=%d err=%v", len(raw), err)
	}
	// 2. remote_cache 同租约远端落盘并经 file.read 回读验证完整落盘无 spill_error。
	rem := sess.callTool("terminal_exec", map[string]any{
		"action": "exec", "target": "mcp-node", "command": "EMIT_BIG_OUTPUT",
		"max_inline_bytes": 1024, "spill_mode": "remote_cache",
	})
	remPath, _ := rem["artifact_path"].(string)
	spillErr, _ := rem["spill_error"].(string)
	if rem["folded"] != true || rem["spill_mode"] != "remote_cache" || spillErr != "" || !strings.Contains(remPath, "/.cache/xops-mcp/exec-") {
		t.Fatalf("S10 remote_cache 响应失配: %+v", rem)
	}
	rdRem := sess.callTool("file", map[string]any{"action": "read", "target": "mcp-node", "path": remPath})
	if content, _ := rdRem["content"].(string); len(content) < 2000 {
		t.Fatalf("S10 remote_cache 远端回读内容不足: len=%d resp=%+v", len(content), rdRem)
	}
}

func assertMCPFileEnhancements(t *testing.T, sess *mcpStdioSession) {
	t.Helper()
	_ = sess.callTool("file", map[string]any{
		"action": "write", "target": "mcp-node", "path": "/tree/sub/lines.txt",
		"content": "L1\nL2\nL3\nL4\n", "create_parents": true,
	})
	rd := sess.callTool("file", map[string]any{
		"action": "read", "target": "mcp-node", "path": "/tree/sub/lines.txt",
		"start_line": 2, "end_line": 3, "line_numbers": true,
	})
	if rd["content"] != "2: L2\n3: L3" || rd["truncated"] != true {
		t.Fatalf("S10 file read 行号切片失配: %+v", rd)
	}
	st := sess.callTool("file", map[string]any{
		"action": "stat", "target": "mcp-node", "path": "/tree",
		"tree_depth": 2, "max_entries": 50,
	})
	rawTree, _ := jsonv2.Marshal(st)
	if !strings.Contains(string(rawTree), "lines.txt") {
		t.Fatalf("S10 file stat tree_depth:2 未返回嵌套文件: %s", string(rawTree))
	}
	_ = sess.callTool("file", map[string]any{
		"action": "write", "target": "mcp-node", "path": "/tree/cfg.json",
		"content": "{\n    \"enabled\": true\n}\n",
	})
	pt := sess.callTool("file", map[string]any{
		"action": "patch", "target": "mcp-node", "path": "/tree/cfg.json",
		"edits": []map[string]any{{
			"old_text": "\"enabled\": true", "new_text": "\"enabled\": broken_json", "fuzzy_indent": true,
		}},
	})
	if warn, _ := pt["lint_warning"].(string); warn == "" {
		t.Fatalf("S10 file patch(.json) 期望返回非空 lint_warning: %+v", pt)
	}
}

func assertMCPTransferSandboxRecursive(t *testing.T, sess *mcpStdioSession, transferRoot string) {
	t.Helper()
	srcSub := filepath.Join(transferRoot, "pkg", "nested")
	if err := os.MkdirAll(srcSub, 0o700); err != nil {
		t.Fatalf("MkdirAll(pkg/nested): %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcSub, "a.txt"), []byte("mcp-rec-payload"), 0o600); err != nil {
		t.Fatalf("WriteFile(a.txt): %v", err)
	}
	up := sess.callTool("transfer", map[string]any{
		"action": "upload", "target": "mcp-node", "local_path": "pkg",
		"remote_path": "/mcp_up", "recursive": true,
	})
	if up["files_uploaded"] != float64(1) {
		t.Fatalf("S10 transfer upload(recursive) 失配: %+v", up)
	}
	dl := sess.callTool("transfer", map[string]any{
		"action": "download", "target": "mcp-node", "remote_path": "/mcp_up",
		"local_dest": "pkg_dl", "recursive": true,
	})
	if dl["files_downloaded"] != float64(1) {
		t.Fatalf("S10 transfer download(recursive) 失配: %+v", dl)
	}
	got, err := os.ReadFile(filepath.Join(transferRoot, "pkg_dl", "nested", "a.txt"))
	if err != nil || string(got) != "mcp-rec-payload" {
		t.Fatalf("S10 递归下载文件失配: got=%q err=%v", string(got), err)
	}
}

func assertMCPTunnelIdempotencyAndTTL(t *testing.T, sess *mcpStdioSession) {
	t.Helper()
	fwdArgs := map[string]any{
		"action": "start_forward", "target": "mcp-node", "direction": "local",
		"bind_kind": "tcp", "bind_addr": "127.0.0.1:0",
		"target_kind": "tcp", "target_addr": "10.88.0.1:8080",
		"request_id": "s10-idem-fwd-1", "ttl_seconds": 1,
	}
	f1 := sess.callTool("tunnel", fwdArgs)
	f2 := sess.callTool("tunnel", fwdArgs)
	tok1, _ := f1["handle_token"].(string)
	tok2, _ := f2["handle_token"].(string)
	if tok1 == "" || tok1 != tok2 {
		t.Fatalf("S10 tunnel request_id 幂等失配: tok1=%q tok2=%q", tok1, tok2)
	}
	list1 := sess.callTool("tunnel", map[string]any{"action": "list"})
	raw1, _ := jsonv2.Marshal(list1)
	if !strings.Contains(string(raw1), tok1) {
		t.Fatalf("S10 tunnel list 应包含活跃隧道 %s: %s", tok1, string(raw1))
	}
	// 等待 1s TTL 自动回收（显式轮询 tunnel list，零盲等）。
	deadline := time.Now().Add(8 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		listCur := sess.callTool("tunnel", map[string]any{"action": "list"})
		rawCur, _ := jsonv2.Marshal(listCur)
		if !strings.Contains(string(rawCur), tok1) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("S10 tunnel ttl_seconds=1 超时未自动回收: %s", string(rawCur))
		}
		<-ticker.C
	}
}

func assertMustNotExist(t *testing.T, label, p string) {
	t.Helper()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("%s 应不存在 (%s): err=%v", label, p, err)
	}
}

func assertVaultClonePruneRestore(t *testing.T, binPath string, iso isolatedTestEnv, vaultDiskDir, staleDir, orphanFile string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "creds", "inspect", "--store", "s8_store", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"stale_reencrypt_dirs":1`) || !strings.Contains(stdout, `"orphan_temp_files":1`) {
		t.Fatalf("S8 崩溃残余 inspect 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	backupDir := filepath.Join(t.TempDir(), "s8-backup")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "creds", "clone", "--store", "s8_store", "--dest", backupDir, "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"copied_items":1`) {
		t.Fatalf("S8 clone 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertMustNotExist(t, "S8 clone 残余目录", filepath.Join(backupDir, ".reencrypt-deadbeef"))
	assertMustNotExist(t, "S8 clone 孤儿文件", filepath.Join(backupDir, ".xops-tmp-cafe01"))
	if ents, dErr := os.ReadDir(filepath.Join(backupDir, "items-gen-1")); dErr != nil || len(ents) != 1 || strings.HasSuffix(ents[0].Name(), ".lock") {
		t.Fatalf("S8 clone items-gen-1 应仅含密文条目且无 .lock: ents=%v err=%v", ents, dErr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "creds", "prune", "--store", "s8_store", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"removed_reencrypt_dirs":1`) || !strings.Contains(stdout, `"removed_temp_files":1`) {
		t.Fatalf("S8 prune 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertMustNotExist(t, "S8 prune 残余目录", staleDir)
	assertMustNotExist(t, "S8 prune 孤儿文件", orphanFile)
	if _, lockErr := os.Stat(filepath.Join(vaultDiskDir, "vault.meta.json.lock")); lockErr != nil {
		t.Fatalf("S8 prune 必须保留活跃旁路锁 vault.meta.json.lock: %v", lockErr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "creds", "restore", "--store", "s8_store", "--src", backupDir, "--force", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"restored_items":1`) {
		t.Fatalf("S8 restore 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}
