//go:build unix

package main_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

// TestParity_SSHDSFTPShellPTYAndHistory 验证 S5：`xops sftp` 交互式 Shell 在真实 PTY 与本地 sshd 下的
// `sftp:<cwd>> ` 提示符、glob/cp/ll/lmkdir/lrm -r/!/exec 门控命令、`~/.xops_sftp_history` 0600 持久化与 `--no-history`。
func TestParity_SSHDSFTPShellPTYAndHistory(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{"k": "v"})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	// 在短路径隔离目录下准备远端/本地工作目录并解析软链接，规避 macOS /tmp->/private/tmp 与长路径触发 120 列 PTY 折行。
	remoteWorkRaw := filepath.Join(filepath.FromSlash(iso.homeDir.String()), "s5rem")
	if err := os.MkdirAll(remoteWorkRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll(s5rem): %v", err)
	}
	remoteWork, err := filepath.EvalSymlinks(remoteWorkRaw)
	if err != nil {
		t.Fatalf("EvalSymlinks(s5rem): %v", err)
	}
	for name, body := range map[string]string{"alpha.txt": "alpha-body", "beta.txt": "beta-body"} {
		if err := os.WriteFile(filepath.Join(remoteWork, name), []byte(body), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", name, err)
		}
	}

	localRootRaw := filepath.Join(filepath.FromSlash(iso.homeDir.String()), "s5local")
	if err := os.MkdirAll(localRootRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll(s5local): %v", err)
	}
	localRoot, err := filepath.EvalSymlinks(localRootRaw)
	if err != nil {
		t.Fatalf("EvalSymlinks(s5local): %v", err)
	}
	subDir := filepath.Join(localRoot, "lrm_tree", "nested")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(lrm_tree): %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "leaf.txt"), []byte("leaf"), 0o600); err != nil {
		t.Fatalf("WriteFile(leaf.txt): %v", err)
	}

	promptAfterCD := "sftp:" + filepath.ToSlash(remoteWork) + "> "
	const promptEnter = "\x1b[?2004h"
	steps := [][2]string{
		{promptEnter, "lcd " + localRoot + "\n"},
		{promptEnter, "cd " + remoteWork + "\n"},
		{promptAfterCD, "glob *.txt\n"},
		{promptEnter, "cp alpha.txt gamma.txt\n"},
		{promptEnter, "ll\n"},
		{promptEnter, "lmkdir created_dir\n"},
		{promptEnter, "lrm -r lrm_tree\n"},
		{promptEnter, "! echo S5_LOCAL_BANG_OK\n"},
		{promptEnter, "exec echo S5_REMOTE_EXEC_OK\n"},
		{promptEnter, "exit\n"},
	}
	out, code := runScriptedPTY(t, tools.python3Bin, iso.env, steps, []string{
		binPath, "sftp", "-F", "none", "node-a",
	})
	if code != 0 {
		t.Fatalf("S5 sftpshell PTY 失败: code=%d out=%q", code, out)
	}
	for _, want := range []string{
		promptAfterCD,
		"alpha.txt",
		"beta.txt",
		"gamma.txt",
		"S5_LOCAL_BANG_OK",
		"S5_REMOTE_EXEC_OK",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("S5 输出缺少期望片段 %q: out=%q", want, out)
		}
	}
	assertSFTPShellLocalAndRemoteState(t, remoteWork, localRoot, filepath.FromSlash(iso.homeDir.String()))

	// 验证 --no-history 在全新隔离 HOME 中不写入 ~/.xops_sftp_history。
	isoNoHist := newShortIsolatedEnv(t)
	kh2 := sb.writeKnownHostLine(t, isoNoHist)
	kp2 := seedParityKeyFileVault(t, isoNoHist, "vault_priv", "off_priv", "priv.key", map[string]string{"k": "v"})
	writeParityTwoNodeConfig(t, isoNoHist, sb, kh2, kp2)
	outNH, codeNH := runScriptedPTY(t, tools.python3Bin, isoNoHist.env, [][2]string{
		{"> ", "pwd\n"},
		{"> ", "exit\n"},
	}, []string{
		binPath, "sftp", "-F", "none", "--no-history", "node-a",
	})
	if codeNH != 0 {
		t.Fatalf("S5 --no-history 失败: code=%d out=%q", codeNH, outNH)
	}
	noHistPath := filepath.Join(filepath.FromSlash(isoNoHist.homeDir.String()), ".xops_sftp_history")
	if _, err := os.Stat(noHistPath); !os.IsNotExist(err) {
		t.Fatalf("S5 --no-history 不应落盘 ~/.xops_sftp_history: err=%v", err)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
	assertNoRemainingLocks(t, isoNoHist.xopsHome)
}

func assertSFTPShellLocalAndRemoteState(t *testing.T, remoteDir, localRoot, homeDir string) {
	t.Helper()
	if got, err := os.ReadFile(filepath.Join(remoteDir, "gamma.txt")); err != nil || string(got) != "alpha-body" {
		t.Fatalf("S5 cp 远端文件失配: got=%q err=%v", string(got), err)
	}
	if info, err := os.Stat(filepath.Join(localRoot, "created_dir")); err != nil || !info.IsDir() {
		t.Fatalf("S5 lmkdir 目录未创建: info=%v err=%v", info, err)
	}
	if _, err := os.Stat(filepath.Join(localRoot, "lrm_tree")); !os.IsNotExist(err) {
		t.Fatalf("S5 lrm -r 应已删除 lrm_tree: err=%v", err)
	}
	histPath := filepath.Join(homeDir, ".xops_sftp_history")
	info, err := os.Stat(histPath)
	if err != nil {
		t.Fatalf("S5 期望生成 ~/.xops_sftp_history: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("S5 ~/.xops_sftp_history 权限必须仅所有者可访问 (0600)，实际=%o", info.Mode().Perm())
	}
	histRaw, err := os.ReadFile(histPath)
	if err != nil || !strings.Contains(string(histRaw), "glob *.txt") {
		t.Fatalf("S5 历史文件内容失配: raw=%q err=%v", string(histRaw), err)
	}
}

// installFakeDocker 在沙箱 fakebin 目录写入模拟 `docker ps --no-trunc` 的测试脚本（含合法行与注入过滤行）。
func installFakeDocker(t *testing.T, fakeBinDir string) {
	t.Helper()
	script := `#!/bin/sh
if [ "$1" = "ps" ]; then
  printf '0123456789abcdef0123456789abcdef\tapp-web-1\tnginx:1.27\tUp 2 hours\n'
  printf 'fedcba9876543210fedcba9876543210\tworker-queue\tredis:7-alpine\tUp 10 minutes\n'
  printf 'deadbeef\tbad;rm -rf /\tbusybox\tUp 1 minute\n'
  exit 0
fi
exit 1
`
	if err := os.WriteFile(filepath.Join(fakeBinDir, "docker"), []byte(script), 0o700); err != nil {
		t.Fatalf("写入 fake docker 失败: %v", err)
	}
}

// TestParity_SSHDDockerContainersAndTUISmoke 验证 S6：
//  1. 真实 sshd + 沙箱 fake docker 驱动 Engine.ListDockerContainers（解析合法容器并过滤注入行）；
//  2. 编译后 `xops tui --no-alt-screen` 真实 PTY 冒烟（资产列表渲染 -> 大写 L 切换中文 -> q 优雅退出）。
func TestParity_SSHDDockerContainersAndTUISmoke(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	installFakeDocker(t, sb.fakeBinDir)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{"k": "v"})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	// 1. 真实 Engine.ListDockerContainers 经本地 sshd 执行 docker ps --no-trunc。
	assertRealSSHDDockerPS(t, iso, knownHosts)

	// 2. 编译二进制 xops tui --no-alt-screen 真实 PTY 冒烟（L 语言热切 + q 优雅退出）。
	tuiOut, tuiCode := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"node-a", "L"},
		{"主机", "q"},
	}, []string{
		binPath, "tui", "-F", "none", "--no-alt-screen",
	})
	if tuiCode != 0 {
		t.Fatalf("S6 xops tui --no-alt-screen PTY 冒烟失败: code=%d out=%q", tuiCode, tuiOut)
	}
	if !strings.Contains(tuiOut, "node-a") || !strings.Contains(tuiOut, "主机") {
		t.Fatalf("S6 TUI 未完成英文节点渲染与 L 键切换中文验证: out=%q", tuiOut)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertRealSSHDDockerPS(t *testing.T, iso isolatedTestEnv, knownHosts string) {
	t.Helper()
	ctx := context.Background()
	scopedFS := osfs.NewScopedRootFS()
	entropy := sys.NewCryptoEntropy()
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  iso.xopsHome,
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	procID, err := ports.NewProcessInstanceIDFrom(entropy)
	if err != nil {
		t.Fatalf("NewProcessInstanceIDFrom: %v", err)
	}
	auditSink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:  scopedFS,
		RootDir:   iso.xopsHome,
		ProcessID: procID,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	defer func() { _ = auditSink.Close() }()

	khList, err := option.ParseKnownHostsList([]string{filepath.ToSlash(knownHosts)})
	if err != nil {
		t.Fatalf("ParseKnownHostsList: %v", err)
	}
	eng, err := engine.New(engine.Config{
		Profile:        engine.PolicyProfileDirectOperator,
		Guardrail:      engine.GuardrailConfig{ApprovalThreshold: security.RiskDangerous},
		Clock:          sys.NewSystemClock(),
		Entropy:        entropy,
		AuditSink:      auditSink,
		ScopedFS:       scopedFS,
		OperatorReadFS: osfs.NewOperatorReadFS(),
		HomeDir:        algebraic.Some(iso.homeDir),
		Env:            sys.NewSystemEnv(),
		InventoryStore: invStore,
		GlobalOptions: option.UnsetOptionLayer().
			WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
			WithUserKnownHostsFiles(khList).
			WithIdentitiesOnly(true),
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	res, err := eng.ListDockerContainers(ctx, engine.ListDockerContainersRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{TargetSpec: "node-a"},
		},
	})
	if err != nil || !res.IsValid() {
		t.Fatalf("S6 ListDockerContainers 失败: res=%+v err=%v", res, err)
	}
	containers := res.Containers()
	if len(containers) != 2 || containers[0].Name != "app-web-1" || containers[1].Name != "worker-queue" {
		t.Fatalf("S6 ListDockerContainers 解析结果失配: containers=%+v", containers)
	}
	if res.FilteredCount() != 1 {
		t.Fatalf("S6 非法注入容器行应被过滤 (FilteredCount=1)，实际=%d", res.FilteredCount())
	}
}
