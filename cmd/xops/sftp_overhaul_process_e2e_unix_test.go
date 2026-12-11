//go:build unix && e2e

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestSFTPOverhaul_CLIDefaultFlagsPassthrough(t *testing.T) {
	defer goleak.VerifyNone(t)
	sb := startInProcRealSSHD(t)
	defer sb.Close()
	homeDir, _ := setupInProcSFTPConfig(t, sb, sb.port)

	remoteWork := filepath.Join(homeDir, "rem_flags")
	localWork := filepath.Join(homeDir, "loc_flags")
	for _, d := range []string{
		remoteWork,
		localWork,
		filepath.Join(localWork, "chunkdir"),
		filepath.Join(remoteWork, "rm_default_dir", "sub"),
		filepath.Join(remoteWork, "rm_guard_dir"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}
	remoteExisting := filepath.Join(remoteWork, "existing.txt")
	if err := os.WriteFile(remoteExisting, []byte("old-remote-body"), 0o600); err != nil {
		t.Fatalf("WriteFile(remote existing): %v", err)
	}
	if err := os.WriteFile(filepath.Join(remoteWork, "rm_default_dir", "sub", "leaf.txt"), []byte("del-me"), 0o600); err != nil {
		t.Fatalf("WriteFile(leaf): %v", err)
	}
	if err := os.WriteFile(filepath.Join(remoteWork, "rm_guard_dir", "keep.txt"), []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("WriteFile(keep): %v", err)
	}

	localExisting := filepath.Join(localWork, "existing.txt")
	wantBody := []byte("new-overwritten-body-via-cli-force")
	if err := os.WriteFile(localExisting, wantBody, 0o600); err != nil {
		t.Fatalf("WriteFile(local existing): %v", err)
	}
	wantMod := time.Date(2024, time.June, 15, 12, 30, 0, 0, time.UTC)
	seedSingleFileWithModeAndTime(t, filepath.Join(localWork, "script.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755, wantMod)
	seedSingleFileWithModeAndTime(t, filepath.Join(localWork, "secret.key"), []byte("super-secret-material"), 0o600, wantMod)
	chunkPayload := bytes.Repeat([]byte("Z"), 96*1024)
	for _, name := range []string{"c1.bin", "c2.bin", "c3.bin"} {
		seedSingleFileWithModeAndTime(t, filepath.Join(localWork, "chunkdir", name), chunkPayload, 0o640, wantMod)
	}

	script := strings.Join([]string{
		"lcd " + localWork,
		"cd " + remoteWork,
		"put existing.txt",
		"put script.sh",
		"put -p secret.key",
		"put chunkdir",
		"rm -r rm_default_dir",
		"exit",
	}, "\n") + "\n"
	var outBuf, errBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code := runProcessWithContext(ctx, []string{
		"sftp", "--no-history", "--no-progress",
		"-f", "--concurrency", "4", "--chunk-size", "65536", "--preserve", "--resume",
		"node-a",
	}, strings.NewReader(script), &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("CLI 默认参数透传运行失败: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	assertCLIFlagsEffectOnDisk(t, remoteWork, remoteExisting, wantBody, wantMod, chunkPayload)
	assertNoClobberAndRecursivePassthrough(t, ctx, localWork, remoteWork, remoteExisting, wantBody)
	assertBatchWithoutForceRejects(t, ctx, localWork, remoteWork)
}

func assertNoClobberAndRecursivePassthrough(t *testing.T, ctx context.Context, localWork, remoteWork, remoteExisting string, wantBody []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(localWork, "fresh.txt"), []byte("fresh-via-n-r"), 0o600); err != nil {
		t.Fatalf("WriteFile(fresh.txt): %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	script := "lcd " + localWork + "\ncd " + remoteWork + "\nput existing.txt fresh.txt .\nexit\n"
	code := runProcessWithContext(ctx, []string{"sftp", "--no-history", "--no-progress", "-n", "-r", "node-a"},
		strings.NewReader(script), &outBuf, &errBuf)
	if code != 0 || !strings.Contains(outBuf.String(), "already exists") {
		t.Fatalf("-n -r 透传多文件跳过失败: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	if got, err := os.ReadFile(remoteExisting); err != nil || !bytes.Equal(got, wantBody) {
		t.Fatalf("-n 透传不应覆盖 existing.txt: got=%q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(remoteWork, "fresh.txt")); err != nil || string(got) != "fresh-via-n-r" {
		t.Fatalf("-n -r 透传应继续上传 fresh.txt: got=%q err=%v", string(got), err)
	}
}

func seedSingleFileWithModeAndTime(t *testing.T, path string, body []byte, mode os.FileMode, mod time.Time) {
	t.Helper()
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod(%s): %v", path, err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatalf("Chtimes(%s): %v", path, err)
	}
}

func assertCLIFlagsEffectOnDisk(t *testing.T, remoteWork, remoteExisting string, wantBody []byte, wantMod time.Time, chunkPayload []byte) {
	t.Helper()
	got, err := os.ReadFile(remoteExisting)
	if err != nil || !bytes.Equal(got, wantBody) {
		t.Fatalf("覆写 existing.txt 失配: got=%q err=%v", string(got), err)
	}
	assertFilePermAndModTime(t, filepath.Join(remoteWork, "script.sh"), 0o755, wantMod)
	assertFilePermAndModTime(t, filepath.Join(remoteWork, "secret.key"), 0o600, wantMod)
	for _, name := range []string{"c1.bin", "c2.bin", "c3.bin"} {
		dst := filepath.Join(remoteWork, "chunkdir", name)
		b, rErr := os.ReadFile(dst)
		if rErr != nil || !bytes.Equal(b, chunkPayload) {
			t.Fatalf("并发分块上传 chunkdir/%s 失配: len=%d err=%v", name, len(b), rErr)
		}
		assertFilePermAndModTime(t, dst, 0o640, wantMod)
	}
	if _, err := os.Stat(filepath.Join(remoteWork, "rm_default_dir")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("-f 透传下 rm -r 应递归删除 rm_default_dir，实际 err=%v", err)
	}
}

func assertFilePermAndModTime(t *testing.T, dst string, wantPerm os.FileMode, wantMod time.Time) {
	t.Helper()
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("Stat(%s): %v", dst, err)
	}
	if info.Mode().Perm() != wantPerm {
		t.Fatalf("权限未保留 (%s): got=%o want=%o", dst, info.Mode().Perm(), wantPerm)
	}
	if !info.ModTime().UTC().Truncate(time.Second).Equal(wantMod) {
		t.Fatalf("修改时间未保留 (%s): got=%v want=%v", dst, info.ModTime().UTC(), wantMod)
	}
}

func assertBatchWithoutForceRejects(t *testing.T, ctx context.Context, localWork, remoteWork string) {
	t.Helper()
	var out1, err1 bytes.Buffer
	code1 := runProcessWithContext(ctx, []string{"sftp", "--no-history", "--no-progress", "node-a"},
		strings.NewReader("lcd "+localWork+"\ncd "+remoteWork+"\nput existing.txt\nexit\n"), &out1, &err1)
	if code1 == 0 || !strings.Contains(err1.String(), "use -f to overwrite") {
		t.Fatalf("无 -f 批处理覆写必须失败关闭: code=%d stderr=%q", code1, err1.String())
	}
	var out2, err2 bytes.Buffer
	code2 := runProcessWithContext(ctx, []string{"sftp", "--no-history", "--no-progress", "node-a"},
		strings.NewReader("cd "+remoteWork+"\nrm -r rm_guard_dir\nexit\n"), &out2, &err2)
	if code2 == 0 || !strings.Contains(err2.String(), "refusing to remove") {
		t.Fatalf("无 -f 批处理 rm -r 必须失败关闭: code=%d stderr=%q", code2, err2.String())
	}
	if _, err := os.Stat(filepath.Join(remoteWork, "rm_guard_dir", "keep.txt")); err != nil {
		t.Fatalf("无 -f 拒绝后 rm_guard_dir 必须保持完整: %v", err)
	}
}

func TestSFTPOverhaul_RealPTYIdleDisconnectExitsPromptly(t *testing.T) {
	defer goleak.VerifyNone(t)
	sb := startInProcRealSSHD(t)
	defer sb.Close()
	proxy := startDropCapableTCPProxy(t, sb.addr)
	defer proxy.Close()
	_, xopsHome := setupInProcSFTPConfig(t, sb, proxy.port)
	cfgPath := filepath.Join(xopsHome, "config.yaml")
	beforeCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile(config before): %v", err)
	}

	master, slave := openRealUnixPTYPair(t, 100, 30)

	collector := newPipeCollector()
	var stderrBuf lockedSyncBuffer
	runCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var dropAtNano atomic.Int64
	var exitCode int
	nErr := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error { collector.drain(master); return nil }); err != nil {
			return err
		}
		if err := n.Go(func(context.Context) error {
			collector.waitPromptRound(t, "sftp:", 1, 8*time.Second)
			dropAtNano.Store(time.Now().UnixNano())
			proxy.DropAll()
			sb.Close()
			return nil
		}); err != nil {
			return err
		}
		defer func() { _ = slave.Close() }()
		exitCode = runProcessWithContext(runCtx, []string{"sftp", "--no-history", "--remember", "node-a"}, slave, slave, &stderrBuf)
		return nil
	})
	if nErr != nil {
		t.Fatalf("conc.RunScoped: %v", nErr)
	}
	droppedAt := dropAtNano.Load()
	if droppedAt == 0 {
		t.Fatalf("尚未进入提示符空闲态进程即退出: code=%d stdout=%q stderr=%q", exitCode, collector.String(), stderrBuf.String())
	}
	elapsed := time.Since(time.Unix(0, droppedAt))
	if runCtx.Err() != nil {
		t.Fatalf("真实断连后 sftpshell 未在超时前唤醒退出: ctxErr=%v stdout=%q stderr=%q", runCtx.Err(), collector.String(), stderrBuf.String())
	}
	if elapsed > 3*time.Second {
		t.Fatalf("真实断连唤醒耗时过长（疑似阻塞）: elapsed=%v stderr=%q", elapsed, stderrBuf.String())
	}
	if exitCode != clikit.ExitSSHError {
		t.Fatalf("真实断连退出码期望 ExitSSHError(%d)，实际=%d stderr=%q stdout=%q", clikit.ExitSSHError, exitCode, stderrBuf.String(), collector.String())
	}
	if cnt := strings.Count(stderrBuf.String(), "remote SFTP session disconnected"); cnt != 1 {
		t.Fatalf("stderr 应精准报告 1 次远端 SFTP 断连原因（无重复刷屏），实际 count=%d stderr=%q", cnt, stderrBuf.String())
	}
	afterCfg, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(beforeCfg, afterCfg) {
		t.Fatalf("断连退出绝不可触发 --remember 修改配置: err=%v", err)
	}
}
