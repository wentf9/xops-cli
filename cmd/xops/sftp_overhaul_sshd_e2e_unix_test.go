//go:build unix && e2e

package main_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/security"
)

const sftpOverhaulPromptEnter = "\x1b[?2004h"

func prepareOverhaulDirs(t *testing.T, iso isolatedTestEnv, remName, locName string) (remoteDir, localDir string) {
	t.Helper()
	homeNative := filepath.FromSlash(iso.homeDir.String())
	remRaw := filepath.Join(homeNative, remName)
	locRaw := filepath.Join(homeNative, locName)
	for _, d := range []string{remRaw, locRaw} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}
	var err error
	if remoteDir, err = filepath.EvalSymlinks(remRaw); err != nil {
		t.Fatalf("EvalSymlinks(%s): %v", remRaw, err)
	}
	if localDir, err = filepath.EvalSymlinks(locRaw); err != nil {
		t.Fatalf("EvalSymlinks(%s): %v", locRaw, err)
	}
	return remoteDir, localDir
}

func mustWriteFileTree(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for rel, body := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", full, err)
		}
		if err := os.WriteFile(full, body, 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", full, err)
		}
	}
}

func assertFileBody(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("文件 %s 内容失配: gotLen=%d wantLen=%d", path, len(got), len(want))
	}
}

func assertNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("期望路径 %s 已删除/不存在，实际 err=%v", path, err)
	}
}

func TestSFTPOverhaul_SSHDCoreSessionRecursiveDualProgressAndExecCD(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.7.0-m3'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{"k": "v"})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	remoteWork, localWork := prepareOverhaulDirs(t, iso, "m3rem1", "m3loc1")
	payloadA := bytes.Repeat([]byte("A"), 16*1024)
	payloadB := bytes.Repeat([]byte("B"), 16*1024)
	payloadC := bytes.Repeat([]byte("C"), 16*1024)
	noteBody := bytes.Repeat([]byte("N"), 2*1024)
	mustWriteFileTree(t, localWork, map[string][]byte{
		"pkgdir/a.bin":     payloadA,
		"pkgdir/b.bin":     payloadB,
		"pkgdir/sub/c.bin": payloadC,
		"local_note.txt":   noteBody,
	})
	fixedMod := time.Date(2025, time.May, 15, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(localWork, "local_note.txt"), fixedMod, fixedMod); err != nil {
		t.Fatalf("Chtimes(local_note.txt): %v", err)
	}
	dlTarget := filepath.Join(localWork, "dl_target")
	if err := os.MkdirAll(dlTarget, 0o700); err != nil {
		t.Fatalf("MkdirAll(dl_target): %v", err)
	}

	steps := [][2]string{
		{sftpOverhaulPromptEnter, "lcd " + localWork + "\n"},
		{sftpOverhaulPromptEnter, "cd " + remoteWork + "\n"},
		{sftpOverhaulPromptEnter, "put pkgdir\n"},
		{sftpOverhaulPromptEnter, "cd pkgdir\n"},
		{sftpOverhaulPromptEnter, "exec pwd\n"},
		{sftpOverhaulPromptEnter, "cd ..\n"},
		{sftpOverhaulPromptEnter, "cp pkgdir pkgcopy\n"},
		{sftpOverhaulPromptEnter, "ls pkgdir/a.bin\n"},
		{sftpOverhaulPromptEnter, "ll -h pkgdir\n"},
		{sftpOverhaulPromptEnter, "lls local_note.txt\n"},
		{sftpOverhaulPromptEnter, "lll -h local_note.txt\n"},
		{sftpOverhaulPromptEnter, "get pkgcopy dl_target\n"},
		{sftpOverhaulPromptEnter, "exit\n"},
	}
	out, code := runScriptedPTY(t, tools.python3Bin, iso.env, steps, []string{
		binPath, "sftp", "--no-history", "node-a",
	})
	if code != 0 {
		t.Fatalf("M3 核心常驻会话 PTY 失败: code=%d out=%q", code, out)
	}
	assertCoreSessionPTYOutput(t, out, filepath.ToSlash(filepath.Join(remoteWork, "pkgdir")))
	assertCoreSessionTreesOnDisk(t, remoteWork, dlTarget, payloadA, payloadB, payloadC)
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertCoreSessionPTYOutput(t *testing.T, out, wantExecDir string) {
	t.Helper()
	plain := security.StripTerminalEscapes(out, security.TerminalStripOptions{PreserveNewlines: true})
	for _, want := range []string{
		"Total ",
		"File: ",
		wantExecDir,
		"pkgdir/a.bin",
		"16.0 KiB",
		"2.0 KiB",
		"May 15",
		"local_note.txt",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("核心会话 PTY 输出缺少 %q: out=%q", want, out)
		}
	}
	if strings.Contains(plain, "not a directory") {
		t.Fatalf("单文件 ls/lls 不应触发 not a directory 错误: out=%q", out)
	}
	if strings.Contains(plain, "  -  local_note.txt") {
		t.Fatalf("lll 应展示真实 ModTime 而非占位符 '-': out=%q", out)
	}
}

func assertCoreSessionTreesOnDisk(t *testing.T, remoteWork, dlTarget string, a, b, c []byte) {
	t.Helper()
	for _, base := range []string{
		filepath.Join(remoteWork, "pkgdir"),
		filepath.Join(remoteWork, "pkgcopy"),
		filepath.Join(dlTarget, "pkgcopy"),
	} {
		assertFileBody(t, filepath.Join(base, "a.bin"), a)
		assertFileBody(t, filepath.Join(base, "b.bin"), b)
		assertFileBody(t, filepath.Join(base, "sub", "c.bin"), c)
	}
}

func TestSFTPOverhaul_SSHDMultiLevelGlobEscapeAndRmConfirm(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.7.0-m3'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{"k": "v"})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	remoteWork, localWork := prepareOverhaulDirs(t, iso, "m3rem2", "m3loc2")
	mustWriteFileTree(t, remoteWork, map[string][]byte{
		"d1/one.txt":               []byte("one-data"),
		"d1/skip.log":              []byte("skip-1"),
		"d2/two.txt":               []byte("two-data"),
		"d2/skip.log":              []byte("skip-2"),
		"only_one/inside.dat":      []byte("single-cd"),
		"sub_alpha/keep.dat":       []byte("alpha"),
		"sub_beta/keep.dat":        []byte("beta"),
		"lit*star.txt":             []byte("literal-star-body"),
		"lit_other.txt":            []byte("other-body"),
		"rm_force_dir/nested/f1":   []byte("force-del"),
		"rm_confirm_dir/nested/f2": []byte("confirm-del"),
	})
	globOut := filepath.Join(localWork, "glob_out")
	escOut := filepath.Join(localWork, "esc_out")
	for _, d := range []string{globOut, escOut} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}

	steps := [][2]string{
		{sftpOverhaulPromptEnter, "lcd " + localWork + "\n"},
		{sftpOverhaulPromptEnter, "cd " + remoteWork + "\n"},
		{sftpOverhaulPromptEnter, "ls */*.txt\n"},
		{sftpOverhaulPromptEnter, "get */*.txt glob_out\n"},
		{sftpOverhaulPromptEnter, "cd only_*\n"},
		{sftpOverhaulPromptEnter, "cd ..\n"},
		{sftpOverhaulPromptEnter, "cd sub_*\n"},
		{sftpOverhaulPromptEnter, `ls lit\*star.txt` + "\n"},
		{sftpOverhaulPromptEnter, `get lit\*star.txt esc_out/got_star.txt` + "\n"},
		{sftpOverhaulPromptEnter, "rm rm_confirm_dir\n"},
		{sftpOverhaulPromptEnter, "rm -r -f rm_force_dir\n"},
		{sftpOverhaulPromptEnter, "rm -r rm_confirm_dir\n"},
		{"[y/N]: ", "n\n"},
		{sftpOverhaulPromptEnter, "ls rm_confirm_dir/nested/f2\n"},
		{sftpOverhaulPromptEnter, "rm -r rm_confirm_dir\n"},
		{"[y/N]: ", "y\n"},
		{sftpOverhaulPromptEnter, "exit\n"},
	}
	out, code := runScriptedPTY(t, tools.python3Bin, iso.env, steps, []string{
		binPath, "sftp", "--no-history", "node-a",
	})
	if code != 0 {
		t.Fatalf("M3 多级 Glob/转义/rm 确认 PTY 失败: code=%d out=%q", code, out)
	}
	assertGlobEscapeAndRmOutcome(t, out, remoteWork, globOut, escOut)
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertGlobEscapeAndRmOutcome(t *testing.T, out, remoteWork, globOut, escOut string) {
	t.Helper()
	plain := security.StripTerminalEscapes(out, security.TerminalStripOptions{PreserveNewlines: true})
	wantOnlyPrompt := "sftp:" + filepath.ToSlash(filepath.Join(remoteWork, "only_one")) + "> "
	for _, want := range []string{
		"d1/one.txt",
		"d2/two.txt",
		wantOnlyPrompt,
		"matched 2 paths; cd/lcd requires a single match",
		"lit*star.txt",
		"use 'rm -r' or 'rmdir'",
		"rm_confirm_dir/nested/f2",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("Glob/rm PTY 输出缺少 %q: out=%q", want, out)
		}
	}
	assertFileBody(t, filepath.Join(globOut, "one.txt"), []byte("one-data"))
	assertFileBody(t, filepath.Join(globOut, "two.txt"), []byte("two-data"))
	assertNotExist(t, filepath.Join(globOut, "skip.log"))
	assertFileBody(t, filepath.Join(escOut, "got_star.txt"), []byte("literal-star-body"))
	assertNotExist(t, filepath.Join(escOut, "lit_other.txt"))
	if strings.Contains(plain, "lit_other.txt") {
		t.Fatalf("\\* 字面量转义不应展开匹配 lit_other.txt: out=%q", out)
	}
	assertNotExist(t, filepath.Join(remoteWork, "rm_force_dir"))
	assertNotExist(t, filepath.Join(remoteWork, "rm_confirm_dir"))
}

func TestSFTPOverhaul_SSHDSudoSessionAndExecCD(t *testing.T) {
	defer goleak.VerifyNone(t)
	sftpServer := lookupHostSFTPServer()
	if sftpServer == "" {
		t.Skip("本机未检测到真实 sftp-server 二进制，跳过 --sudo 常驻 SFTP E2E")
	}
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	installFakeSudo(t, sb.fakeBinDir, paritySudoPass)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.7.0-m3'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{
		"sudo_pw": paritySudoPass,
	})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	remoteWork, localWork := prepareOverhaulDirs(t, iso, "m3srem", "m3sloc")
	elevSub := filepath.Join(remoteWork, "elev_sub")
	mustWriteFileTree(t, elevSub, map[string][]byte{"probe.txt": []byte("elev-probe")})
	mustWriteFileTree(t, localWork, map[string][]byte{"sudo_pkg/item.txt": []byte("sudo-payload")})

	steps := [][2]string{
		{sftpOverhaulPromptEnter, "lcd " + localWork + "\n"},
		{sftpOverhaulPromptEnter, "cd " + elevSub + "\n"},
		{sftpOverhaulPromptEnter, `exec sh -c 'printf "SUDO_CD=%s SUDO_USER=%s\n" "$(pwd)" "$XOPS_FAKE_SUDO_USER"'` + "\n"},
		{sftpOverhaulPromptEnter, "put sudo_pkg\n"},
		{sftpOverhaulPromptEnter, "ls sudo_pkg/item.txt\n"},
		{sftpOverhaulPromptEnter, "rm -r -f sudo_pkg\n"},
		{sftpOverhaulPromptEnter, "exit\n"},
	}
	out, code := runScriptedPTY(t, tools.python3Bin, iso.env, steps, []string{
		binPath, "sftp", "--no-history", "--sudo", "--password-ref", "off_priv/sudo_pw",
		"--sftp-server", sftpServer, "node-a",
	})
	if code != 0 {
		t.Fatalf("M3 --sudo 常驻 SFTP PTY 失败: code=%d out=%q", code, out)
	}
	wantLine := "SUDO_CD=" + filepath.ToSlash(elevSub) + " SUDO_USER=root"
	if !strings.Contains(out, wantLine) || !strings.Contains(out, "sudo_pkg/item.txt") {
		t.Fatalf("M3 --sudo 输出失配（期望 %q 与 sudo_pkg/item.txt）: out=%q", wantLine, out)
	}
	if strings.Contains(out, "MOTD-STDOUT-NOISE") {
		t.Fatalf("M3 --sudo 定界帧握手应屏蔽前置 MOTD 噪音: out=%q", out)
	}
	assertNotExist(t, filepath.Join(elevSub, "sudo_pkg"))
	assertNoRemainingLocks(t, iso.xopsHome)
}
