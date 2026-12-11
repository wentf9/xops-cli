//go:build unix && e2e

package main_test

import (
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestParity_SSHDSudoInteractivePTY(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	installFakeSudo(t, sb.fakeBinDir, paritySudoPass)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{
		"sudo_pw": paritySudoPass,
	})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	out, code := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"XOPS_PRIV_READY>", "echo S1_REF_ELEV=$XOPS_FAKE_SUDO_USER; exit\n"},
	}, []string{
		binPath, "ssh", "--sudo", "--password-ref", "off_priv/sudo_pw", "node-a",
	})
	if code != 0 || !strings.Contains(out, "S1_REF_ELEV=root") {
		t.Fatalf("S1 ssh --sudo --password-ref 失败: code=%d out=%q", code, out)
	}
	if strings.Contains(out, "MOTD-STDOUT-NOISE") {
		t.Fatalf("S1 readyToken 握手应过滤前置 MOTD 噪音，实际泄漏: %q", out)
	}

	outPrompt, codePrompt := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{":", paritySudoPass + "\n"},
		{"XOPS_PRIV_READY>", "echo S1_PROMPT_ELEV=$XOPS_FAKE_SUDO_USER; exit\n"},
	}, []string{
		binPath, "ssh", "--sudo", "--privilege-user", "ops", "--prompt-password", "node-a",
	})
	if codePrompt != 0 || !strings.Contains(outPrompt, "S1_PROMPT_ELEV=ops") {
		t.Fatalf("S1 ssh --sudo --prompt-password 失败: code=%d out=%q", codePrompt, outPrompt)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

func TestParity_SSHDSudoSFTPAndSCP(t *testing.T) {
	defer goleak.VerifyNone(t)
	sftpServer := lookupHostSFTPServer()
	if sftpServer == "" {
		t.Skip("本机未检测到真实 sftp-server 二进制，跳过 S2 提权 SFTP E2E")
	}
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	installFakeSudo(t, sb.fakeBinDir, paritySudoPass)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{
		"sudo_pw": paritySudoPass,
	})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	localDir := filepath.Join(filepath.FromSlash(iso.homeDir.String()), "s2")
	if err := os.MkdirAll(localDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(s2): %v", err)
	}
	upLocal := filepath.Join(localDir, "upload.txt")
	if err := os.WriteFile(upLocal, []byte("s2-sudo-scp-payload"), 0o600); err != nil {
		t.Fatalf("WriteFile(upload.txt): %v", err)
	}
	remoteFile := filepath.Join(sb.workDir, "s2_uploaded.txt")

	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"scp", "--no-progress", "--sudo", "--password-ref", "off_priv/sudo_pw",
		upLocal, "node-a:"+remoteFile,
	)
	if err != nil || code != 0 {
		t.Fatalf("S2 scp --sudo 上传失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if got, rErr := os.ReadFile(remoteFile); rErr != nil || string(got) != "s2-sudo-scp-payload" {
		t.Fatalf("S2 远端上传文件失配: got=%q err=%v", string(got), rErr)
	}

	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"scp", "--no-progress", "--sudo", "--password-ref", "off_priv/sudo_pw",
		"--sftp-server", sftpServer, "--local-root", localDir,
		"node-a:"+remoteFile, "downloaded.txt",
	)
	if err != nil || code != 0 {
		t.Fatalf("S2 scp --sudo 下载失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if got, rErr := os.ReadFile(filepath.Join(localDir, "downloaded.txt")); rErr != nil || string(got) != "s2-sudo-scp-payload" {
		t.Fatalf("S2 本地下载文件失配: got=%q err=%v", string(got), rErr)
	}

	remoteSFTP := filepath.Join(sb.workDir, "s2_sftp_rw.txt")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, strings.NewReader("s2-sftp-sudo-body"),
		"sftp", "write", "--sudo", "--password-ref", "off_priv/sudo_pw",
		"--sftp-server", sftpServer, "node-a", remoteSFTP,
	)
	if err != nil || code != 0 {
		t.Fatalf("S2 sftp write --sudo 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"sftp", "read", "--sudo", "--password-ref", "off_priv/sudo_pw",
		"node-a", remoteSFTP,
	)
	if err != nil || code != 0 || stdout != "s2-sftp-sudo-body" {
		t.Fatalf("S2 sftp read --sudo 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

func TestParity_SSHDSCPBatchAndRelay(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{
		"sudo_pw": paritySudoPass,
	})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	srcFile := filepath.Join(t.TempDir(), "batch_src.txt")
	const payload = "s3-batch-and-relay-payload-0123456789"
	if err := os.WriteFile(srcFile, []byte(payload), 0o600); err != nil {
		t.Fatalf("WriteFile(batch_src.txt): %v", err)
	}
	remoteBatch := filepath.Join(sb.workDir, "batch_out.txt")

	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"scp", "-f", "--nodes", "node-a,node-b", "--json", srcFile, remoteBatch,
	)
	if err != nil || code != 0 {
		t.Fatalf("S3 scp --nodes 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	var batchRep struct {
		OK             bool `json:"ok"`
		SucceededCount int  `json:"succeeded_count"`
		FailedCount    int  `json:"failed_count"`
	}
	if uErr := jsonv2.Unmarshal([]byte(stdout), &batchRep); uErr != nil || !batchRep.OK || batchRep.SucceededCount != 2 || batchRep.FailedCount != 0 {
		t.Fatalf("S3 批量上传 JSON 失配: err=%v rep=%+v raw=%q", uErr, batchRep, stdout)
	}

	remoteTag := filepath.Join(sb.workDir, "tag_out.txt")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"scp", "--tags", "canary", "--json", srcFile, remoteTag,
	)
	if err != nil || code != 0 || !strings.Contains(stdout, `"node-b"`) || strings.Contains(stdout, `"node-a"`) {
		t.Fatalf("S3 scp --tags canary 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	remoteRelayed := filepath.Join(sb.workDir, "relayed_out.txt")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"scp", "--json", "node-a:"+remoteBatch, "node-b:"+remoteRelayed,
	)
	if err != nil || code != 0 || !strings.Contains(stdout, `"direction":"relay"`) {
		t.Fatalf("S3 远端直转失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if got, rErr := os.ReadFile(remoteRelayed); rErr != nil || string(got) != payload {
		t.Fatalf("S3 直转落盘内容失配: got=%q err=%v", string(got), rErr)
	}
	_, _, selfCode, selfErr := runCompiledXops(binPath, iso.env, nil,
		"scp", "--json", "node-a:"+remoteBatch, "node-a:"+remoteBatch,
	)
	if selfErr != nil || selfCode == 0 {
		t.Fatalf("S3 同端点同路径自拷贝必须被拒绝: code=%d err=%v", selfCode, selfErr)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

func TestParity_SSHDExecBatchPrivAndScript(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	installFakeSudo(t, sb.fakeBinDir, paritySudoPass)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{
		"sudo_pw": paritySudoPass,
	})
	writeParityTwoNodeConfig(t, iso, sb, knownHosts, keyPath)

	outDir := filepath.Join(t.TempDir(), "batch-out")
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"exec", "--nodes", "node-a,node-b", "--sudo", "--password-ref", "off_priv/sudo_pw",
		"--concurrency", "2", "--out-dir", outDir, "--json", "--", `printf 'BATCH_ELEV=%s' "$XOPS_FAKE_SUDO_USER"`,
	)
	if err != nil || code != 0 || !strings.Contains(stdout, `"succeeded_count":2`) {
		t.Fatalf("S4 并发批量 exec --sudo 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	for _, nid := range []string{"node-a", "node-b"} {
		got, rErr := os.ReadFile(filepath.Join(outDir, "node-"+nid+".stdout.log"))
		if rErr != nil || string(got) != "BATCH_ELEV=root" {
			t.Fatalf("S4 节点 %s 批量输出失配: got=%q err=%v", nid, string(got), rErr)
		}
	}

	outSeq, codeSeq := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{":", paritySudoPass + "\n"},
	}, []string{
		binPath, "exec", "--nodes", "node-a,node-b", "--sudo", "--prompt-password",
		"--concurrency", "2", "--", `printf 'SEQ_ELEV=%s\n' "$XOPS_FAKE_SUDO_USER"`,
	})
	if codeSeq != 0 || strings.Count(outSeq, "SEQ_ELEV=root") != 2 {
		t.Fatalf("S4 顺序批量 exec --sudo --prompt-password 失败: code=%d out=%q", codeSeq, outSeq)
	}

	scriptFile := filepath.Join(t.TempDir(), "s4_script.sh")
	if err := os.WriteFile(scriptFile, []byte("#!/bin/sh\necho S4_FILE_SCRIPT="+strconv.Itoa(42)+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(s4_script.sh): %v", err)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"exec", "--shell", scriptFile, "node-a",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "S4_FILE_SCRIPT=42") {
		t.Fatalf("S4 --shell <file> 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, strings.NewReader("echo S4_PIPE_AUTO_SCRIPT\n"),
		"exec", "node-a",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "S4_PIPE_AUTO_SCRIPT") {
		t.Fatalf("S4 管道自动脚本失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, strings.NewReader("S4_STDIN_PASSTHROUGH\n"),
		"exec", "node-a", "--", "cat",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "S4_STDIN_PASSTHROUGH" {
		t.Fatalf("S4 位置命令 stdin 透传失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}
