//go:build unix

package main_test

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// testRealOpenSSHArgParserAndScript 在真实本地环回 sshd 沙箱中执行 ADR-022 P4-T1 端到端回归验收：
//   - 目标后标志与 OpenSSH 长别名（-vvv 诊断、--port/--user 覆盖、-G --json 渲染）；
//   - 单机/批量/stdin 三路 `exec --shell <file|-> -- <args...>` 精确还原位置参数与 R-B1 单次执行强断言；
//   - R-B2 默认 SymlinkReject 拒绝与 `--symlink-policy follow_operator_source` 放行实测；
//   - R-B8 XOps ControlMaster（muxstream 服务端按需延迟建管）下复用执行 PlanKindScript 实测。
func testRealOpenSSHArgParserAndScript(t *testing.T, sb *realSSHDSandbox, binPath string) {
	t.Run("PostTargetFlagsAndLongAliases", func(t *testing.T) { assertRealSSHPostTargetFlagsAndAliases(t, sb, binPath) })
	t.Run("ExecShellSingleBatchAndStdinArgs", func(t *testing.T) { assertRealExecShellSingleBatchAndStdin(t, sb, binPath) })
	t.Run("ExecShellSymlinkPolicy", func(t *testing.T) { assertRealExecShellSymlinkPolicy(t, sb, binPath) })
	t.Run("ControlMasterMuxScriptExecution", func(t *testing.T) { assertRealControlMasterMuxScript(t, sb, binPath) })
}

// writeArgParserSandboxConfig 在隔离 XOPS_HOME 中写入指向真实本地环回 sshd 的托管资产配置，
// 定义 node1 / n1 / n2 三个托管节点供目标后标志、单机/批量脚本、软链策略与 ControlMaster 复用实测使用。
func writeArgParserSandboxConfig(t *testing.T, sb *realSSHDSandbox, iso isolatedTestEnv, knownHosts string) {
	t.Helper()
	cfgYAML := fmt.Sprintf(`version: 2
policy:
  cli_default: direct_operator
options:
  strict_host_key_checking: "yes"
  user_known_hosts_files:
    state: set
    items:
      - %q
  identities_only: true
inventory:
  hosts:
    h_loopback:
      address: 127.0.0.1
      port: %s
  identities:
    id_sandbox:
      user: %s
      auth:
        kind: private_key
        key_paths:
          - %q
  nodes:
    node1:
      host: h_loopback
      identity: id_sandbox
    n1:
      host: h_loopback
      identity: id_sandbox
    n2:
      host: h_loopback
      identity: id_sandbox
`, filepath.ToSlash(knownHosts), sb.port, sb.tools.username, filepath.ToSlash(sb.userKey))
	writeXopsConfigYAML(t, iso, cfgYAML)
}

func assertRealSSHPostTargetFlagsAndAliases(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	writeArgParserSandboxConfig(t, sb, iso, knownHosts)

	// 1. 目标后 -vvv：必须由本地解析激活 debug3 诊断至 stderr，同时正常执行远端命令 echo ok。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "ssh", "node1", "-vvv", "echo", "ok")
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "ok" {
		t.Fatalf("ssh node1 -vvv echo ok 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if !strings.Contains(stderr, "debug3:") {
		t.Fatalf("ssh node1 -vvv 应在 stderr 输出 debug3: 诊断，实际 stderr=%q", stderr)
	}

	// 2. 目标后 OpenSSH 长别名 --port / --user：先验托管节点 node1，再在含错误全局 user/port 的隔离环境中借 AdHoc 目标反证覆盖生效。
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"ssh", "node1", "--port", sb.port, "--user", sb.tools.username, "echo", "ok",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "ok" {
		t.Fatalf("ssh node1 --port --user echo ok 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertRealSSHAdHocPostTargetAliases(t, sb, binPath)

	// 3. 目标后 -G --json：验证托管节点默认 52 项策略展开，以及目标后 --port / --user 覆写投影。
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "ssh", "node1", "-G", "--json")
	if err != nil || code != 0 {
		t.Fatalf("ssh node1 -G --json 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertManagedSSHConfigDumpJSON52(t, stdout, "node1", sb.port, sb.tools.username)

	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"ssh", "node1", "--port", "2299", "--user", "overrideuser", "-G", "--json",
	)
	if err != nil || code != 0 {
		t.Fatalf("ssh node1 --port 2299 --user overrideuser -G --json 失败: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
	assertManagedSSHConfigDumpJSON52(t, stdout, "node1", "2299", "overrideuser")
}

func assertRealSSHAdHocPostTargetAliases(t *testing.T, sb *realSSHDSandbox, binPath string) {
	t.Helper()
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	// 在隔离配置中写入无效全局 user 与 port，阻断回退到当前系统用户名，确保唯有目标后 --port / --user / --identity 全部生效方可登录。
	writeXopsConfigYAML(t, iso, "version: 2\npolicy:\n  cli_default: direct_operator\noptions:\n  user: invalid_override_user\n  port: 1\n")

	baseArgs := []string{
		"ssh", "127.0.0.1", "--port", sb.port, "--identity", sb.userKey,
		"--option", "IdentitiesOnly=yes", "--option", "StrictHostKeyChecking=yes",
		"--option", "UserKnownHostsFile=" + knownHosts,
	}
	// 负向反证：省略目标后 --user 时命中全局 invalid_override_user，必须被真实 sshd 拒认返回非 0 退出码。
	noUserArgs := append(append([]string(nil), baseArgs...), "echo", "should-fail")
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, noUserArgs...)
	if err != nil || code == 0 || strings.Contains(stdout, "should-fail") {
		t.Fatalf("省略 --user 时应命中全局 invalid_override_user 认证失败: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
	// 正向实测：仅补齐目标后 --user <username> 覆盖全局无效用户，连入本地环回 sshd 并执行远端命令。
	withUserArgs := append(append([]string(nil), baseArgs...), "--user", sb.tools.username, "echo", "alias-ok")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, withUserArgs...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "alias-ok" {
		t.Fatalf("ssh 127.0.0.1 目标后长别名 --port/--user/--identity/--option 失败: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
}

func assertManagedSSHConfigDumpJSON52(t *testing.T, raw, wantTarget, wantPort, wantUser string) {
	t.Helper()
	var parsed struct {
		OK          bool                `json:"ok"`
		Target      string              `json:"target"`
		Origin      string              `json:"origin"`
		OptionCount int                 `json:"option_count"`
		Entries     []map[string]any    `json:"entries"`
		Options     map[string][]string `json:"options"`
	}
	if err := jsonv2.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("Unmarshal ssh node1 -G --json 失败: %v raw=%q", err, raw)
	}
	if !parsed.OK || parsed.Target != wantTarget || parsed.Origin != "managed" ||
		parsed.OptionCount != 52 || len(parsed.Entries) != 52 || len(parsed.Options) != 52 {
		t.Fatalf("ssh node1 -G --json 契约失配: ok=%v target=%q origin=%q count=%d entries=%d options=%d",
			parsed.OK, parsed.Target, parsed.Origin, parsed.OptionCount, len(parsed.Entries), len(parsed.Options))
	}
	if !slices.Equal(parsed.Options["hostname"], []string{"127.0.0.1"}) ||
		!slices.Equal(parsed.Options["port"], []string{wantPort}) ||
		!slices.Equal(parsed.Options["user"], []string{wantUser}) {
		t.Fatalf("ssh node1 -G --json 关键字段失配: hostname=%v port=%v user=%v",
			parsed.Options["hostname"], parsed.Options["port"], parsed.Options["user"])
	}
}

func assertRealExecShellSingleBatchAndStdin(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	writeArgParserSandboxConfig(t, sb, iso, knownHosts)
	workDir := t.TempDir()

	assertSingleExecShellWithArgs(t, binPath, iso.env, workDir)
	assertBatchExecShellSingleExecution(t, binPath, iso.env, workDir)
	assertStdinExecShellWithArgs(t, binPath, iso.env, workDir)
}

func assertSingleExecShellWithArgs(t *testing.T, binPath string, env []string, workDir string) {
	t.Helper()
	runsFile := filepath.Join(workDir, "single.runs")
	scriptPath := writeTempShellScript(t, workDir, "single.sh", fmt.Sprintf(
		"#!/bin/sh\nprintf 'run\\n' >> %s\nprintf 'COUNT=%%d|A1=%%s|A2=%%s|A3=%%s\\n' \"$#\" \"$1\" \"$2\" \"$3\"\n",
		shellSingleQuote(runsFile),
	))

	// 同步传入非空宿主 stdin 验证 R-B8：CLI 显式置 Stdin=nil，绝不将宿主 stdin 注入远端解释器执行。
	stdout, stderr, code, err := runCompiledXops(binPath, env, strings.NewReader("echo HOST_STDIN_LEAK\n"),
		"exec", "--shell", scriptPath, "node1", "--", "hello world", "-v", "a'b",
	)
	if err != nil || code != 0 {
		t.Fatalf("单机 exec --shell 带参失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	const wantOut = "COUNT=3|A1=hello world|A2=-v|A3=a'b"
	if strings.TrimSpace(stdout) != wantOut {
		t.Fatalf("单机 exec --shell 参数还原失配: got=%q want=%q stderr=%q", stdout, wantOut, stderr)
	}
	if lines := readNonEmptyLines(t, runsFile); len(lines) != 1 {
		t.Fatalf("单机 exec --shell 应严格执行 1 次，实际=%d lines=%v", len(lines), lines)
	}
}

func assertBatchExecShellSingleExecution(t *testing.T, binPath string, env []string, workDir string) {
	t.Helper()
	// 为并发批量执行建立专用计数目录，每次远端执行经 mktemp 落盘独立唯一文件，全 Unix 平台杜绝并发追加交错或吞行。
	runsDir := filepath.Join(workDir, "batch-runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		t.Fatalf("创建批量计数目录失败: %v", err)
	}
	runTpl := filepath.Join(runsDir, "run.XXXXXX")
	scriptPath := writeTempShellScript(t, workDir, "batch.sh", fmt.Sprintf(
		"#!/bin/sh\nset -eu\nf=$(mktemp %s)\nprintf 'RUN:%%d:%%s:%%s\\n' \"$#\" \"$1\" \"$2\" > \"$f\"\nprintf 'BATCH_OK|COUNT=%%d|A1=%%s|A2=%%s\\n' \"$#\" \"$1\" \"$2\"\n",
		shellSingleQuote(runTpl),
	))

	stdout, stderr, code, err := runCompiledXops(binPath, env, strings.NewReader("echo BATCH_STDIN_LEAK\n"),
		"exec", "--nodes", "n1,n2", "--shell", scriptPath, "--", "arg1", "arg2",
	)
	if err != nil || code != 0 {
		t.Fatalf("批量 exec --nodes n1,n2 --shell 带参失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if !strings.Contains(stdout, "summary: succeeded=2 failed=0 unknown=0 not_started=0") {
		t.Fatalf("批量 exec 汇总行失配: stdout=%q stderr=%q", stdout, stderr)
	}

	// 按节点区段集合与独立落盘计数文件双重强断言 R-B1：仅含 n1/n2 且每节点严格仅执行 1 次（共 2 文件），零双发。
	const wantNodeOut = "BATCH_OK|COUNT=2|A1=arg1|A2=arg2"
	sections := parseBatchNodeOutputs(t, stdout)
	if len(sections) != 2 {
		t.Fatalf("批量输出节点区段数量失配: got=%d sections=%v fullStdout=%q", len(sections), sections, stdout)
	}
	for _, node := range []string{"n1", "n2"} {
		gotLines := sections[node]
		if !slices.Equal(gotLines, []string{wantNodeOut}) {
			t.Fatalf("批量节点 %s 输出失配（疑似 R-B1 双发或参数错位）: got=%v want=[%q] fullStdout=%q",
				node, gotLines, wantNodeOut, stdout)
		}
	}
	runRecords := readDirUniqueFileContents(t, runsDir)
	if !slices.Equal(runRecords, []string{"RUN:2:arg1:arg2", "RUN:2:arg1:arg2"}) {
		t.Fatalf("批量脚本独立计数文件失配（期望 2 节点各严格执行 1 次共 2 文件）: got=%v", runRecords)
	}
}

func assertStdinExecShellWithArgs(t *testing.T, binPath string, env []string, workDir string) {
	t.Helper()
	runsFile := filepath.Join(workDir, "stdin.runs")
	scriptBody := fmt.Sprintf(
		"#!/bin/sh\nprintf 'run\\n' >> %s\nprintf 'STDIN_OK|COUNT=%%d|A1=%%s|A2=%%s\\n' \"$#\" \"$1\" \"$2\"\n",
		shellSingleQuote(runsFile),
	)

	stdout, stderr, code, err := runCompiledXops(binPath, env, strings.NewReader(scriptBody),
		"exec", "--shell", "-", "node1", "--", "arg1", "arg2",
	)
	if err != nil || code != 0 {
		t.Fatalf("stdin exec --shell - 带参失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	const wantOut = "STDIN_OK|COUNT=2|A1=arg1|A2=arg2"
	if strings.TrimSpace(stdout) != wantOut {
		t.Fatalf("stdin exec --shell - 参数还原失配: got=%q want=%q stderr=%q", stdout, wantOut, stderr)
	}
	if lines := readNonEmptyLines(t, runsFile); len(lines) != 1 {
		t.Fatalf("stdin exec --shell - 应严格执行 1 次，实际=%d lines=%v", len(lines), lines)
	}
}

func assertRealExecShellSymlinkPolicy(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	writeArgParserSandboxConfig(t, sb, iso, knownHosts)
	workDir := t.TempDir()

	markerFile := filepath.Join(workDir, "symlink.runs")
	targetScript := writeTempShellScript(t, workDir, "target.sh", fmt.Sprintf(
		"#!/bin/sh\nprintf 'ran\\n' >> %s\nprintf 'SYMLINK_OK|COUNT=%%d|A1=%%s\\n' \"$#\" \"$1\"\n",
		shellSingleQuote(markerFile),
	))
	symlinkPath := filepath.Join(workDir, "link.sh")
	if err := os.Symlink(targetScript, symlinkPath); err != nil {
		t.Fatalf("创建脚本符号链接失败: %v", err)
	}

	// 1. 默认 SymlinkReject 必须在本地读取阶段即拒绝符号链接脚本（stderr 含 symlink、零远端拨号、零标记文件）。
	beforeAccepted := strings.Count(sb.readLogs(), "Accepted publickey")
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "exec", "--shell", symlinkPath, "node1")
	if err != nil || code == 0 || !strings.Contains(strings.ToLower(stderr), "symlink") {
		t.Fatalf("默认 SymlinkReject 必须拒绝符号链接并在 stderr 指明 symlink: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
	if _, statErr := os.Stat(markerFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("默认 SymlinkReject 拒绝后远端不得创建标记文件 %s (statErr=%v)", markerFile, statErr)
	}
	if afterRejectAccepted := strings.Count(sb.readLogs(), "Accepted publickey"); afterRejectAccepted != beforeAccepted {
		t.Fatalf("默认 SymlinkReject 应在拨号前本地拒绝，不应新增 sshd 认证: before=%d after=%d", beforeAccepted, afterRejectAccepted)
	}

	// 2. 显式 --symlink-policy follow_operator_source 放行并精确还原脚本位置参数。
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"exec", "--symlink-policy", "follow_operator_source", "--shell", symlinkPath, "node1", "--", "arg1")
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "SYMLINK_OK|COUNT=1|A1=arg1" {
		t.Fatalf("follow_operator_source 执行或输出失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if lines := readNonEmptyLines(t, markerFile); len(lines) != 1 {
		t.Fatalf("follow_operator_source 应严格执行 1 次，实际=%d lines=%v", len(lines), lines)
	}
}

func assertRealControlMasterMuxScript(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	writeArgParserSandboxConfig(t, sb, iso, knownHosts)
	ctlSock := shortE2EMuxSocketPath(t, "argm.sock")

	// 1. 启动脱离态 XOps ControlMaster，并通过 -O check 确认主控会话就绪。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-M", "-N", "-f", "-S", ctlSock, "node1",
	)
	if err != nil || code != 0 {
		t.Fatalf("启动 XOps ControlMaster 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	exited := false
	t.Cleanup(func() {
		if !exited {
			_, _, _, _ = runCompiledXops(binPath, iso.env, nil, "ssh", "-S", ctlSock, "-O", "exit", "node1")
		}
	})
	waitForUnixSocket(t, ctlSock, 10*time.Second)
	ensureNoHandshakeSocketsLeft(t, iso)

	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "ssh", "-S", ctlSock, "-O", "check", "node1")
	if err != nil || code != 0 {
		t.Fatalf("XOps ControlMaster -O check 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 2. 记录复用前 sshd.log 认证次数并断言 >= 1（防 0==0 虚过），经 ControlMaster 执行 PlanKindScript（R-B8 按需延迟不建管）。
	beforeAccepted := strings.Count(sb.readLogs(), "Accepted publickey")
	if beforeAccepted < 1 {
		t.Fatalf("ControlMaster 启动后 sshd.log 应至少记录 1 次公钥认证，实际=%d", beforeAccepted)
	}
	workDir := t.TempDir()
	runsFile := filepath.Join(workDir, "mux.runs")
	scriptPath := writeTempShellScript(t, workDir, "mux_script.sh", fmt.Sprintf(
		"#!/bin/sh\nprintf 'mux-run\\n' >> %s\nprintf 'MUX_OK|COUNT=%%d|A1=%%s|A2=%%s\\n' \"$#\" \"$1\" \"$2\"\n",
		shellSingleQuote(runsFile),
	))

	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, strings.NewReader("echo MUX_STDIN_LEAK\n"),
		"exec", "-S", ctlSock, "--shell", scriptPath, "node1", "--", "mux arg1", "-v",
	)
	if err != nil || code != 0 {
		t.Fatalf("ControlMaster 复用 exec --shell 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	const wantOut = "MUX_OK|COUNT=2|A1=mux arg1|A2=-v"
	if strings.TrimSpace(stdout) != wantOut {
		t.Fatalf("ControlMaster 复用脚本输出失配: got=%q want=%q stderr=%q", stdout, wantOut, stderr)
	}
	if lines := readNonEmptyLines(t, runsFile); len(lines) != 1 {
		t.Fatalf("ControlMaster 复用脚本应严格执行 1 次，实际=%d lines=%v", len(lines), lines)
	}

	// 3. 校验 sshd.log 无新增公钥认证（铁证经 muxstream 复用而非新建直连），-O exit 后等待主控自行卸载 ctlSock 消除清理竞态。
	if afterAccepted := strings.Count(sb.readLogs(), "Accepted publickey"); afterAccepted != beforeAccepted {
		t.Fatalf("exec -S 复用期间不应新增 sshd 认证连接: before=%d after=%d", beforeAccepted, afterAccepted)
	}
	assertMuxCheckAndCleanExit(t, binPath, iso, ctlSock, &exited)
}

func assertMuxCheckAndCleanExit(t *testing.T, binPath string, iso isolatedTestEnv, ctlSock string, exited *bool) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "ssh", "-S", ctlSock, "-O", "check", "node1")
	if err != nil || code != 0 {
		t.Fatalf("脚本复用后 ControlMaster -O check 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "ssh", "-S", ctlSock, "-O", "exit", "node1")
	if err != nil || code != 0 {
		t.Fatalf("ControlMaster -O exit 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	waitForPathRemoved(t, ctlSock, 10*time.Second)
	*exited = true
	ensureNoHandshakeSocketsLeft(t, iso)
}

func writeTempShellScript(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("写入临时脚本 %s 失败: %v", p, err)
	}
	return p
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func readNonEmptyLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取计数文件 %s 失败: %v", path, err)
	}
	var lines []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	return lines
}

// parseBatchNodeOutputs 将 `xops exec` 英文纯文本批量输出按 `== <node> [ok] (...) ==` 分节映射为节点到非空输出行列表。
func parseBatchNodeOutputs(t *testing.T, stdout string) map[string][]string {
	t.Helper()
	sections := make(map[string][]string)
	current := ""
	for line := range strings.SplitSeq(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "summary:") {
			continue
		}
		if node, ok := parseBatchHeaderNode(trimmed); ok {
			current = node
			continue
		}
		if current == "" {
			t.Fatalf("批量输出出现未归属节点的行 %q，完整 stdout=%q", trimmed, stdout)
		}
		sections[current] = append(sections[current], trimmed)
	}
	return sections
}

func readDirUniqueFileContents(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取批量计数目录 %s 失败: %v", dir, err)
	}
	records := make([]string, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() {
			t.Fatalf("批量计数目录 %s 出现非预期子目录: %s", dir, ent.Name())
		}
		raw, rErr := os.ReadFile(filepath.Join(dir, ent.Name()))
		if rErr != nil {
			t.Fatalf("读取批量计数文件 %s 失败: %v", ent.Name(), rErr)
		}
		records = append(records, strings.TrimSpace(string(raw)))
	}
	return records
}

// waitForPathRemoved 以有界轮询（零 time.Sleep）等待目标套接字路径被后台主控进程自行卸载移除。
func waitForPathRemoved(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待路径 %s 卸载移除超时，最后 statErr=%v", path, err)
		}
		<-ticker.C
	}
}

func parseBatchHeaderNode(line string) (string, bool) {
	rest, ok := strings.CutPrefix(line, "== ")
	if !ok || !strings.HasSuffix(rest, " ==") {
		return "", false
	}
	node, _, found := strings.Cut(rest, " [ok] (")
	if !found || node == "" {
		return "", false
	}
	return node, true
}
