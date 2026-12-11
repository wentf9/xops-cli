package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestDecodePlaybookDocument_SettingsPrivilegeAndRetries(t *testing.T) {
	defer goleak.VerifyNone(t)

	validYAML := `version: 2
id: m2-deploy
name: M2 Settings and Privilege
on_error: fail_fast
settings:
  concurrency: 4
  timeout: 2m
  execution:
    launch_dialect: fish
    interpreter: fish
    login: disabled
  privilege:
    method: sudo
    non_interactive: true
target:
  all: true
steps:
  - id: s1
    name: run shell with su
    retries: 2
    retry_delay: 5s
    action:
      kind: shell
      command: id
      privilege:
        method: su
        prompt_pattern: "^Password:"
  - id: s2
    name: run script with doas
    action:
      kind: script
      source: run.sh
      symlink_policy: reject
      privilege:
        method: doas
        non_interactive: true
`
	pb, err := cmdops.DecodePlaybookDocument([]byte(validYAML))
	if err != nil {
		t.Fatalf("DecodePlaybookDocument(M2 YAML) 失败: %v", err)
	}
	assertDecodedPlaybookSettings(t, pb)
	assertDecodedPlaybookSteps(t, pb)
	assertRejectedPlaybookDocs(t)
}

func assertDecodedPlaybookSettings(t *testing.T, pb playbook.Playbook) {
	t.Helper()
	settings, hasSettings := pb.Settings().Get()
	concVal, hasConc := settings.Concurrency().Get()
	if !hasSettings || !hasConc || concVal != 4 {
		t.Fatalf("settings 缺失或 concurrency 失配: has=%v conc=(%v,%d)", hasSettings, hasConc, concVal)
	}
	if execProf, ok := settings.Execution().Get(); !ok || execProf.Dialect() != execution.DialectFish || execProf.Interpreter() != execution.InterpreterFish {
		t.Fatalf("settings.execution 失配: ok=%v prof=%v", ok, execProf)
	}
	if priv, ok := settings.Privilege().Get(); !ok || priv.Method() != inventory.PrivilegePolicySudo || !priv.NonInteractive() {
		t.Fatalf("settings.privilege 失配: ok=%v priv=%v", ok, priv)
	}
}

func assertDecodedPlaybookSteps(t *testing.T, pb playbook.Playbook) {
	t.Helper()
	steps := pb.Steps().Slice()
	if len(steps) != 2 || steps[0].Retries() != 2 {
		t.Fatalf("steps 数量或 retries 失配: len=%d", len(steps))
	}
	if rd, ok := steps[0].RetryDelay().Get(); !ok || rd.Std() != 5*time.Second {
		t.Fatalf("step[0].RetryDelay 失配: ok=%v d=%v", ok, rd)
	}
	shAct, isShell := steps[0].Action().(*playbook.StepShell)
	if !isShell {
		t.Fatalf("step[0] 期望 *playbook.StepShell，实际=%T", steps[0].Action())
	}
	if sp, ok := shAct.Privilege().Get(); !ok || sp.Method() != inventory.PrivilegePolicySu || sp.PromptPattern().OrElse("") != "^Password:" {
		t.Fatalf("step[0].Privilege 失配: ok=%v priv=%v", ok, sp)
	}
	scAct, isScript := steps[1].Action().(*playbook.StepScript)
	if !isScript {
		t.Fatalf("step[1] 期望 *playbook.StepScript，实际=%T", steps[1].Action())
	}
	if sp, ok := scAct.Privilege().Get(); !ok || sp.Method() != inventory.PrivilegePolicyDoas || !sp.NonInteractive() {
		t.Fatalf("step[1].Privilege 失配: ok=%v priv=%v", ok, sp)
	}
}

func assertRejectedPlaybookDocs(t *testing.T) {
	t.Helper()
	badDocs := []struct {
		name string
		doc  string
	}{
		{
			name: "copy_forbids_privilege",
			doc: "version: 2\nid: b1\nname: b1\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n" +
				"    action:\n      kind: copy\n      source: a.txt\n      dest: /tmp/a.txt\n      privilege:\n        method: sudo\n",
		},
		{
			name: "template_forbids_privilege",
			doc: "version: 2\nid: b2\nname: b2\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n" +
				"    action:\n      kind: template\n      source: a.tmpl\n      dest: /tmp/a.conf\n      privilege:\n        method: sudo\n",
		},
		{
			name: "retry_delay_without_retries",
			doc:  "version: 2\nid: b3\nname: b3\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    retry_delay: 2s\n    action:\n      kind: shell\n      command: id\n",
		},
		{
			name: "ensure_forbids_retries",
			doc: "version: 2\nid: b4\nname: b4\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    retries: 1\n" +
				"    action:\n      kind: ensure\n      check:\n        kind: shell\n        command: test -f /tmp/ok\n" +
				"      action:\n        kind: shell\n        command: touch /tmp/ok\n",
		},
	}
	for _, tc := range badDocs {
		if _, err := cmdops.DecodePlaybookDocument([]byte(tc.doc)); err == nil {
			t.Fatalf("%s 必须解码失败", tc.name)
		}
	}
}

func TestRunPlaybook_PrivilegeAndFishTcshFlags(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlDoc := "version: 2\nid: pb-m2\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: id\n"

	stub := &opsStub{}
	rt, _, stderr := newOpsRuntime(stub, yamlDoc)
	code := cmdops.RunPlaybook(context.Background(), rt, []string{
		"run", "--stdin",
		"--dialect", "fish",
		"--privilege", "auto",
		"--privilege-non-interactive",
		"--privilege-user", "root",
		"--password-ref", "offline/sudo",
	})
	if code == clikit.ExitUsage || !stub.lastPlaybookReq.Playbook.IsValid() {
		t.Fatalf("RunPlaybook(M2 privilege) 解析或路由失败: code=%d stderr=%q", code, stderr.String())
	}
	assertPlaybookM2Request(t, stub.lastPlaybookReq)

	assertPlaybookPrivShorthands(t, yamlDoc)

	assertPlaybookTcshAndBadFlags(t, yamlDoc)
}

func assertPlaybookPrivShorthands(t *testing.T, yamlDoc string) {
	t.Helper()
	stubPriv := &opsStub{}
	rtPriv, _, errPriv := newOpsRuntime(stubPriv, yamlDoc)
	if code := cmdops.RunPlaybook(context.Background(), rtPriv, []string{
		"run", "--stdin", "--priv", "--prompt-password",
	}); code == clikit.ExitUsage || !stubPriv.lastPlaybookReq.Playbook.IsValid() {
		t.Fatalf("RunPlaybook(--priv) 解析失败: code=%d stderr=%q", code, errPriv.String())
	}
	if !stubPriv.lastPlaybookReq.UseNodePrivilegeFallback || stubPriv.lastPlaybookReq.PrivilegePromptMode != engine.PrivilegePromptForce {
		t.Fatalf("--priv 请求投影失配: fallback=%v promptMode=%v", stubPriv.lastPlaybookReq.UseNodePrivilegeFallback, stubPriv.lastPlaybookReq.PrivilegePromptMode)
	}
	stubSudo := &opsStub{}
	rtSudo, _, errSudo := newOpsRuntime(stubSudo, yamlDoc)
	if code := cmdops.RunPlaybook(context.Background(), rtSudo, []string{"run", "--stdin", "--sudo"}); code == clikit.ExitUsage || !stubSudo.lastPlaybookReq.Playbook.IsValid() {
		t.Fatalf("RunPlaybook(--sudo) 解析失败: code=%d stderr=%q", code, errSudo.String())
	}
	if pol, ok := stubSudo.lastPlaybookReq.Privilege.Get(); !ok || pol.Method() != inventory.PrivilegePolicySudo || stubSudo.lastPlaybookReq.UseNodePrivilegeFallback {
		t.Fatalf("--sudo 请求投影失配: ok=%v pol=%v fallback=%v", ok, pol, stubSudo.lastPlaybookReq.UseNodePrivilegeFallback)
	}
}

func assertPlaybookTcshAndBadFlags(t *testing.T, yamlDoc string) {
	t.Helper()
	stubTcsh := &opsStub{}
	rtTcsh, _, errTcsh := newOpsRuntime(stubTcsh, yamlDoc)
	if code := cmdops.RunPlaybook(context.Background(), rtTcsh, []string{"run", "--stdin", "--interpreter", "tcsh"}); code == clikit.ExitUsage || !stubTcsh.lastPlaybookReq.Playbook.IsValid() {
		t.Fatalf("RunPlaybook(--interpreter tcsh) 失败: code=%d stderr=%q", code, errTcsh.String())
	}
	if lp, ok := stubTcsh.lastPlaybookReq.DefaultProfile.Get(); !ok || lp.Dialect() != execution.DialectCsh || lp.Interpreter() != execution.InterpreterTcsh {
		t.Fatalf("tcsh DefaultProfile 失配: ok=%v lp=%v", ok, lp)
	}
	if stubTcsh.lastPlaybookReq.PrivilegePromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("未传 --prompt-password 时 PrivilegePromptMode 期望 Unset，实际=%v", stubTcsh.lastPlaybookReq.PrivilegePromptMode)
	}
	for _, bad := range [][]string{
		{"run", "--stdin", "--privilege", "none", "--privilege-non-interactive"},
		{"run", "--stdin", "--privilege", "sudo", "--privilege-prompt-pattern", "^Pass:"},
		{"run", "--stdin", "--privilege-non-interactive"},
		{"run", "--stdin", "--privilege", "auto", "--privilege-user", "bad user!"},
		{"run", "--stdin", "--privilege", "sudo", "--privilege-password-ref", "offline/sudo", "--prompt-privilege-password"},
		{"run", "--stdin", "--priv", "--sudo"},
		{"run", "--stdin", "--priv", "--privilege", "sudo"},
	} {
		rtBad, _, _ := newOpsRuntime(&opsStub{}, yamlDoc)
		if c := cmdops.RunPlaybook(context.Background(), rtBad, bad); c != clikit.ExitUsage {
			t.Fatalf("非法 playbook 参数 %v 应返回 ExitUsage，实际=%d", bad, c)
		}
	}
}

func assertPlaybookM2Request(t *testing.T, req engine.PlaybookRequest) {
	t.Helper()
	if lp, ok := req.DefaultProfile.Get(); !ok || lp.Dialect() != execution.DialectFish || lp.Interpreter() != execution.InterpreterFish {
		t.Fatalf("DefaultProfile 期望 fish: ok=%v lp=%v", ok, lp)
	}
	if pol, ok := req.Privilege.Get(); !ok || pol.Method() != inventory.PrivilegePolicyAuto || !pol.NonInteractive() {
		t.Fatalf("Privilege 失配: ok=%v pol=%v", ok, pol)
	}
	if u, ok := req.PrivilegeTargetUser.Get(); !ok || u.String() != "root" {
		t.Fatalf("PrivilegeTargetUser 失配: ok=%v user=%s", ok, u)
	}
	if ref, ok := req.PrivilegePasswordRef.Get(); !ok || ref.String() != "offline/sudo" {
		t.Fatalf("PrivilegePasswordRef 失配: ok=%v ref=%s", ok, ref)
	}
	if req.PrivilegePromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("PrivilegePromptMode 期望 PrivilegePromptUnset，实际=%v", req.PrivilegePromptMode)
	}
}

func TestRunMCP_FlagsLosslessOverridesAndExclusivity(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	var emptyReq clikit.MCPStartRequest
	rtEmpty, _, errEmpty := newOpsRuntime(&opsStub{}, "")
	rtEmpty.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { emptyReq = req; return nil }
	if code := cmdops.RunMCP(context.Background(), rtEmpty, []string{"serve"}); code != clikit.ExitOK {
		t.Fatalf("mcp serve 默认调用失败: code=%d stderr=%q", code, errEmpty.String())
	}
	if emptyReq.Overrides.Transport.IsSome() || emptyReq.Overrides.ListenAddr.IsSome() ||
		emptyReq.Overrides.AllowNonLoopbackHTTP.IsSome() || emptyReq.Overrides.Auth.IsSet() ||
		emptyReq.Overrides.EnabledToolsSet || len(emptyReq.Overrides.EnabledTools) != 0 ||
		emptyReq.UnlockVault || len(emptyReq.UnlockStores) != 0 ||
		emptyReq.UnlockPassphraseStdin || emptyReq.UnlockPassphraseEnv != "" {
		t.Fatalf("未传标志不得污染 Overrides 或 Unlock 字段: %+v", emptyReq)
	}

	assertMCPFullFlagsOverride(t)
	assertMCPConflictAndInvalidFlags(t, cat.For(domi18n.LocaleZh))
	assertMCPUnlockFlagsAndValidation(t, cat)
}

func assertMCPFullFlagsOverride(t *testing.T) {
	t.Helper()
	var fullReq clikit.MCPStartRequest
	rtFull, _, errFull := newOpsRuntime(&opsStub{}, "")
	rtFull.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { fullReq = req; return nil }
	args := []string{
		"serve", "--transport", "http", "--listen", "127.0.0.1:9090",
		"--public-url", "https://mcp.example.com", "--tools", "nodes,terminal_exec,file", "--token-env", "XOPS_MCP_TOKEN",
		"--allow-non-loopback=false", "--allowed-origin", "https://a.test,https://b.test",
		"--allowed-host", "mcp.example.com", "--header-timeout", "10s", "--shutdown-timeout", "15s",
		"--max-sessions", "32", "--max-tracked-handles", "64", "--max-message-bytes", "1048576",
		"--http-chunk-size", "65536", "--max-auth-concurrency", "8",
		"--prune-superseded-journals=true", "--fail-on-corrupt-journal=false",
	}
	if code := cmdops.RunMCP(context.Background(), rtFull, args); code != clikit.ExitOK {
		t.Fatalf("mcp serve 全量标志失败: code=%d stderr=%q", code, errFull.String())
	}
	if tr, ok := fullReq.Overrides.Transport.Get(); !ok || tr != mcpcmd.TransportHTTP {
		t.Fatalf("Overrides.Transport 异常: ok=%v tr=%v", ok, tr)
	}
	if addr, ok := fullReq.Overrides.ListenAddr.Get(); !ok || addr != "127.0.0.1:9090" {
		t.Fatalf("Overrides.ListenAddr 异常: ok=%v addr=%q", ok, addr)
	}
	if pub, ok := fullReq.Overrides.PublicURL.Get(); !ok || pub != "https://mcp.example.com" {
		t.Fatalf("Overrides.PublicURL 异常: ok=%v pub=%q", ok, pub)
	}
	if env, ok := fullReq.Overrides.Auth.TokenEnv.Get(); !ok || env != "XOPS_MCP_TOKEN" {
		t.Fatalf("Overrides.Auth.TokenEnv 异常: ok=%v env=%q", ok, env)
	}
	if allow, ok := fullReq.Overrides.AllowNonLoopbackHTTP.Get(); !ok || allow {
		t.Fatalf("显式 --allow-non-loopback=false 必须写入 Some(false): ok=%v allow=%v", ok, allow)
	}
	if ms, ok := fullReq.Overrides.MaxHTTPSessions.Get(); !ok || ms != 32 {
		t.Fatalf("MaxHTTPSessions 失配: ok=%v v=%d", ok, ms)
	}
	if mb, ok := fullReq.Overrides.MaxMessageBytes.Get(); !ok || mb != 1048576 {
		t.Fatalf("MaxMessageBytes 失配: ok=%v v=%d", ok, mb)
	}
	if !fullReq.Overrides.EnabledToolsSet || !slices.Equal(fullReq.Overrides.EnabledTools, []string{"nodes", "terminal_exec", "file"}) {
		t.Fatalf("Overrides.EnabledTools 失配: set=%v tools=%v", fullReq.Overrides.EnabledToolsSet, fullReq.Overrides.EnabledTools)
	}
	assertMCPToolsFlagVariants(t)
}

func assertMCPToolsFlagVariants(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"core", []string{"--tools", "core"}, []string{"core"}},
		{"all", []string{"--tools", "all"}, []string{"all"}},
		{"core_gui", []string{"--tools", "core,gui"}, []string{"core", "gui"}},
		{"repeatable", []string{"--tools", "core", "--tools", "gui"}, []string{"core", "gui"}},
	} {
		var got clikit.MCPStartRequest
		rtT, _, errT := newOpsRuntime(&opsStub{}, "")
		rtT.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { got = req; return nil }
		if code := cmdops.RunMCP(context.Background(), rtT, tc.args); code != clikit.ExitOK {
			t.Fatalf("--tools %s 失败: code=%d stderr=%q", tc.name, code, errT.String())
		}
		if !got.Overrides.EnabledToolsSet || !slices.Equal(got.Overrides.EnabledTools, tc.want) {
			t.Fatalf("--tools %s 透传失配: set=%v got=%v want=%v", tc.name, got.Overrides.EnabledToolsSet, got.Overrides.EnabledTools, tc.want)
		}
	}
}

func assertMCPConflictAndInvalidFlags(t *testing.T, zhLoc *i18n.Localizer) {
	t.Helper()
	rtConflictZH, _, errConflictZH := newOpsRuntime(&opsStub{}, "")
	rtConflictZH.Localizer = zhLoc
	rtConflictZH.Hooks.RunMCP = func(context.Context, clikit.MCPStartRequest) error { return nil }
	if code := cmdops.RunMCP(context.Background(), rtConflictZH, []string{"serve", "--token-ref", "offline/tok", "--token-env", "XOPS_TOK"}); code != clikit.ExitUsage {
		t.Fatalf("互斥令牌冲突应返回 ExitUsage，实际=%d", code)
	}
	if !strings.Contains(errConflictZH.String(), "互斥") {
		t.Fatalf("ZH 令牌冲突错误未本地化: %q", errConflictZH.String())
	}
	for _, bad := range [][]string{
		{"serve", "--token-file", "/tmp/tok", "--token-env", "XOPS_TOK"},
		{"serve", "--public-url", "ftp://bad.example.com"},
		{"serve", "--public-url", "https://mcp.example.com/rpc"},
		{"serve", "--max-sessions", "0"},
		{"serve", "--max-message-bytes", "-1"},
		{"serve", "--allowed-origin", "   "},
		{"serve", "--allowed-origin", ","},
		{"serve", "--allowed-origin", "https://a.test,,https://b.test"},
		{"serve", "--allowed-origin", ",https://a.test"},
		{"serve", "--allowed-origin", "https://a.test,"},
		{"serve", "--allowed-host", "   "},
		{"serve", "--allowed-host", ","},
		{"serve", "--allowed-host", "a.test,,b.test"},
		{"serve", "--allowed-host", ",a.test"},
		{"serve", "--allowed-host", "a.test,"},
		{"serve", "--transfer-root", "   "},
		{"serve", "--transfer-root", "/tmp/bad\x00dir"},
		{"serve", "--artifact-root", "   "},
		{"serve", "--artifact-root", "/tmp/bad\u202edir"},
		{"serve", "--tools", ""},
		{"serve", "--tools", "   "},
		{"serve", "--tools", ","},
		{"serve", "--tools", "nodes,,file"},
		{"serve", "--tools", "unknown_tool"},
		{"serve", "--tools", "core,bogus"},
		{"serve", "--tools", "nodes\u202e"},
	} {
		rtBad, _, _ := newOpsRuntime(&opsStub{}, "")
		rtBad.Hooks.RunMCP = func(context.Context, clikit.MCPStartRequest) error { return nil }
		if code := cmdops.RunMCP(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("非法 mcp 参数 %v 应返回 ExitUsage，实际=%d", bad, code)
		}
	}

	var clearReq clikit.MCPStartRequest
	rtClear, _, errClear := newOpsRuntime(&opsStub{}, "")
	rtClear.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { clearReq = req; return nil }
	if code := cmdops.RunMCP(context.Background(), rtClear, []string{"serve", "--allowed-origin=", "--allowed-host", ""}); code != clikit.ExitOK {
		t.Fatalf("精确空串清空 allowlist 应返回 ExitOK: code=%d stderr=%q", code, errClear.String())
	}
	if !clearReq.Overrides.HTTPAllowedOriginsSet || len(clearReq.Overrides.HTTPAllowedOrigins) != 0 ||
		!clearReq.Overrides.HTTPAllowedHostsSet || len(clearReq.Overrides.HTTPAllowedHosts) != 0 {
		t.Fatalf("精确空串清空 allowlist 契约失配: %+v", clearReq.Overrides)
	}

	var rawRootReq clikit.MCPStartRequest
	rtRaw, _, errRaw := newOpsRuntime(&opsStub{}, "")
	rtRaw.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { rawRootReq = req; return nil }
	if code := cmdops.RunMCP(context.Background(), rtRaw, []string{"serve", "--transfer-root", "~/mcp-xfer", "--artifact-root", "../mcp-art"}); code != clikit.ExitOK {
		t.Fatalf("tilde/相对 --transfer-root/--artifact-root 应通过 CLI 解析: code=%d stderr=%q", code, errRaw.String())
	}
	if tr, ok := rawRootReq.TransferRootRaw.Get(); !ok || tr != "~/mcp-xfer" {
		t.Fatalf("TransferRootRaw 失配: ok=%v val=%q", ok, tr)
	}
	if ar, ok := rawRootReq.ArtifactRootRaw.Get(); !ok || ar != "../mcp-art" {
		t.Fatalf("ArtifactRootRaw 失配: ok=%v val=%q", ok, ar)
	}
}

func assertMCPUnlockFlagsAndValidation(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	assertMCPUnlockForwardingCases(t)
	assertMCPUnlockRejectionCases(t, cat)
}

func assertMCPUnlockForwardingCases(t *testing.T) {
	t.Helper()
	cases := []struct {
		name       string
		args       []string
		wantVault  bool
		wantStores []string
		wantStdin  bool
		wantEnv    string
	}{
		{
			name:       "http_stdin_and_dedup_stores",
			args:       []string{"serve", "--transport", "http", "--unlock-vault", "--unlock-store", " offline , prod , offline ", "--unlock-store", "prod,backup", "--unlock-passphrase-stdin"},
			wantVault:  true,
			wantStores: []string{"offline", "prod", "backup"},
			wantStdin:  true,
		},
		{
			name:       "stdin_without_explicit_transport_defers_to_yaml",
			args:       []string{"--unlock-passphrase-stdin", "--unlock-store", "offline"},
			wantStores: []string{"offline"},
			wantStdin:  true,
		},
		{
			name:       "stdio_with_env_and_vault",
			args:       []string{"serve", "--transport", "stdio", "--unlock-vault", "--unlock-store", "offline", "--unlock-passphrase-env", "  _XOPS_VAULT_PASS_1  "},
			wantVault:  true,
			wantStores: []string{"offline"},
			wantEnv:    "_XOPS_VAULT_PASS_1",
		},
		{
			name:      "last_wins_transport_and_bool_override",
			args:      []string{"--transport", "stdio", "--unlock-passphrase-stdin", "--unlock-passphrase-stdin=false", "--unlock-passphrase-env", "XOPS_VP", "--unlock-vault", "--unlock-vault=false"},
			wantVault: false,
			wantStdin: false,
			wantEnv:   "XOPS_VP",
		},
		{
			name:      "stdio_overridden_by_http_allows_stdin",
			args:      []string{"--transport", "stdio", "--unlock-passphrase-stdin", "--transport", "http"},
			wantStdin: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got clikit.MCPStartRequest
			rt, _, errBuf := newOpsRuntime(&opsStub{}, "")
			rt.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { got = req; return nil }
			if code := cmdops.RunMCP(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("mcp %v 期望 ExitOK，实际=%d stderr=%q", tc.args, code, errBuf.String())
			}
			if got.UnlockVault != tc.wantVault || !slices.Equal(got.UnlockStores, tc.wantStores) ||
				got.UnlockPassphraseStdin != tc.wantStdin || got.UnlockPassphraseEnv != tc.wantEnv {
				t.Fatalf("MCPStartRequest 解锁字段透传失配: got=(vault=%v stores=%v stdin=%v env=%q) want=(vault=%v stores=%v stdin=%v env=%q)",
					got.UnlockVault, got.UnlockStores, got.UnlockPassphraseStdin, got.UnlockPassphraseEnv,
					tc.wantVault, tc.wantStores, tc.wantStdin, tc.wantEnv)
			}
		})
	}
}

func assertMCPUnlockRejectionCases(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)
	localizedRejects := []struct {
		name   string
		args   []string
		wantEN string
		wantZH string
	}{
		{
			name:   "sources_exclusive",
			args:   []string{"serve", "--transport", "http", "--unlock-passphrase-stdin", "--unlock-passphrase-env", "XOPS_VP"},
			wantEN: "mutually exclusive",
			wantZH: "互斥",
		},
		{
			name:   "stdio_forbids_stdin_transport_first",
			args:   []string{"serve", "--transport", "stdio", "--unlock-passphrase-stdin"},
			wantEN: "--transport stdio",
			wantZH: "JSON-RPC",
		},
		{
			name:   "stdio_forbids_stdin_flag_first",
			args:   []string{"--unlock-passphrase-stdin", "--transport", "stdio"},
			wantEN: "--transport stdio",
			wantZH: "JSON-RPC",
		},
	}
	for _, tc := range localizedRejects {
		for _, pair := range []struct {
			loc  *i18n.Localizer
			want string
		}{
			{enLoc, tc.wantEN},
			{zhLoc, tc.wantZH},
		} {
			rt, _, errBuf := newOpsRuntime(&opsStub{}, "")
			rt.Localizer = pair.loc
			rt.Hooks.RunMCP = func(context.Context, clikit.MCPStartRequest) error { return nil }
			if code := cmdops.RunMCP(context.Background(), rt, tc.args); code != clikit.ExitUsage {
				t.Fatalf("%s (%v) 期望 ExitUsage，实际=%d stderr=%q", tc.name, tc.args, code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), pair.want) {
				t.Fatalf("%s 错误文案缺少 %q: %q", tc.name, pair.want, errBuf.String())
			}
		}
	}

	for _, bad := range [][]string{
		{"--unlock-store", ""},
		{"--unlock-store", "   "},
		{"--unlock-store", ","},
		{"--unlock-store", "offline,,prod"},
		{"--unlock-store", ",offline"},
		{"--unlock-store", "offline,"},
		{"--unlock-store", "offline\x00"},
		{"--unlock-store", "offline\u202e"},
		{"--unlock-store", "offline\n"},
		{"--unlock-passphrase-env", ""},
		{"--unlock-passphrase-env", "   "},
		{"--unlock-passphrase-env", "A=B"},
		{"--unlock-passphrase-env", "BAD VAR"},
		{"--unlock-passphrase-env", "1BAD"},
		{"--unlock-passphrase-env", "BAD-VAR"},
		{"--unlock-passphrase-env", "XOPS_\u202ePASS"},
		{"--unlock-passphrase-env", "XOPS_PASS\n"},
		{"--unlock-passphrase-env", "XOPS_PASS\x00"},
		{"--unlock-passphrase-env", strings.Repeat("A", 129)},
	} {
		rtBad, _, errBad := newOpsRuntime(&opsStub{}, "")
		rtBad.Hooks.RunMCP = func(context.Context, clikit.MCPStartRequest) error { return nil }
		if code := cmdops.RunMCP(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("非法 MCP 解锁参数 %v 应返回 ExitUsage，实际=%d stderr=%q", bad, code, errBad.String())
		}
	}
}

type m2DoctorStub struct {
	opsStub
	lastInvReq engine.InventoryDoctorRequest
	invRep     engine.InventoryDoctorRep
	vaultRep   engine.CredentialDoctorRep
}

func (s *m2DoctorStub) InventoryDoctor(_ context.Context, req engine.InventoryDoctorRequest) (engine.InventoryDoctorRep, error) {
	s.lastInvReq = req
	return s.invRep, nil
}

func (s *m2DoctorStub) VaultDoctor(_ context.Context, _ engine.VaultDoctorRequest) (engine.CredentialDoctorRep, error) {
	return s.vaultRep, nil
}

func TestRunDoctor_StoreStatusesLegacyConfigAndSuppressHint(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	stUnlocked := mustDecodeVaultStatus(t, `{"state":"unlocked","known_stores":["a-store"]}`)
	stLocked := mustDecodeVaultStatus(t, `{"state":"locked","known_stores":["z-store"],"detail":"sealed on disk"}`)
	stub := &m2DoctorStub{
		invRep: engine.InventoryDoctorRep{
			Healthy:   false,
			WarnCount: 1,
			Findings: []engine.DoctorFinding{{
				Severity:  engine.DoctorSeverityWarn,
				Code:      "legacy_config_detected",
				Subject:   "/home/ops/.xops/xops_config.yaml",
				Message:   "legacy configuration file detected; run xops-migrate to migrate to v2",
				Localized: algebraic.Some(domi18n.NewMessage(domi18n.KeyUCDoctorLegacyConfigDetected)),
			}},
		},
		vaultRep: engine.CredentialDoctorRep{
			Healthy:       false,
			StoreStatuses: map[string]engine.VaultStatus{"z-store": stLocked, "a-store": stUnlocked},
		},
	}

	runWith := func(loc *i18n.Localizer, args []string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		rt := &clikit.Runtime{
			Stdin:                strings.NewReader(""),
			Stdout:               &stdout,
			Stderr:               &stderr,
			Localizer:            loc,
			LegacyConfigHintPath: "/home/ops/.xops/xops_config.yaml",
			ShutdownTimeout:      time.Second,
			EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				return opsHandle(stub), nil
			},
		}
		code := cmdops.RunDoctor(context.Background(), rt, args)
		return code, stdout.String(), stderr.String()
	}

	codeEN, outEN, errEN := runWith(cat.For(domi18n.LocaleEn), []string{"--scope", "all"})
	if codeEN != clikit.ExitGeneral || stub.lastInvReq.LegacyConfigDetectedPath != "/home/ops/.xops/xops_config.yaml" || errEN != "" {
		t.Fatalf("EN doctor 退出码/路径透传/抑制异常: code=%d path=%q stderr=%q", codeEN, stub.lastInvReq.LegacyConfigDetectedPath, errEN)
	}
	idxA := strings.Index(outEN, "store a-store: state=unlocked")
	idxZ := strings.Index(outEN, "store z-store: state=locked detail=sealed on disk")
	if idxA < 0 || idxZ < 0 || idxA >= idxZ || !strings.Contains(outEN, "standalone binary 'xops-migrate'") {
		t.Fatalf("EN StoreStatuses 或 legacy_config_detected 失配:\n%s", outEN)
	}

	_, outZH, errZH := runWith(cat.For(domi18n.LocaleZh), []string{"--scope", "all"})
	if errZH != "" || !strings.Contains(outZH, "存储 a-store：状态=已解锁") ||
		!strings.Contains(outZH, "存储 z-store：状态=已锁定 详情=sealed on disk") ||
		!strings.Contains(outZH, "独立命令 'xops-migrate'") {
		t.Fatalf("ZH doctor 输出异常: stderr=%q out=\n%s", errZH, outZH)
	}
	_, outJSON, _ := runWith(cat.For(domi18n.LocaleZh), []string{"--scope", "all", "--json"})
	assertNoHanInJSON(t, outJSON)
	if !strings.Contains(outJSON, `"store_statuses"`) || !strings.Contains(outJSON, `"legacy_config_detected"`) {
		t.Fatalf("doctor JSON 缺少 store_statuses 或 legacy_config_detected:\n%s", outJSON)
	}

	stKF := mustDecodeVaultStatus(t, `{"state":"unlocked","known_stores":["ci"],"unlock_mode":"key_file"}`)
	dynStub := &m2DoctorStub{
		invRep: engine.InventoryDoctorRep{Healthy: true},
		vaultRep: engine.CredentialDoctorRep{
			Healthy:       true,
			StoreStatuses: map[string]engine.VaultStatus{"ci": stKF},
		},
	}
	var dynOut, dynErr bytes.Buffer
	dynRT := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &dynOut,
		Stderr:          &dynErr,
		Localizer:       cat.For(domi18n.LocaleEn),
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := opsHandle(dynStub)
			h.LegacyConfigHintPath = "/dyn/xops_config.yaml"
			return h, nil
		},
	}
	if code := cmdops.RunDoctor(context.Background(), dynRT, []string{"--scope", "all"}); code != clikit.ExitOK {
		t.Fatalf("动态 LegacyConfigHintPath doctor 失败: code=%d stderr=%q", code, dynErr.String())
	}
	if dynStub.lastInvReq.LegacyConfigDetectedPath != "/dyn/xops_config.yaml" || dynErr.Len() != 0 || dynRT.LegacyConfigHintPath != "" {
		t.Fatalf("doctor 动态提示路径透传/静默/复原异常: req=%q stderr=%q rtHint=%q",
			dynStub.lastInvReq.LegacyConfigDetectedPath, dynErr.String(), dynRT.LegacyConfigHintPath)
	}
	if !strings.Contains(dynOut.String(), "store ci: state=unlocked unlock_mode=key_file") {
		t.Fatalf("doctor 未展示 unlock_mode=key_file:\n%s", dynOut.String())
	}
}

func assertNoHanInJSON(t *testing.T, outJSON string) {
	t.Helper()
	for _, r := range outJSON {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("doctor JSON 必须保持纯英文，检出汉字 %q:\n%s", r, outJSON)
		}
	}
}

func mustDecodeVaultStatus(t *testing.T, raw string) engine.VaultStatus {
	t.Helper()
	var st engine.VaultStatus
	if err := jsonv2.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("Unmarshal VaultStatus(%s): %v", raw, err)
	}
	return st
}
