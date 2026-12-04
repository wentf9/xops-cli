package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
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

func TestDecodePlaybookDocument_M2SettingsPrivilegeAndRetries(t *testing.T) {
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
			doc:  "version: 2\nid: b1\nname: b1\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: copy\n      source: a.txt\n      dest: /tmp/a.txt\n      privilege:\n        method: sudo\n",
		},
		{
			name: "template_forbids_privilege",
			doc:  "version: 2\nid: b2\nname: b2\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: template\n      source: a.tmpl\n      dest: /tmp/a.conf\n      privilege:\n        method: sudo\n",
		},
		{
			name: "retry_delay_without_retries",
			doc:  "version: 2\nid: b3\nname: b3\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    retry_delay: 2s\n    action:\n      kind: shell\n      command: id\n",
		},
		{
			name: "ensure_forbids_retries",
			doc:  "version: 2\nid: b4\nname: b4\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    retries: 1\n    action:\n      kind: ensure\n      check:\n        kind: shell\n        command: test -f /tmp/ok\n      action:\n        kind: shell\n        command: touch /tmp/ok\n",
		},
	}
	for _, tc := range badDocs {
		if _, err := cmdops.DecodePlaybookDocument([]byte(tc.doc)); err == nil {
			t.Fatalf("%s 必须解码失败", tc.name)
		}
	}
}

func TestRunPlaybook_M2PrivilegeAndFishTcshFlags(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlDoc := "version: 2\nid: pb-m2\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: id\n"

	// 1) --dialect fish + 全套 --privilege 参数透传至 engine.PlaybookRequest。
	stub := &opsStub{}
	rt, _, stderr := newOpsRuntime(stub, yamlDoc)
	code := cmdops.RunPlaybook(context.Background(), rt, []string{
		"run", "--stdin",
		"--dialect", "fish",
		"--privilege", "auto",
		"--privilege-non-interactive",
		"--privilege-user", "root",
		"--privilege-password-ref", "offline/sudo",
		"--prompt-privilege-password",
	})
	if code == clikit.ExitUsage || !stub.lastPlaybookReq.Playbook.IsValid() {
		t.Fatalf("RunPlaybook(M2 privilege) 解析或路由失败: code=%d stderr=%q", code, stderr.String())
	}
	assertPlaybookM2Request(t, stub.lastPlaybookReq)

	// 2) --interpreter tcsh 推导 DialectCsh + InterpreterTcsh，非法提权组合返回 ExitUsage。
	stubTcsh := &opsStub{}
	rtTcsh, _, errTcsh := newOpsRuntime(stubTcsh, yamlDoc)
	if code := cmdops.RunPlaybook(context.Background(), rtTcsh, []string{"run", "--stdin", "--interpreter", "tcsh"}); code == clikit.ExitUsage || !stubTcsh.lastPlaybookReq.Playbook.IsValid() {
		t.Fatalf("RunPlaybook(--interpreter tcsh) 失败: code=%d stderr=%q", code, errTcsh.String())
	}
	if lp, ok := stubTcsh.lastPlaybookReq.DefaultProfile.Get(); !ok || lp.Dialect() != execution.DialectCsh || lp.Interpreter() != execution.InterpreterTcsh {
		t.Fatalf("tcsh DefaultProfile 失配: ok=%v lp=%v", ok, lp)
	}
	if stubTcsh.lastPlaybookReq.PrivilegePromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("未传 --prompt-privilege-password 时 PrivilegePromptMode 期望 Unset，实际=%v", stubTcsh.lastPlaybookReq.PrivilegePromptMode)
	}
	for _, bad := range [][]string{
		{"run", "--stdin", "--privilege", "none", "--privilege-non-interactive"},
		{"run", "--stdin", "--privilege", "sudo", "--privilege-prompt-pattern", "^Pass:"},
		{"run", "--stdin", "--privilege-non-interactive"},
		{"run", "--stdin", "--privilege", "auto", "--privilege-user", "bad user!"},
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
	if req.PrivilegePromptMode != engine.PrivilegePromptForce {
		t.Fatalf("PrivilegePromptMode 期望 PrivilegePromptForce，实际=%v", req.PrivilegePromptMode)
	}
}

func TestRunMCP_M2FlagsLosslessOverridesAndExclusivity(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	// 1) 未传标志时 Overrides 全维度保持 None，确保 Wave 2 与 config.yaml 无损合并。
	var emptyReq clikit.MCPStartRequest
	rtEmpty, _, errEmpty := newOpsRuntime(&opsStub{}, "")
	rtEmpty.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { emptyReq = req; return nil }
	if code := cmdops.RunMCP(context.Background(), rtEmpty, []string{"serve"}); code != clikit.ExitOK {
		t.Fatalf("mcp serve 默认调用失败: code=%d stderr=%q", code, errEmpty.String())
	}
	if emptyReq.Overrides.Transport.IsSome() || emptyReq.Overrides.ListenAddr.IsSome() ||
		emptyReq.Overrides.AllowNonLoopbackHTTP.IsSome() || emptyReq.Overrides.Auth.IsSet() {
		t.Fatalf("未传标志不得污染 Overrides: %+v", emptyReq.Overrides)
	}

	assertMCPFullFlagsOverride(t)
	assertMCPConflictAndInvalidFlags(t, cat.For(domi18n.LocaleZh))
}

func assertMCPFullFlagsOverride(t *testing.T) {
	t.Helper()
	var fullReq clikit.MCPStartRequest
	rtFull, _, errFull := newOpsRuntime(&opsStub{}, "")
	rtFull.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { fullReq = req; return nil }
	args := []string{
		"serve", "--transport", "http", "--listen", "127.0.0.1:9090",
		"--public-url", "https://mcp.example.com/rpc", "--token-env", "XOPS_MCP_TOKEN",
		"--allow-non-loopback=false", "--allowed-origin", "https://a.test,https://b.test",
		"--allowed-host", "mcp.example.com", "--header-timeout", "10s", "--shutdown-timeout", "15s",
		"--max-sessions", "32", "--max-tracked-handles", "64", "--max-message-bytes", "1048576",
		"--http-chunk-size", "65536", "--max-auth-concurrency", "8",
		"--prune-superseded-journals=true", "--fail-on-corrupt-journal=false",
	}
	if code := cmdops.RunMCP(context.Background(), rtFull, args); code != clikit.ExitOK {
		t.Fatalf("mcp serve 全量标志失败: code=%d stderr=%q", code, errFull.String())
	}
	if fullReq.Transport != "http" || fullReq.ListenAddr != "127.0.0.1:9090" ||
		fullReq.PublicURL != "https://mcp.example.com/rpc" || fullReq.TokenEnv != "XOPS_MCP_TOKEN" ||
		fullReq.AllowNonLoopbackHTTP {
		t.Fatalf("MCPStartRequest 兼容字段异常: %+v", fullReq)
	}
	if tr, ok := fullReq.Overrides.Transport.Get(); !ok || tr != mcpcmd.TransportHTTP {
		t.Fatalf("Overrides.Transport 异常: ok=%v tr=%v", ok, tr)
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
	} {
		rtBad, _, _ := newOpsRuntime(&opsStub{}, "")
		rtBad.Hooks.RunMCP = func(context.Context, clikit.MCPStartRequest) error { return nil }
		if code := cmdops.RunMCP(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("非法 mcp 参数 %v 应返回 ExitUsage，实际=%d", bad, code)
		}
	}

	// 精确空串 "" 保留显式清空 YAML 白名单契约（HTTPAllowedOriginsSet / HTTPAllowedHostsSet = true 且列表为空）。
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

func TestRunDoctor_M2StoreStatusesLegacyConfigAndSuppressHint(t *testing.T) {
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
				return clikit.EngineHandle{Runner: stub}, nil
			},
		}
		code := cmdops.RunDoctor(context.Background(), rt, args)
		return code, stdout.String(), stderr.String()
	}

	// 1) EN 文本：透传 LegacyConfigDetectedPath、stderr 不重复输出提示、StoreStatuses 按字典序输出。
	codeEN, outEN, errEN := runWith(cat.For(domi18n.LocaleEn), []string{"--scope", "all"})
	if codeEN != clikit.ExitGeneral || stub.lastInvReq.LegacyConfigDetectedPath != "/home/ops/.xops/xops_config.yaml" || errEN != "" {
		t.Fatalf("EN doctor 退出码/路径透传/抑制异常: code=%d path=%q stderr=%q", codeEN, stub.lastInvReq.LegacyConfigDetectedPath, errEN)
	}
	idxA := strings.Index(outEN, "store a-store: state=unlocked")
	idxZ := strings.Index(outEN, "store z-store: state=locked detail=sealed on disk")
	if idxA < 0 || idxZ < 0 || idxA >= idxZ || !strings.Contains(outEN, "legacy configuration file detected; run xops-migrate to migrate to v2") {
		t.Fatalf("EN StoreStatuses 或 legacy_config_detected 失配:\n%s", outEN)
	}

	// 2) ZH 文本与 --lang zh --json。
	_, outZH, errZH := runWith(cat.For(domi18n.LocaleZh), []string{"--scope", "all"})
	if errZH != "" || !strings.Contains(outZH, "存储 a-store：状态=unlocked") ||
		!strings.Contains(outZH, "存储 z-store：状态=locked 详情=sealed on disk") ||
		!strings.Contains(outZH, "检测到旧版配置文件，请运行 xops-migrate 迁移至 v2 格式") {
		t.Fatalf("ZH doctor 输出异常: stderr=%q out=\n%s", errZH, outZH)
	}
	_, outJSON, _ := runWith(cat.For(domi18n.LocaleZh), []string{"--scope", "all", "--json"})
	assertNoHanInJSON(t, outJSON)
	if !strings.Contains(outJSON, `"store_statuses"`) || !strings.Contains(outJSON, `"legacy_config_detected"`) {
		t.Fatalf("doctor JSON 缺少 store_statuses 或 legacy_config_detected:\n%s", outJSON)
	}

	// 3) 通过 EngineHandle.LegacyConfigHintPath 动态透传（rt 初始为空）且展示 unlock_mode。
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
			return clikit.EngineHandle{Runner: dynStub, LegacyConfigHintPath: "/dyn/xops_config.yaml"}, nil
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
