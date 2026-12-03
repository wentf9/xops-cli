package cmdssh_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestRunExec_ScriptArgsSingleBatchAndPrivileged(t *testing.T) {
	defer goleak.VerifyNone(t)

	files := map[string][]byte{
		"/scripts/run.sh": []byte("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n"),
	}
	wantArgv := []string{"", "hello world", "a'b", "line1\nline2", "-v", "--flag"}
	assertSingleAndStdinScriptArgs(t, files, wantArgv)
	assertBatchAndPrivScriptArgs(t, files, wantArgv)
}

func assertSingleAndStdinScriptArgs(t *testing.T, files map[string][]byte, wantArgv []string) {
	t.Helper()
	// 1) 单机 --shell <file> -- <args...>：透传 Argv、Stdin=nil（R-B8）、outOverride=None（R-M6）。
	stub1 := &p3SSHStub{}
	rt1, _, err1 := newP3Runtime(stub1, "ignored-host-stdin", false, files)
	args1 := append([]string{"--shell", "/scripts/run.sh", "node1", "--"}, wantArgv...)
	if code := cmdssh.RunExec(context.Background(), rt1, args1); code != clikit.ExitOK {
		t.Fatalf("单机 --shell <file> -- args 失败: code=%d stderr=%q", code, err1.String())
	}
	cp1, ok := stub1.lastExecReq.CommandPlan.Get()
	if !ok || cp1.Kind() != execution.PlanKindScript || !slices.Equal(cp1.Argv(), wantArgv) {
		t.Fatalf("单机 CommandPlan 失配: ok=%v kind=%v argv=%q", ok, cp1.Kind(), cp1.Argv())
	}
	if stub1.lastExecReq.Stdin != nil || stub1.lastExecReq.ExecutionOverride.IsSome() {
		t.Fatalf("单机脚本须置 Stdin=nil 且未传 --dialect 时 ExecutionOverride=None: stdin=%v ov=%v", stub1.lastExecReq.Stdin, stub1.lastExecReq.ExecutionOverride)
	}

	// 2) 单机 --shell - -- <args...>：从 stdin 读脚本正文且 Stdin=nil。
	stub2 := &p3SSHStub{}
	rt2, _, err2 := newP3Runtime(stub2, "#!/bin/sh\necho \"$1\"\n", true, nil)
	if code := cmdssh.RunExec(context.Background(), rt2, []string{"--shell", "-", "node1", "--", "alpha", "-v"}); code != clikit.ExitOK {
		t.Fatalf("单机 --shell - -- args 失败: code=%d stderr=%q", code, err2.String())
	}
	cp2, ok := stub2.lastExecReq.CommandPlan.Get()
	if !ok || cp2.Kind() != execution.PlanKindScript || !slices.Equal(cp2.Argv(), []string{"alpha", "-v"}) || stub2.lastExecReq.Stdin != nil {
		t.Fatalf("单机 --shell - 失配: ok=%v argv=%q stdin=%v", ok, cp2.Argv(), stub2.lastExecReq.Stdin)
	}
}

func assertBatchAndPrivScriptArgs(t *testing.T, files map[string][]byte, wantArgv []string) {
	t.Helper()
	// 3) 批量 --nodes + --shell <file> -- <args...> 与 --sudo 提权批量。
	stubBatch := &p3SSHStub{}
	rtBatch, _, _ := newP3Runtime(stubBatch, "", true, files)
	batchArgs := append([]string{"--nodes", "n1,n2", "--sudo", "--shell", "/scripts/run.sh", "--"}, wantArgv...)
	_ = cmdssh.RunExec(context.Background(), rtBatch, batchArgs)
	if stubBatch.lastBatchReq.Command.Kind() != execution.PlanKindScript || !slices.Equal(stubBatch.lastBatchReq.Command.Argv(), wantArgv) {
		t.Fatalf("批量提权脚本 Argv 失配: kind=%v argv=%q", stubBatch.lastBatchReq.Command.Kind(), stubBatch.lastBatchReq.Command.Argv())
	}
	if stubBatch.lastBatchReq.ExecutionOverride.IsSome() {
		t.Fatalf("未传 --dialect 时批量 ExecutionOverride 必须为 None: %+v", stubBatch.lastBatchReq.ExecutionOverride)
	}
	if pol, ok := stubBatch.lastBatchReq.Privilege.Get(); !ok || pol.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("批量提权策略失配: ok=%v pol=%v", ok, pol)
	}

	// 4) 单机提权快捷模式（--sudo）与策略模式（--privilege auto）全链路透传 Argv 且 Stdin=nil。
	stubShort := &p3SSHStub{}
	rtShort, _, errShort := newP3Runtime(stubShort, "host-stdin", false, files)
	shortArgs := append([]string{"--sudo", "--shell", "/scripts/run.sh", "node1", "--"}, wantArgv...)
	if code := cmdssh.RunExec(context.Background(), rtShort, shortArgs); code != clikit.ExitOK {
		t.Fatalf("单机 --sudo 脚本失败: code=%d stderr=%q", code, errShort.String())
	}
	if stubShort.lastPrivReq.Stdin != nil || !slices.Equal(stubShort.lastPrivReq.Privilege.Command().Argv(), wantArgv) {
		t.Fatalf("单机 --sudo 脚本 Stdin/Argv 失配: stdin=%v argv=%q", stubShort.lastPrivReq.Stdin, stubShort.lastPrivReq.Privilege.Command().Argv())
	}

	stubPol := &p3SSHStub{}
	rtPol, _, errPol := newP3Runtime(stubPol, "host-stdin", false, files)
	polArgs := append([]string{"--privilege", "auto", "--shell", "/scripts/run.sh", "node1", "--"}, wantArgv...)
	if code := cmdssh.RunExec(context.Background(), rtPol, polArgs); code != clikit.ExitOK {
		t.Fatalf("单机 --privilege auto 脚本失败: code=%d stderr=%q", code, errPol.String())
	}
	polCmd, ok := stubPol.lastPrivReq.Command.Get()
	if !ok || stubPol.lastPrivReq.Stdin != nil || !slices.Equal(polCmd.Argv(), wantArgv) {
		t.Fatalf("单机 --privilege auto 脚本失配: ok=%v stdin=%v argv=%q", ok, stubPol.lastPrivReq.Stdin, polCmd.Argv())
	}
}

func TestRunExec_ScriptArgvDomainBoundaries(t *testing.T) {
	defer goleak.VerifyNone(t)

	files := map[string][]byte{
		"/scripts/sh.sh":    []byte("#!/bin/sh\necho \"$#\"\n"),
		"/scripts/csh.csh":  []byte("#!/bin/csh\necho hi\n"),
		"/scripts/tcsh.csh": []byte("#!/usr/bin/env tcsh\necho hi\n"),
		"/scripts/fish.sh":  []byte("#!/usr/bin/env fish\necho $argv\n"),
		"/scripts/ps.ps1":   []byte("#!/usr/bin/env pwsh\nWrite-Output $args\n"),
		"/scripts/bare.sh":  []byte("echo hi\n"),
	}
	assertScriptArgvCountAndNULBoundaries(t, files)
	assertScriptInterpreterArgvSupport(t, files)
}

func assertScriptArgvCountAndNULBoundaries(t *testing.T, files map[string][]byte) {
	t.Helper()
	// NUL 字节被 core/domain/execution 原生拒绝。
	rtNUL, _, _ := newP3Runtime(&p3SSHStub{}, "", true, files)
	if code := cmdssh.RunExec(context.Background(), rtNUL, []string{"--shell", "/scripts/sh.sh", "node1", "--", "ok", "bad\x00byte"}); code != clikit.ExitUsage {
		t.Fatalf("NUL 字节脚本参数应返回 ExitUsage，实际=%d", code)
	}
	// 恰好 1024 参数成功，1025 参数超限拒绝。
	args1024 := make([]string, 0, 1028)
	args1024 = append(args1024, "--shell", "/scripts/sh.sh", "node1", "--")
	for range 1024 {
		args1024 = append(args1024, "x")
	}
	stub1024 := &p3SSHStub{}
	rt1024, _, err1024 := newP3Runtime(stub1024, "", true, files)
	if code := cmdssh.RunExec(context.Background(), rt1024, args1024); code != clikit.ExitOK {
		t.Fatalf("1024 个脚本参数应成功: code=%d stderr=%q", code, err1024.String())
	}
	if cp, ok := stub1024.lastExecReq.CommandPlan.Get(); !ok || len(cp.Argv()) != 1024 {
		t.Fatalf("1024 个脚本参数长度失配: ok=%v len=%d", ok, len(cp.Argv()))
	}
	args1025 := append(slices.Clone(args1024), "overflow")
	rt1025, _, _ := newP3Runtime(&p3SSHStub{}, "", true, files)
	if code := cmdssh.RunExec(context.Background(), rt1025, args1025); code != clikit.ExitUsage {
		t.Fatalf("1025 个脚本参数应返回 ExitUsage，实际=%d", code)
	}
}

func assertScriptInterpreterArgvSupport(t *testing.T, files map[string][]byte) {
	t.Helper()
	// csh / tcsh 脚本带参拒绝，无参允许。
	for _, bad := range [][]string{
		{"--shell", "/scripts/csh.csh", "node1", "--", "arg1"},
		{"--shell", "/scripts/tcsh.csh", "node1", "--", "arg1"},
		{"--dialect", "csh", "--shell", "/scripts/bare.sh", "node1", "--", "arg1"},
		{"--interpreter", "csh", "--shell", "/scripts/bare.sh", "node1", "--", "arg1"},
	} {
		rtBad, _, _ := newP3Runtime(&p3SSHStub{}, "", true, files)
		if code := cmdssh.RunExec(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("csh/tcsh 脚本带参 %v 应返回 ExitUsage，实际=%d", bad, code)
		}
	}
	rtCshZero, _, errCshZero := newP3Runtime(&p3SSHStub{}, "", true, files)
	if code := cmdssh.RunExec(context.Background(), rtCshZero, []string{"--shell", "/scripts/csh.csh", "node1"}); code != clikit.ExitOK {
		t.Fatalf("csh 零参脚本应成功: code=%d stderr=%q", code, errCshZero.String())
	}
	// Fish 与 PowerShell 脚本带参正常透传。
	for _, tc := range []struct {
		path   string
		interp execution.Interpreter
	}{
		{"/scripts/fish.sh", execution.InterpreterFish},
		{"/scripts/ps.ps1", execution.InterpreterPwsh},
	} {
		stub := &p3SSHStub{}
		rt, _, stderr := newP3Runtime(stub, "", true, files)
		if code := cmdssh.RunExec(context.Background(), rt, []string{"--shell", tc.path, "node1", "--", "a 'b'", "-v"}); code != clikit.ExitOK {
			t.Fatalf("%s 带参脚本失败: code=%d stderr=%q", tc.path, code, stderr.String())
		}
		cp, ok := stub.lastExecReq.CommandPlan.Get()
		if !ok || cp.Profile().Interpreter() != tc.interp || !slices.Equal(cp.Argv(), []string{"a 'b'", "-v"}) {
			t.Fatalf("%s CommandPlan 失配: ok=%v interp=%v argv=%q", tc.path, ok, cp.Profile().Interpreter(), cp.Argv())
		}
	}
}

func TestRunExec_RM6ShebangAndOuterDialectInheritance(t *testing.T) {
	defer goleak.VerifyNone(t)

	files := map[string][]byte{
		"/scripts/bash.sh": []byte("#!/bin/bash\necho \"$1\"\n"),
	}
	// 1) --dialect csh --shell bash.sh：保留 #!/bin/bash 作为脚本解释器，外层锁定 csh（outOverride=Some）。
	stub1 := &p3SSHStub{}
	rt1, _, err1 := newP3Runtime(stub1, "", true, files)
	if code := cmdssh.RunExec(context.Background(), rt1, []string{"--dialect", "csh", "--shell", "/scripts/bash.sh", "node1", "--", "a!b"}); code != clikit.ExitOK {
		t.Fatalf("--dialect csh --shell bash.sh 失败: code=%d stderr=%q", code, err1.String())
	}
	cp1, ok := stub1.lastExecReq.CommandPlan.Get()
	if !ok || cp1.Profile().Interpreter() != execution.InterpreterBash || cp1.Profile().Dialect() != execution.DialectCsh {
		t.Fatalf("应保留 #!/bin/bash 并使用外层 csh: ok=%v prof=%+v", ok, cp1.Profile())
	}
	ov1, hasOV1 := stub1.lastExecReq.ExecutionOverride.Get()
	if !hasOV1 || !ov1.Equal(cp1.Profile()) {
		t.Fatalf("显式 --dialect 须设置 outOverride=Some(prof): has=%v ov=%+v", hasOV1, ov1)
	}
	rendered, rErr := cp1.RenderCommand()
	if rErr != nil || !strings.HasPrefix(rendered, "bash -s -- ") || !strings.Contains(rendered, `\!`) {
		t.Fatalf("外层 csh 引号转义异常: rendered=%q err=%v", rendered, rErr)
	}

	// 2) 未传 --dialect（含仅传 --interpreter/--login）：outOverride=None 交由 core R-M6 自动继承 Node > Global。
	stub2 := &p3SSHStub{}
	rt2, _, err2 := newP3Runtime(stub2, "", true, files)
	if code := cmdssh.RunExec(context.Background(), rt2, []string{"--interpreter", "zsh", "--login", "login", "--shell", "/scripts/bash.sh", "node1"}); code != clikit.ExitOK {
		t.Fatalf("--interpreter zsh --login login 失败: code=%d stderr=%q", code, err2.String())
	}
	cp2, ok := stub2.lastExecReq.CommandPlan.Get()
	if !ok || cp2.Profile().Interpreter() != execution.InterpreterZsh || cp2.Profile().LoginMode() != execution.LoginModeLogin {
		t.Fatalf("CLI --interpreter/--login 覆盖失配: ok=%v prof=%+v", ok, cp2.Profile())
	}
	if stub2.lastExecReq.ExecutionOverride.IsSome() {
		t.Fatalf("未传 --dialect 时 ExecutionOverride 必须为 None: %+v", stub2.lastExecReq.ExecutionOverride)
	}

	// 3) 批量显式 --dialect fish --shell bash.sh：保留 #!/bin/bash 并透传 outOverride=Some(DialectFish, InterpreterBash)。
	stub3 := &p3SSHStub{}
	rt3, _, _ := newP3Runtime(stub3, "", true, files)
	_ = cmdssh.RunExec(context.Background(), rt3, []string{"--nodes", "n1,n2", "--dialect", "fish", "--shell", "/scripts/bash.sh", "--", "a'b"})
	ov3, hasOV3 := stub3.lastBatchReq.ExecutionOverride.Get()
	if !hasOV3 || ov3.Dialect() != execution.DialectFish || ov3.Interpreter() != execution.InterpreterBash {
		t.Fatalf("批量 --dialect fish --shell bash.sh ExecutionOverride 失配: has=%v ov=%+v", hasOV3, ov3)
	}
}

func TestRunExec_RB2SymlinkPolicyEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name       string
		args       []string
		wantPolicy pathalg.SymlinkPolicy
	}{
		{"default_reject", []string{"--shell", "/scripts/deploy.sh", "node1"}, pathalg.SymlinkReject},
		{"explicit_reject", []string{"--shell", "/scripts/deploy.sh", "--symlink-policy", "reject", "node1"}, pathalg.SymlinkReject},
		{"explicit_follow", []string{"--shell", "/scripts/deploy.sh", "--symlink-policy", "follow_operator_source", "node1"}, pathalg.SymlinkFollowOperatorSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &p3SSHStub{}
			var gotPolicy pathalg.SymlinkPolicy
			var readCalls int
			rt, _, stderr := newP3Runtime(stub, "", true, nil)
			rt.Hooks.ReadOperatorFile = func(_ context.Context, _ pathalg.LocalSourcePath, pol pathalg.SymlinkPolicy, _ int64) ([]byte, error) {
				readCalls++
				gotPolicy = pol
				return []byte("#!/bin/sh\necho ok\n"), nil
			}
			if code := cmdssh.RunExec(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("%s 失败: code=%d stderr=%q", tc.name, code, stderr.String())
			}
			if readCalls != 1 || gotPolicy != tc.wantPolicy {
				t.Fatalf("%s ReadOperatorFile policy 失配: calls=%d got=%v want=%v", tc.name, readCalls, gotPolicy, tc.wantPolicy)
			}
		})
	}
	// 无 --shell <file> 或配 --shell - 时零读盘直接报 ExitUsage。
	for _, bad := range [][]string{
		{"--symlink-policy", "follow_operator_source", "node1", "id"},
		{"--symlink-policy", "follow_operator_source", "--shell", "-", "node1"},
		{"--symlink-policy", "contained_relative", "--shell", "/scripts/deploy.sh", "node1"},
	} {
		rtBad, _, _ := newP3Runtime(&p3SSHStub{}, "echo hi\n", true, nil)
		if code := cmdssh.RunExec(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("%v 应返回 ExitUsage，实际=%d", bad, code)
		}
	}
}

func TestRunExec_CommonJSONOverridePipedDashAndErrorJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertExecJSONFalseOverrideAndErrorFormat(t)
	assertExecPipedDashAndZhHelp(t)
	assertExecRM13EmptyTargetAndHelpCommonMatrix(t)
}

func assertExecRM13EmptyTargetAndHelpCommonMatrix(t *testing.T) {
	t.Helper()
	// 1) R-M13：空串/空白目标与 -- 首词提升反例一律在入口期报 ExitUsage 且零引擎初始化。
	for _, bad := range [][]string{
		{"", "--", "rm", "-rf", "/tmp/x"},
		{"", "--nodes", "n1", "reboot"},
		{"   ", "id"},
		{"--", "", "id"},
		{"--", "   ", "id"},
	} {
		rt, _, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
		rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			t.Fatalf("R-M13 反例 %q 不得触发 EngineFactory", bad)
			return clikit.EngineHandle{}, nil
		}
		if code := cmdssh.RunExec(context.Background(), rt, bad); code != clikit.ExitUsage {
			t.Fatalf("R-M13 反例 %q 期望 ExitUsage，实际=%d", bad, code)
		}
	}

	// 2) R-N6：直调 Global.JSON=true + --json=false 早退报错经 EffectiveJSONForSpec 输出纯文本而非 JSON。
	for _, bad := range [][]string{
		{"--json=false", "--badflag"},
		{"--json=false", "-h", "--lang", "fr"},
	} {
		rt, stdout, stderr := newP3Runtime(&p3SSHStub{}, "", true, nil)
		rt.Global = clikit.CommonFlags{JSON: true, JSONExplicit: algebraic.Some(true)}
		if code := cmdssh.RunExec(context.Background(), rt, bad); code != clikit.ExitUsage {
			t.Fatalf("R-N6 %v 期望 ExitUsage，实际=%d", bad, code)
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("R-N6 %v 覆盖 Global.JSON=true 后应输出纯文本 stderr: stdout=%q stderr=%q", bad, stdout.String(), stderr.String())
		}
	}

	// 3) R-N7：直调 ResolveHelpCommon 矩阵（-h --lang zh / node1 -h --lang zh / --concurrency 0 -h / --lang fr -h / -h --lang fr）。
	assertExecResolveHelpCommonRuntime(t)
}

func assertExecResolveHelpCommonRuntime(t *testing.T) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	for _, okArgs := range [][]string{
		{"-h", "--lang", "zh"},
		{"node1", "-h", "--lang", "zh"},
	} {
		rt, stdout, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
		rt.Catalog = cat
		rt.Localizer = cat.For(domi18n.LocaleEn)
		if code := cmdssh.RunExec(context.Background(), rt, okArgs); code != clikit.ExitOK || !strings.Contains(stdout.String(), "用法") {
			t.Fatalf("R-N7 %v 期望 ExitOK 且中文帮助: code=%d stdout=%q", okArgs, code, stdout.String())
		}
	}
	rtShort, outShort, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
	if code := cmdssh.RunExec(context.Background(), rtShort, []string{"--concurrency", "0", "-h"}); code != clikit.ExitOK || outShort.Len() == 0 {
		t.Fatalf("--concurrency 0 -h 期望帮助短路 ExitOK: code=%d stdout=%q", code, outShort.String())
	}
	for _, bad := range [][]string{{"--lang", "fr", "-h"}, {"-h", "--lang", "fr"}} {
		rtBad, outBad, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
		if code := cmdssh.RunExec(context.Background(), rtBad, append([]string{"--json"}, bad...)); code != clikit.ExitUsage {
			t.Fatalf("R-N7 %v 期望 ExitUsage，实际=%d", bad, code)
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(outBad.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
			t.Fatalf("R-N7 --json %v 期望 JSON ErrorEnvelope: err=%v env=%+v raw=%q", bad, err, env, outBad.String())
		}
	}
}

func assertExecJSONFalseOverrideAndErrorFormat(t *testing.T) {
	t.Helper()
	// 1) --json=false 覆写 Global.JSON=true（直调成功与失败路径均输出纯文本而非 JSON）。
	stubOK := &p3SSHStub{}
	rtOK, stdoutOK, stderrOK := newP3Runtime(stubOK, "", true, nil)
	rtOK.Global = clikit.CommonFlags{JSON: true, JSONExplicit: algebraic.Some(true)}
	if code := cmdssh.RunExec(context.Background(), rtOK, []string{"--json=false", "node1", "id"}); code != clikit.ExitOK {
		t.Fatalf("--json=false 成功路径失败: code=%d stderr=%q", code, stderrOK.String())
	}
	if stdoutOK.Len() != 0 {
		t.Fatalf("--json=false 覆盖 Global.JSON 后成功路径不应输出 JSON 信封: stdout=%q", stdoutOK.String())
	}
	stub := &p3SSHStub{}
	rt, stdout, stderr := newP3Runtime(stub, "", true, nil)
	rt.Global = clikit.CommonFlags{JSON: true, JSONExplicit: algebraic.Some(true)}
	if code := cmdssh.RunExec(context.Background(), rt, []string{"--json=false", "--shell", "/missing.sh", "node1"}); code != clikit.ExitGeneral {
		t.Fatalf("--json=false 缺失文件期望 ExitGeneral，实际=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("--json=false 覆盖 Global.JSON 后错误应走 stderr 纯文本: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// 2) 解析错误早退走 EffectiveJSONForSpec：本地 --json 输出 JSON，远端命令中的 --json 不误判。
	rtJSONErr, outJSONErr, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
	if code := cmdssh.RunExec(context.Background(), rtJSONErr, []string{"--badflag", "--json", "node1"}); code != clikit.ExitUsage {
		t.Fatalf("未知标志应返回 ExitUsage，实际=%d", code)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outJSONErr.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
		t.Fatalf("本地 --json 解析错误应输出 JSON ErrorEnvelope: err=%v env=%+v raw=%q", err, env, outJSONErr.String())
	}
	rtRemoteJSON, outRemoteJSON, errRemoteJSON := newP3Runtime(&p3SSHStub{}, "", true, nil)
	if code := cmdssh.RunExec(context.Background(), rtRemoteJSON, []string{"-z", "node1", "cmd", "--json"}); code != clikit.ExitUsage {
		t.Fatalf("未知短标 -z 应返回 ExitUsage，实际=%d", code)
	}
	if outRemoteJSON.Len() != 0 || errRemoteJSON.Len() == 0 {
		t.Fatalf("远端命令后的 --json 不应触发 JSON 错误输出: stdout=%q stderr=%q", outRemoteJSON.String(), errRemoteJSON.String())
	}
}

func assertExecPipedDashAndZhHelp(t *testing.T) {
	t.Helper()
	// 3) 保护 cat data | xops exec node1 -- grep -v x 完整透传 Stdin 与命令。
	stubPipe := &p3SSHStub{}
	rtPipe, _, errPipe := newP3Runtime(stubPipe, "keep\ndrop x\n", false, nil)
	if code := cmdssh.RunExec(context.Background(), rtPipe, []string{"node1", "--", "grep", "-v", "x"}); code != clikit.ExitOK {
		t.Fatalf("管道 + -- 命令失败: code=%d stderr=%q", code, errPipe.String())
	}
	cp, ok := stubPipe.lastExecReq.CommandPlan.Get()
	if !ok || cp.Kind() != execution.PlanKindCommand || cp.Command() != "grep -v x" {
		t.Fatalf("管道 + -- CommandPlan 失配: ok=%v kind=%v cmd=%q", ok, cp.Kind(), cp.Command())
	}
	gotStdin, _ := io.ReadAll(stubPipe.lastExecReq.Stdin)
	if string(gotStdin) != "keep\ndrop x\n" {
		t.Fatalf("管道 + -- 必须完整透传 stdin，实际=%q", string(gotStdin))
	}
	// 非脚本模式显式 -- 后为空命令，即使 stdin 非 TTY 也拒绝（绝不静默回退管道脚本）。
	rtEmptyDash, _, _ := newP3Runtime(&p3SSHStub{}, "echo sneaked\n", false, nil)
	if code := cmdssh.RunExec(context.Background(), rtEmptyDash, []string{"node1", "--"}); code != clikit.ExitUsage {
		t.Fatalf("node1 -- 即使管道非 TTY 也必须返回 ExitUsage，实际=%d", code)
	}

	// 4) 目标后 --lang zh -h 本地化中文帮助 + -vh/-hl 禁混写 + --all --all=false 端到端。
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	rtHelp, outHelp, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
	rtHelp.Catalog = cat
	rtHelp.Localizer = cat.For(domi18n.LocaleEn)
	if code := cmdssh.RunExec(context.Background(), rtHelp, []string{"node1", "--lang", "zh", "-h"}); code != clikit.ExitOK {
		t.Fatalf("node1 --lang zh -h 应返回 ExitOK，实际=%d", code)
	}
	if !strings.Contains(outHelp.String(), "用法") {
		t.Fatalf("期望中文帮助输出，实际=%q", outHelp.String())
	}
	for _, bad := range [][]string{{"-vh", "node1", "id"}, {"-hl", "node1", "id"}} {
		rtBad, _, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
		if code := cmdssh.RunExec(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("%v 应返回 ExitUsage，实际=%d", bad, code)
		}
	}
	stubReset := &p3SSHStub{}
	rtReset, _, errReset := newP3Runtime(stubReset, "", true, nil)
	if code := cmdssh.RunExec(context.Background(), rtReset, []string{"--all", "--all=false", "node1", "--port", "2222", "--user", "ops", "uname", "-a"}); code != clikit.ExitOK {
		t.Fatalf("--all --all=false 端到端失败: code=%d stderr=%q", code, errReset.String())
	}
	gotUser, hasUser := stubReset.lastExecReq.CLIOptions.User().Get()
	if stubReset.lastExecReq.TargetSpec != "node1" || stubReset.lastExecReq.CLIOptions.Port().OrElse(0) != 2222 || !hasUser || gotUser.String() != "ops" {
		t.Fatalf("端到端选项透传失配: %+v", stubReset.lastExecReq)
	}
}
