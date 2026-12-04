package cmdssh_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type argparserSSHStub struct {
	sshStub
	lastRunSSHReq        engine.RunSSHRequest
	lastResolveReq       engine.ResolveTargetRequest
	resolveCalls         int
	lastMuxReq           engine.MuxControlRequest
	lastProbeReq         engine.MuxControlRequest
	lastProxyReq         engine.MuxControlRequest
	muxStartCalls        int
	onStartControlMaster func()
	connInfoCalls        int
	channelsCalls        int
}

var _ clikit.MuxInspectClient = (*argparserSSHStub)(nil)

func (s *argparserSSHStub) RunSSH(_ context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.lastRunSSHReq = req
	s.mu.Unlock()
	if req.Stdout != nil {
		_, _ = io.WriteString(req.Stdout, "remote-ok\n")
	}
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *argparserSSHStub) ResolveTarget(_ context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	s.mu.Lock()
	s.resolveCalls++
	s.lastResolveReq = req
	s.mu.Unlock()
	return res, nil
}

func (s *argparserSSHStub) StartControlMaster(_ context.Context, _ engine.ControlMasterRequest) (info engine.ControlMasterInfo, err error) {
	s.mu.Lock()
	s.muxStartCalls++
	hook := s.onStartControlMaster
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return info, nil
}

func (s *argparserSSHStub) ProbeMux(_ context.Context, req engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	s.mu.Lock()
	s.lastProbeReq = req
	s.mu.Unlock()
	_ = jsonv2.Unmarshal([]byte(`{"alive":true,"master_pid":1234,"detail":"ok"}`), &resp)
	return resp, nil
}

func (s *argparserSSHStub) ControlMux(_ context.Context, req engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	s.mu.Lock()
	s.lastMuxReq = req
	s.mu.Unlock()
	_ = jsonv2.Unmarshal([]byte(`{"alive":true,"detail":"ok"}`), &resp)
	return resp, nil
}

func (s *argparserSSHStub) RunMuxProxy(_ context.Context, req engine.MuxControlRequest, _ io.ReadCloser, stdout io.Writer) error {
	s.mu.Lock()
	s.lastProxyReq = req
	s.mu.Unlock()
	if stdout != nil {
		_, _ = io.WriteString(stdout, "proxied")
	}
	return nil
}

func (s *argparserSSHStub) QueryMuxConnInfo(_ context.Context, req engine.MuxControlRequest) (info engine.MuxConnInfo, err error) {
	s.mu.Lock()
	s.connInfoCalls++
	s.lastMuxReq = req
	s.mu.Unlock()
	return info, nil
}

func (s *argparserSSHStub) QueryMuxChannels(_ context.Context, req engine.MuxControlRequest) (snap engine.ActiveChannelSnapshot, err error) {
	s.mu.Lock()
	s.channelsCalls++
	s.lastMuxReq = req
	s.mu.Unlock()
	return snap, nil
}

func layerUserString(layer option.OptionLayer) string {
	if u, ok := layer.User().Get(); ok {
		return u.String()
	}
	return ""
}

func newArgparserRuntime(stub *argparserSSHStub, cat *i18n.Catalog, globalJSON bool) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer, *int) {
	var stdout, stderr bytes.Buffer
	factoryCalls := 0
	var loc *i18n.Localizer
	if cat != nil {
		loc = cat.For(domi18n.LocaleEn)
	}
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Catalog:         cat,
		Localizer:       loc,
		Global:          clikit.CommonFlags{JSON: globalJSON},
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			factoryCalls++
			return clikit.EngineHandle{Runner: stub}, nil
		},
	}
	return rt, &stdout, &stderr, &factoryCalls
}

func TestRunSSH_ArgParserIntegrationAndJSONOverride(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	assertRunSSHPostTargetAndDash(t, cat)
	assertRunSSHConfigDumpPostTarget(t, cat)
	assertRunSSHJSONOverrideAndHelp(t, cat)
	assertRunSSHErrorJSONPreScan(t, cat)
}

func assertRunSSHPostTargetAndDash(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	stub := &argparserSSHStub{}
	rt, _, stderr, _ := newArgparserRuntime(stub, cat, false)
	if code := cmdssh.RunSSH(context.Background(), rt, []string{"node1", "-p2222", "--user", "ops", "-vvv", "uname", "-a"}); code != clikit.ExitOK {
		t.Fatalf("ssh node1 -p2222 --user ops -vvv uname -a 失败: code=%d stderr=%q", code, stderr.String())
	}
	if stub.lastRunSSHReq.TargetSpec != "node1" ||
		stub.lastRunSSHReq.CLIOptions.Port().OrElse(0) != 2222 ||
		layerUserString(stub.lastRunSSHReq.CLIOptions) != "ops" ||
		!slices.Equal(stub.lastRunSSHReq.CommandArgs, []string{"uname", "-a"}) {
		t.Fatalf("RunSSHRequest 透传失配: %+v", stub.lastRunSSHReq)
	}

	stubDash := &argparserSSHStub{}
	rtDash, _, errDash, _ := newArgparserRuntime(stubDash, cat, false)
	if code := cmdssh.RunSSH(context.Background(), rtDash, []string{"--", "-host", "cmd"}); code != clikit.ExitOK {
		t.Fatalf("ssh -- -host cmd 失败: code=%d stderr=%q", code, errDash.String())
	}
	if stubDash.lastRunSSHReq.TargetSpec != "-host" || !slices.Equal(stubDash.lastRunSSHReq.CommandArgs, []string{"cmd"}) {
		t.Fatalf("ssh -- -host cmd 失配: target=%q cmd=%v", stubDash.lastRunSSHReq.TargetSpec, stubDash.lastRunSSHReq.CommandArgs)
	}
}

func assertRunSSHConfigDumpPostTarget(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	stub := &argparserSSHStub{}
	rt, stdout, _, _ := newArgparserRuntime(stub, cat, false)
	// 目标后 -p 2222 -G --json 必须路由至 ResolveTarget（零 RunSSH 拨号）并按 --json 输出合法 ErrorEnvelope。
	code := cmdssh.RunSSH(context.Background(), rt, []string{"node1", "-p", "2222", "-G", "--json"})
	if code != clikit.ExitSSHError || stub.resolveCalls != 1 ||
		stub.lastResolveReq.Target != "node1" || stub.lastResolveReq.CLIOptions.Port().OrElse(0) != 2222 {
		t.Fatalf("ssh node1 -p 2222 -G --json 路由失配: code=%d calls=%d req=%+v", code, stub.resolveCalls, stub.lastResolveReq)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(stdout.Bytes(), &env); err != nil || env.OK {
		t.Fatalf("ssh node1 -G --json 应按目标后 --json 输出 JSON ErrorEnvelope: err=%v raw=%q", err, stdout.String())
	}
}

func assertRunSSHJSONOverrideAndHelp(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// --json=false 覆写 Global.JSON=true：输出原始文本而非 JSON。
	stub := &argparserSSHStub{}
	rt, stdout, stderr, _ := newArgparserRuntime(stub, cat, true)
	if code := cmdssh.RunSSH(context.Background(), rt, []string{"--json=false", "node1", "echo", "ok"}); code != clikit.ExitOK {
		t.Fatalf("ssh --json=false 失败: code=%d stderr=%q", code, stderr.String())
	}
	if stdout.String() != "remote-ok\n" {
		t.Fatalf("--json=false 应覆写 Global.JSON=true 输出文本，实际=%q", stdout.String())
	}

	// 直调 --lang zh node1 -h 零触盘输出中文帮助。
	rtHelp, outHelp, _, calls := newArgparserRuntime(&argparserSSHStub{}, cat, false)
	if code := cmdssh.RunSSH(context.Background(), rtHelp, []string{"--lang", "zh", "node1", "-h"}); code != clikit.ExitOK || *calls != 0 {
		t.Fatalf("ssh --lang zh node1 -h 期望 ExitOK 且零初始化引擎: code=%d calls=%d", code, *calls)
	}
	if !strings.Contains(outHelp.String(), "远端主机连接端口") {
		t.Fatalf("ssh --lang zh node1 -h 应渲染中文帮助: %q", outHelp.String())
	}
}

func assertRunSSHErrorJSONPreScan(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// -vh --json 与目标后 -z --json 输出 JSON ErrorEnvelope；-p --json 由 -p 吃掉 "--json" 不误判为 JSON。
	for _, jsonErrArgs := range [][]string{{"-vh", "--json", "node1"}, {"node1", "-z", "--json"}} {
		rt, out, _, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunSSH(context.Background(), rt, jsonErrArgs); code != clikit.ExitUsage {
			t.Fatalf("ssh(%v) 应返回 ExitUsage，实际=%d", jsonErrArgs, code)
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(out.Bytes(), &env); err != nil || env.ErrorCode != "usage_error" {
			t.Fatalf("ssh(%v) 应输出 JSON usage_error: err=%v raw=%q", jsonErrArgs, err, out.String())
		}
	}

	rt2, out2, err2, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
	if code := cmdssh.RunSSH(context.Background(), rt2, []string{"-p", "--json", "node1"}); code != clikit.ExitUsage {
		t.Fatalf("ssh -p --json 应返回 ExitUsage，实际=%d", code)
	}
	if out2.Len() != 0 || err2.Len() == 0 {
		t.Fatalf("ssh -p --json 不得误判为 JSON 输出: out=%q err=%q", out2.String(), err2.String())
	}
}

func TestRunTunnel_PrefixSubcommandHelpAndJSONOverride(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	// 1. tunnel --port/--user 前置标志 + local 子命令。
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stub := &argparserSSHStub{sshStub: sshStub{onStartForward: cancel}}
	rt, _, stderr, _ := newArgparserRuntime(stub, cat, false)
	if code := cmdssh.RunTunnel(ctx, rt, []string{"--port", "2222", "--user", "alice", "local", "web", "8080:127.0.0.1:80"}); code != clikit.ExitOK {
		t.Fatalf("tunnel --port 2222 --user alice local 失败: code=%d stderr=%q", code, stderr.String())
	}
	if len(stub.lastFwdReqs) != 1 || stub.lastFwdReqs[0].CLIOptions.Port().OrElse(0) != 2222 ||
		layerUserString(stub.lastFwdReqs[0].CLIOptions) != "alice" ||
		stub.lastFwdReqs[0].Spec.BindAddr() != "127.0.0.1:8080" {
		t.Fatalf("tunnel 前置标志与转发失配: %+v", stub.lastFwdReqs)
	}

	// 2. tunnel -p 2222 help / 空参 / --lang zh 零触盘输出帮助；tunnel -- help 报错。
	for _, helpArgs := range [][]string{nil, {"--lang", "zh"}, {"-p", "2222", "help"}, {"--lang", "zh", "-p", "2222", "help"}} {
		rtH, outH, _, calls := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunTunnel(context.Background(), rtH, helpArgs); code != clikit.ExitOK || *calls != 0 || outH.Len() == 0 {
			t.Fatalf("tunnel(%v) 应输出帮助且 0 触盘: code=%d calls=%d out=%q", helpArgs, code, *calls, outH.String())
		}
	}
	rtDashHelp, _, _, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
	if code := cmdssh.RunTunnel(context.Background(), rtDashHelp, []string{"--", "help"}); code != clikit.ExitUsage {
		t.Fatalf("tunnel -- help 应返回 ExitUsage，实际=%d", code)
	}

	// 3. --json=false 覆写 Global.JSON=true；-L --json 不误判 JSON。
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	stubText := &argparserSSHStub{sshStub: sshStub{onStartForward: cancel2}}
	rtText, outText, errText, _ := newArgparserRuntime(stubText, cat, true)
	if code := cmdssh.RunTunnel(ctx2, rtText, []string{"--json=false", "-L", "8080:127.0.0.1:80", "web"}); code != clikit.ExitOK {
		t.Fatalf("tunnel --json=false 失败: code=%d stderr=%q", code, errText.String())
	}
	if strings.HasPrefix(strings.TrimSpace(outText.String()), "{") {
		t.Fatalf("tunnel --json=false 应覆写 Global.JSON=true 输出文本，实际=%q", outText.String())
	}

	rtErr, outErr, errBuf, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
	if code := cmdssh.RunTunnel(context.Background(), rtErr, []string{"-L", "--json", "web"}); code != clikit.ExitUsage || outErr.Len() != 0 || errBuf.Len() == 0 {
		t.Fatalf("tunnel -L --json 不得误输出 JSON: code=%d out=%q err=%q", code, outErr.String(), errBuf.String())
	}
}

func TestRunMux_AllSubcommandsDaemonAndSpecJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	assertRunMuxActions(t, cat)
	assertRunMuxDaemonAndJSONOverride(t, cat)
	assertRunMuxHelpAndErrorSpecs(t, cat)
}

func assertRunMuxActions(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	actionCases := []struct {
		name string
		args []string
	}{
		{"check", []string{"check", "--control-path", "/tmp/m.sock", "web"}},
		{"status", []string{"status", "--socket", "/tmp/m.sock", "web"}},
		{"info", []string{"info", "--port", "2222", "web"}},
		{"conninfo", []string{"conninfo", "--user", "ops", "web"}},
		{"channels", []string{"channels", "web"}},
		{"forward", []string{"forward", "-L", "8080:127.0.0.1:80", "web"}},
		{"cancel", []string{"cancel", "-L", "8080:127.0.0.1:80", "web"}},
		{"exit", []string{"exit", "web"}},
		{"stop", []string{"stop", "web"}},
		{"proxy", []string{"proxy", "web"}},
	}
	for _, tc := range actionCases {
		stub := &argparserSSHStub{}
		rt, _, stderr, _ := newArgparserRuntime(stub, cat, false)
		if code := cmdssh.RunMux(context.Background(), rt, tc.args); code != clikit.ExitOK {
			t.Fatalf("mux %s 失败: code=%d stderr=%q", tc.name, code, stderr.String())
		}
	}
}

func assertRunMuxDaemonAndJSONOverride(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 1. mux start --daemon 路由至 SpawnDetachedMux，且 -f --daemon=false 退回前台 start。
	var gotSpawn clikit.DetachedMuxSpawnRequest
	rtBg, _, errBg, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
	rtBg.Hooks.SpawnDetachedMux = func(_ context.Context, req clikit.DetachedMuxSpawnRequest) (clikit.DetachedMuxSpawnResult, error) {
		gotSpawn = req
		return clikit.DetachedMuxSpawnResult{PID: 99, SocketPath: "/tmp/m.sock"}, nil
	}
	if code := cmdssh.RunMux(context.Background(), rtBg, []string{"start", "--daemon", "--control-path", "/tmp/m.sock", "--port", "2222", "web"}); code != clikit.ExitOK {
		t.Fatalf("mux start --daemon 失败: code=%d stderr=%q", code, errBg.String())
	}
	if gotSpawn.TargetSpec != "web" || gotSpawn.CLIOptions.Port().OrElse(0) != 2222 || gotSpawn.SocketPath.IsNone() {
		t.Fatalf("SpawnDetachedMux 请求失配: %+v", gotSpawn)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stubFg := &argparserSSHStub{onStartControlMaster: cancel}
	rtFg, _, errFg, _ := newArgparserRuntime(stubFg, cat, false)
	if code := cmdssh.RunMux(ctx, rtFg, []string{"start", "-f", "--daemon=false", "web"}); code != clikit.ExitOK || stubFg.muxStartCalls != 1 {
		t.Fatalf("mux start -f --daemon=false 应走前台 start: code=%d calls=%d stderr=%q", code, stubFg.muxStartCalls, errFg.String())
	}

	// 2. mux daemon 路由至 RunMuxDaemon（含 --detached-handshake 免目标模式）。
	var gotDaemon clikit.MuxDaemonStartRequest
	rtDaemon, _, errDaemon, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
	rtDaemon.Hooks.RunMuxDaemon = func(_ context.Context, req clikit.MuxDaemonStartRequest) error {
		gotDaemon = req
		return nil
	}
	if code := cmdssh.RunMux(context.Background(), rtDaemon, []string{"daemon", "--detached-handshake", "/tmp/hs.sock"}); code != clikit.ExitOK {
		t.Fatalf("mux daemon --detached-handshake 失败: code=%d stderr=%q", code, errDaemon.String())
	}
	if gotDaemon.DetachedHandshakeSocket != "/tmp/hs.sock" {
		t.Fatalf("MuxDaemonStartRequest 失配: %+v", gotDaemon)
	}

	// 3. mux status --json=false 覆写 Global.JSON=true。
	rtNoJSON, outNoJSON, errNoJSON, _ := newArgparserRuntime(&argparserSSHStub{}, cat, true)
	if code := cmdssh.RunMux(context.Background(), rtNoJSON, []string{"status", "--json=false", "web"}); code != clikit.ExitOK {
		t.Fatalf("mux status --json=false 失败: code=%d stderr=%q", code, errNoJSON.String())
	}
	if strings.HasPrefix(strings.TrimSpace(outNoJSON.String()), "{") {
		t.Fatalf("mux status --json=false 应覆写 Global.JSON=true 输出文本，实际=%q", outNoJSON.String())
	}
}

func assertRunMuxHelpAndErrorSpecs(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	for _, helpArgs := range [][]string{nil, {"help"}, {"--lang", "zh", "help"}, {"status", "--lang", "zh", "-h"}} {
		rtH, outH, _, calls := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunMux(context.Background(), rtH, helpArgs); code != clikit.ExitOK || *calls != 0 || outH.Len() == 0 {
			t.Fatalf("mux(%v) 应输出帮助且 0 触盘: code=%d calls=%d out=%q", helpArgs, code, *calls, outH.String())
		}
	}

	// 叶级 --socket 消费 --json 后遇未知标志不得误判 JSON；mux -- --json 不得误判 JSON。
	for _, noJSONArgs := range [][]string{{"status", "--socket", "--json", "--bad", "web"}, {"--", "--json"}} {
		rt, out, errBuf, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunMux(context.Background(), rt, noJSONArgs); code != clikit.ExitUsage || out.Len() != 0 || errBuf.Len() == 0 {
			t.Fatalf("mux(%v) 不得误输出 JSON: code=%d out=%q err=%q", noJSONArgs, code, out.String(), errBuf.String())
		}
	}

	// -vh --json 与未知动作词 --json 均输出合法 JSON ErrorEnvelope。
	for _, jsonErrArgs := range [][]string{{"status", "-vh", "--json", "web"}, {"bogus", "--json"}} {
		rt, out, _, _ := newArgparserRuntime(&argparserSSHStub{}, cat, false)
		if code := cmdssh.RunMux(context.Background(), rt, jsonErrArgs); code != clikit.ExitUsage {
			t.Fatalf("mux(%v) 应返回 ExitUsage，实际=%d", jsonErrArgs, code)
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(out.Bytes(), &env); err != nil || env.ErrorCode != "usage_error" {
			t.Fatalf("mux(%v) 应输出 JSON usage_error: err=%v raw=%q", jsonErrArgs, err, out.String())
		}
	}
}
