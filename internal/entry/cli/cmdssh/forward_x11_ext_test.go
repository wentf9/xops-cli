package cmdssh_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type x11SessionStub struct {
	mu              sync.Mutex
	lastExplicitReq engine.ExplicitSSHSessionRequest
	explicitCalls   int
	lastMasterReq   engine.ControlMasterRequest
	masterCalls     int
	masterErr       error
	lastExecReq     engine.ExecRequest
	execCalls       int
	lastResolveReq  engine.ResolveTargetRequest
	resolveCalls    int
}

func (s *x11SessionStub) RunExplicitSSHSession(_ context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.lastExplicitReq = req
	s.explicitCalls++
	s.mu.Unlock()
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func (s *x11SessionStub) RunSSH(_ context.Context, _ engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func (s *x11SessionStub) ResolveTarget(_ context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	s.mu.Lock()
	s.lastResolveReq = req
	s.resolveCalls++
	s.mu.Unlock()
	return res, nil
}

func (s *x11SessionStub) Exec(_ context.Context, req engine.ExecRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.lastExecReq = req
	s.execCalls++
	s.mu.Unlock()
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func (s *x11SessionStub) ExecPrivileged(_ context.Context, _ engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func (s *x11SessionStub) StartControlMaster(_ context.Context, req engine.ControlMasterRequest) (info engine.ControlMasterInfo, err error) {
	s.mu.Lock()
	s.lastMasterReq = req
	s.masterCalls++
	mErr := s.masterErr
	s.mu.Unlock()
	return info, mErr
}

func (s *x11SessionStub) StopControlMaster(_ context.Context, _ plan.ManagedHandle[plan.KindMux]) error {
	return nil
}

func (s *x11SessionStub) ProbeMux(_ context.Context, _ engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	return resp, nil
}

func (s *x11SessionStub) ControlMux(_ context.Context, _ engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	return resp, nil
}

func (s *x11SessionStub) RunMuxProxy(_ context.Context, _ engine.MuxControlRequest, _ io.ReadCloser, _ io.Writer) error {
	return nil
}

func (s *x11SessionStub) QueryMuxConnInfo(_ context.Context, _ engine.MuxControlRequest) (info engine.MuxConnInfo, err error) {
	return info, nil
}

func (s *x11SessionStub) QueryMuxChannels(_ context.Context, _ engine.MuxControlRequest) (snap engine.ActiveChannelSnapshot, err error) {
	return snap, nil
}

func newX11TestRuntime(stub *x11SessionStub, cat *i18n.Catalog) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Catalog:         cat,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			var h clikit.EngineHandle
			clikit.BindAll(&h, stub)
			return h, nil
		},
	}
	return rt, &stdout, &stderr
}

func TestRunSSH_ForwardX11SessionAndControlMasterWiring(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	cases := []struct {
		name         string
		args         []string
		wantX11      bool
		wantTrusted  bool
		wantExplicit bool
		wantMaster   bool
	}{
		{name: "flag_X", args: []string{"-X", "node1", "xclock"}, wantX11: true, wantTrusted: false, wantExplicit: true},
		{name: "flag_Y", args: []string{"-Y", "node1", "xclock"}, wantX11: true, wantTrusted: true, wantExplicit: true},
		{name: "flag_x", args: []string{"-x", "node1", "xclock"}, wantX11: false, wantTrusted: false, wantExplicit: false},
		{name: "X_then_x", args: []string{"-X", "-x", "node1", "xclock"}, wantX11: false, wantTrusted: false, wantExplicit: false},
		{name: "x_then_Y", args: []string{"-x", "-Y", "node1", "xclock"}, wantX11: true, wantTrusted: true, wantExplicit: true},
		{name: "opt_X11", args: []string{"-o", "ForwardX11=yes", "-o", "ForwardX11Timeout=15m", "node1", "xclock"}, wantX11: true, wantTrusted: false, wantExplicit: true},
		{name: "master_with_Y", args: []string{"-M", "-Y", "node1", "xclock"}, wantX11: true, wantTrusted: true, wantExplicit: true, wantMaster: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &x11SessionStub{}
			rt, _, stderr := newX11TestRuntime(stub, cat)
			if code := cmdssh.RunSSH(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("RunSSH(%v) 失败: code=%d stderr=%q", tc.args, code, stderr.String())
			}
			if stub.explicitCalls != 1 {
				t.Fatalf("期望调用 1 次 RunExplicitSSHSession，实际=%d", stub.explicitCalls)
			}
			req := stub.lastExplicitReq
			if req.ExplicitForwardX11 != tc.wantExplicit ||
				req.CLIOptions.ForwardX11().OrElse(false) != tc.wantX11 ||
				req.CLIOptions.ForwardX11Trusted().OrElse(false) != tc.wantTrusted {
				t.Fatalf("ExplicitSSHSessionRequest X11 失配: explicit=%v x11=%v trusted=%v",
					req.ExplicitForwardX11, req.CLIOptions.ForwardX11(), req.CLIOptions.ForwardX11Trusted())
			}
			if tc.wantMaster {
				if stub.masterCalls != 1 || !stub.lastMasterReq.ExplicitForwardX11 || !stub.lastMasterReq.CLIOptions.ForwardX11Trusted().OrElse(false) {
					t.Fatalf("ControlMasterRequest 未透传 ExplicitForwardX11: calls=%d req=%+v", stub.masterCalls, stub.lastMasterReq)
				}
			}
		})
	}
}

func TestRunSSH_ForwardX11BackgroundHooks(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	t.Run("background_spawn_detached_mux", func(t *testing.T) {
		var gotSpawn clikit.DetachedMuxSpawnRequest
		rt, _, stderr := newX11TestRuntime(&x11SessionStub{}, cat)
		rt.Hooks.SpawnDetachedMux = func(_ context.Context, req clikit.DetachedMuxSpawnRequest) (clikit.DetachedMuxSpawnResult, error) {
			gotSpawn = req
			return clikit.DetachedMuxSpawnResult{PID: 4242, SocketPath: "/tmp/x11-bg.sock"}, nil
		}
		if code := cmdssh.RunSSH(context.Background(), rt, []string{"-f", "-N", "-Y", "node1"}); code != clikit.ExitOK {
			t.Fatalf("RunSSH(-f -N -Y) 失败: code=%d stderr=%q", code, stderr.String())
		}
		if !gotSpawn.ExplicitForwardX11 || !gotSpawn.CLIOptions.ForwardX11().OrElse(false) || !gotSpawn.CLIOptions.ForwardX11Trusted().OrElse(false) {
			t.Fatalf("DetachedMuxSpawnRequest 未透传 ExplicitForwardX11: %+v", gotSpawn)
		}
	})

	t.Run("background_run_mux_daemon_fallback", func(t *testing.T) {
		var gotDaemon clikit.MuxDaemonStartRequest
		rt, _, stderr := newX11TestRuntime(&x11SessionStub{}, cat)
		rt.Hooks.RunMuxDaemon = func(_ context.Context, req clikit.MuxDaemonStartRequest) error {
			gotDaemon = req
			return nil
		}
		if code := cmdssh.RunSSH(context.Background(), rt, []string{"-f", "-N", "-X", "node1"}); code != clikit.ExitOK {
			t.Fatalf("RunSSH(-f -N -X daemon fallback) 失败: code=%d stderr=%q", code, stderr.String())
		}
		if !gotDaemon.ExplicitForwardX11 || !gotDaemon.CLIOptions.ForwardX11().OrElse(false) {
			t.Fatalf("MuxDaemonStartRequest 未透传 ExplicitForwardX11: %+v", gotDaemon)
		}
	})
}

func TestRunSSH_ForwardX11ConfigDumpAndHelp(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	t.Run("config_dump_passes_x11_cli_options", func(t *testing.T) {
		stub := &x11SessionStub{}
		rt, _, _ := newX11TestRuntime(stub, cat)
		_ = cmdssh.RunSSH(context.Background(), rt, []string{
			"-G", "-Y", "-o", "ForwardX11Timeout=0", "-o", "XAuthLocation=/opt/X11/bin/xauth", "node1",
		})
		if stub.resolveCalls != 1 {
			t.Fatalf("期望调用 1 次 ResolveTarget，实际=%d", stub.resolveCalls)
		}
		opts := stub.lastResolveReq.CLIOptions
		loc, hasLoc := opts.XAuthLocation().Get()
		to, hasTo := opts.ForwardX11Timeout().Get()
		if !opts.ForwardX11().OrElse(false) || !opts.ForwardX11Trusted().OrElse(false) ||
			!hasTo || to.Std() != 0 || !hasLoc || loc.String() != "/opt/X11/bin/xauth" {
			t.Fatalf("ssh -G ResolveTarget CLIOptions X11 失配: fx=%v tr=%v to=(%v,%v) loc=(%v,%v)",
				opts.ForwardX11(), opts.ForwardX11Trusted(), to, hasTo, loc, hasLoc)
		}
	})

	t.Run("bilingual_help_includes_x11_flags_and_56_keys", func(t *testing.T) {
		for _, locID := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
			help := cmdssh.SSHHelpText(cat.For(locID))
			for _, token := range []string{"-X", "-Y", "-x", "ForwardX11=yes", "ForwardX11Trusted=yes", "ForwardX11=no", "56"} {
				if !strings.Contains(help, token) {
					t.Fatalf("SSHHelpText(%s) 缺少 %q:\n%s", locID, token, help)
				}
			}
			if strings.Contains(help, "52") {
				t.Fatalf("SSHHelpText(%s) 不得残留旧 52 计数", locID)
			}
		}
	})
}

func TestRunMuxAndRunExec_ForwardX11OptionWiring(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	t.Run("mux_start_foreground_explicit_x11", func(t *testing.T) {
		stub := &x11SessionStub{masterErr: errors.New("probe-stop")}
		rt, _, _ := newX11TestRuntime(stub, cat)
		_ = cmdssh.RunMux(context.Background(), rt, []string{"start", "-o", "ForwardX11=yes", "-o", "ForwardX11Trusted=yes", "node1"})
		if stub.masterCalls != 1 || !stub.lastMasterReq.ExplicitForwardX11 || !stub.lastMasterReq.CLIOptions.ForwardX11Trusted().OrElse(false) {
			t.Fatalf("mux start 前台未透传 ExplicitForwardX11: calls=%d req=%+v", stub.masterCalls, stub.lastMasterReq)
		}
	})

	t.Run("mux_start_background_explicit_x11", func(t *testing.T) {
		var gotSpawn clikit.DetachedMuxSpawnRequest
		rt, _, stderr := newX11TestRuntime(&x11SessionStub{}, cat)
		rt.Hooks.SpawnDetachedMux = func(_ context.Context, req clikit.DetachedMuxSpawnRequest) (clikit.DetachedMuxSpawnResult, error) {
			gotSpawn = req
			return clikit.DetachedMuxSpawnResult{PID: 4243, SocketPath: "/tmp/mux-x11.sock"}, nil
		}
		if code := cmdssh.RunMux(context.Background(), rt, []string{"start", "-f", "-o", "ForwardX11=yes", "-o", "ForwardX11Trusted=yes", "node1"}); code != clikit.ExitOK {
			t.Fatalf("RunMux(start -f -o ForwardX11=yes) 失败: code=%d stderr=%q", code, stderr.String())
		}
		if !gotSpawn.ExplicitForwardX11 || !gotSpawn.CLIOptions.ForwardX11().OrElse(false) || !gotSpawn.CLIOptions.ForwardX11Trusted().OrElse(false) {
			t.Fatalf("mux start -f 未透传 ExplicitForwardX11: %+v", gotSpawn)
		}
	})

	t.Run("mux_daemon_explicit_x11", func(t *testing.T) {
		var gotDaemon clikit.MuxDaemonStartRequest
		rt, _, stderr := newX11TestRuntime(&x11SessionStub{}, cat)
		rt.Hooks.RunMuxDaemon = func(_ context.Context, req clikit.MuxDaemonStartRequest) error {
			gotDaemon = req
			return nil
		}
		if code := cmdssh.RunMux(context.Background(), rt, []string{"daemon", "-o", "ForwardX11=yes", "node1"}); code != clikit.ExitOK {
			t.Fatalf("RunMux(daemon -o ForwardX11=yes) 失败: code=%d stderr=%q", code, stderr.String())
		}
		if !gotDaemon.ExplicitForwardX11 || !gotDaemon.CLIOptions.ForwardX11().OrElse(false) {
			t.Fatalf("mux daemon 未透传 ExplicitForwardX11: %+v", gotDaemon)
		}
	})

	t.Run("exec_option_explicit_x11", func(t *testing.T) {
		stub := &x11SessionStub{}
		rt, _, stderr := newX11TestRuntime(stub, cat)
		if code := cmdssh.RunExec(context.Background(), rt, []string{"-o", "ForwardX11=yes", "node1", "id"}); code != clikit.ExitOK {
			t.Fatalf("RunExec(-o ForwardX11=yes) 失败: code=%d stderr=%q", code, stderr.String())
		}
		if stub.execCalls != 1 || !stub.lastExecReq.ExplicitForwardX11 || !stub.lastExecReq.CLIOptions.ForwardX11().OrElse(false) {
			t.Fatalf("ExecRequest 未透传 ExplicitForwardX11: calls=%d req=%+v", stub.execCalls, stub.lastExecReq)
		}
	})
}
