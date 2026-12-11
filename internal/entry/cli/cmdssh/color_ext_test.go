package cmdssh_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func emitTwoStyledStreamNodes(ctx context.Context, req engine.BatchExecRequest) (rep engine.BatchExecReport, err error) {
	tr, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	op, _ := security.ParseOperationID("fedcba9876543210")
	n1, _ := inventory.ParseNodeID("web-1")
	n2, _ := inventory.ParseNodeID("web-2")
	if req.OnTargetsResolved != nil {
		req.OnTargetsResolved(map[inventory.NodeID]string{n1: "web-1", n2: "web-2"})
	}
	_ = conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		for _, item := range []struct {
			nid inventory.NodeID
			out string
			err string
		}{
			{n1, "\x1b[35mraw-1\x1b[0m\n", ""},
			{n2, "out-2\n", "err-2\n"},
		} {
			cur := item
			_ = n.Go(func(c context.Context) error {
				st, sErr := req.NodeStreamFactory(cur.nid, tr, op)
				if sErr != nil {
					return sErr
				}
				defer st.Close()
				meta, _ := events.NewEventMeta(events.EventMetaSpec{
					TraceID: tr, OperationID: algebraic.Some(op), NodeID: algebraic.Some(cur.nid),
					OccurredAt: time.Unix(1700000000, 0).UTC(), Seq: 1,
				})
				ev1, _ := events.NewOutputChunkEvent(events.OutputChunkSpec{
					Meta: meta, Stream: events.OutputStreamStdout, ChunkIndex: 0, Data: []byte(cur.out),
				})
				_ = st.Emit(c, ev1)
				if cur.err != "" {
					ev2, _ := events.NewOutputChunkEvent(events.OutputChunkSpec{
						Meta: meta, Stream: events.OutputStreamStderr, ChunkIndex: 1, Data: []byte(cur.err),
					})
					_ = st.Emit(c, ev2)
				}
				return nil
			})
		}
		return nil
	})
	return rep, nil
}

func TestColor_RunExecBatchStreamAndSingleNodePurity(t *testing.T) {
	defer goleak.VerifyNone(t)

	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	stubAlways := &sshStub{batchExecFn: emitTwoStyledStreamNodes}
	rtAlways, outAlways, errAlways := newSSHRuntime(stubAlways)
	_ = cmdssh.RunExec(context.Background(), rtAlways, []string{"--color=always", "--nodes", "web-1,web-2", "--stream", "--", "uptime"})
	wantOut1 := st.HostPrefix("web-1") + " \x1b[35mraw-1\x1b[0m\n"
	wantOut2 := st.HostPrefix("web-2") + " out-2\n"
	wantErr2 := st.HostPrefix("web-2") + " err-2\n"
	if !strings.Contains(outAlways.String(), wantOut1) || !strings.Contains(outAlways.String(), wantOut2) {
		t.Fatalf("--color=always --stream stdout 前缀或远端载荷失配:\ngot: %q", outAlways.String())
	}
	if !strings.Contains(errAlways.String(), wantErr2) {
		t.Fatalf("--color=always --stream stderr 前缀失配: got=%q want=%q", errAlways.String(), wantErr2)
	}

	stubSplit := &sshStub{batchExecFn: emitTwoStyledStreamNodes}
	rtSplit, outSplit, errSplit := newSSHRuntime(stubSplit)
	rtSplit.HostColor = termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: false, VTEnabled: false},
	}
	_ = cmdssh.RunExec(context.Background(), rtSplit, []string{"--nodes", "web-1,web-2", "--stream", "--", "uptime"})
	if !strings.Contains(outSplit.String(), wantOut2) {
		t.Fatalf("stdout TTY 应启用 HostPrefix 着色: got=%q", outSplit.String())
	}
	if !strings.Contains(errSplit.String(), "[web-2] err-2\n") || strings.Contains(errSplit.String(), "\x1b") {
		t.Fatalf("stderr 非 TTY 必须严格零 ANSI: got=%q", errSplit.String())
	}

	stubSingle := &uxExecStub{
		execFn: func(_ context.Context, req engine.ExecRequest) (execution.ExecutionOutcome, error) {
			_, _ = req.Stdout.Write([]byte("plain-remote-out\n"))
			_, _ = req.Stderr.Write([]byte("plain-remote-err\n"))
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		},
	}
	rtSingle, outSingle, errSingle := newUXRuntime(t, stubSingle, "")
	if code := cmdssh.RunExec(context.Background(), rtSingle, []string{"--color=always", "web-1", "echo", "hi"}); code != clikit.ExitOK {
		t.Fatalf("单机 exec 失败: code=%d stderr=%q", code, errSingle.String())
	}
	if outSingle.String() != "plain-remote-out\n" || errSingle.String() != "plain-remote-err\n" {
		t.Fatalf("单机 exec 远端字节流被污染: out=%q err=%q", outSingle.String(), errSingle.String())
	}

	rtWarn, _, errWarn := newSSHRuntime(&sshStub{})
	_ = cmdssh.RunExec(context.Background(), rtWarn, []string{"--color=always", "--nodes", "web-1,web-2", "--sudo", "--prompt-password", "--concurrency", "4", "--", "whoami"})
	if !strings.HasPrefix(errWarn.String(), "\x1b[33m") {
		t.Fatalf("批量 --prompt-password 提示应以 RoleWarn 黄色输出: %q", errWarn.String())
	}
}

func newColorMuxStub(t *testing.T, alive bool) *uxExecStub {
	t.Helper()
	resp := mustUnmarshalUX[engine.MuxControlResponse](t, `{"alive":true,"master_pid":99,"detail":"alive"}`)
	if !alive {
		resp = mustUnmarshalUX[engine.MuxControlResponse](t, `{"alive":false,"detail":"not running"}`)
	}
	ep, _ := netaddr.ParseEndpoint("10.0.0.50:22")
	u, _ := option.ParseUsername("wuyue")
	connInfo, err := engine.NewMuxConnInfo(engine.MuxConnInfoSpec{
		MasterPID: 99, Endpoint: ep, User: algebraic.Some(u), HopCount: 1,
		HopDigest: plan.HopDigestFromSHA256([32]byte{1, 2, 3}),
		Uptime:    algebraic.FromStdDuration(3 * time.Second),
		Idle:      algebraic.FromStdDuration(50 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("NewMuxConnInfo: %v", err)
	}
	fwd, err := engine.NewActiveForwardSnapshot(engine.ActiveForwardSnapshotSpec{
		Direction: "local", BindKind: "tcp", BindAddr: "127.0.0.1:8080",
		TargetKind: "tcp", TargetAddr: "10.0.0.9:80",
		BoundAddr: "127.0.0.1:8080", ActiveConns: 1,
	})
	if err != nil {
		t.Fatalf("NewActiveForwardSnapshot: %v", err)
	}
	snap, err := engine.NewActiveChannelSnapshot(engine.ActiveChannelSnapshotSpec{
		ActiveSessions: 1, Forwards: []engine.ActiveForwardSnapshot{fwd},
	})
	if err != nil {
		t.Fatalf("NewActiveChannelSnapshot: %v", err)
	}
	return &uxExecStub{
		probeMuxFn: func(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error) { return resp, nil },
		ctrlMuxFn:  func(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error) { return resp, nil },
		connInfoFn: func(context.Context, engine.MuxControlRequest) (engine.MuxConnInfo, error) { return connInfo, nil },
		channelsFn: func(context.Context, engine.MuxControlRequest) (engine.ActiveChannelSnapshot, error) {
			return snap, nil
		},
	}
}

func TestColor_RunSSHMuxControlZeroANSIVsRunMuxHuman(t *testing.T) {
	defer goleak.VerifyNone(t)

	stubAlive := newColorMuxStub(t, true)
	stubDead := newColorMuxStub(t, false)

	for _, ctl := range []string{"check", "conninfo", "channels"} {
		rt, out, _ := newUXRuntime(t, stubAlive, "")
		if code := cmdssh.RunSSH(context.Background(), rt, []string{"--color=always", "-O", ctl, "ubuntu"}); code != clikit.ExitOK {
			t.Fatalf("ssh -O %s 失败: code=%d", ctl, code)
		}
		if strings.Contains(out.String(), "\x1b") {
			t.Fatalf("ssh -O %s 即使 --color=always 也必须零 ANSI: %q", ctl, out.String())
		}
	}

	assertRunMuxCommandColors(t, stubAlive, stubDead)

	assertRunMuxDetachedColors(t)
}

func assertRunMuxCommandColors(t *testing.T, stubAlive, stubDead *uxExecStub) {
	t.Helper()
	rtAlive, outAlive, _ := newUXRuntime(t, stubAlive, "")
	if code := cmdssh.RunMux(context.Background(), rtAlive, []string{"--color=always", "check", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("mux check(alive) code=%d", code)
	}
	if !strings.HasPrefix(outAlive.String(), "\x1b[32m") {
		t.Fatalf("mux check(alive) 应绿色着色: %q", outAlive.String())
	}

	rtDead, outDead, _ := newUXRuntime(t, stubDead, "")
	_ = cmdssh.RunMux(context.Background(), rtDead, []string{"--color=always", "check", "ubuntu"})
	if !strings.HasPrefix(outDead.String(), "\x1b[33m") {
		t.Fatalf("mux check(not running) 应黄色着色: %q", outDead.String())
	}

	rtNever, outNever, _ := newUXRuntime(t, stubAlive, "")
	_ = cmdssh.RunMux(context.Background(), rtNever, []string{"--color=never", "check", "ubuntu"})
	if strings.Contains(outNever.String(), "\x1b") {
		t.Fatalf("mux --color=never 必须零 ANSI: %q", outNever.String())
	}

	rtInfo, outInfo, _ := newUXRuntime(t, stubAlive, "")
	if code := cmdssh.RunMux(context.Background(), rtInfo, []string{"--color=always", "info", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("mux info code=%d", code)
	}
	if !strings.Contains(outInfo.String(), "\x1b[36m10.0.0.50:22\x1b[0m") {
		t.Fatalf("mux info 应高亮端点: %q", outInfo.String())
	}

	rtCh, outCh, _ := newUXRuntime(t, stubAlive, "")
	if code := cmdssh.RunMux(context.Background(), rtCh, []string{"--color=always", "channels", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("mux channels code=%d", code)
	}
	if !strings.Contains(outCh.String(), "\x1b[1m") || !strings.Contains(outCh.String(), "\x1b[36m127.0.0.1:8080\x1b[0m") {
		t.Fatalf("mux channels 应着色标题与转发地址: %q", outCh.String())
	}

	for _, sub := range []string{"check", "info", "channels"} {
		rtJSON, outJSON, _ := newUXRuntime(t, stubAlive, "")
		if code := cmdssh.RunMux(context.Background(), rtJSON, []string{"--color=always", "--json", sub, "ubuntu"}); code != clikit.ExitOK {
			t.Fatalf("mux --json %s code=%d", sub, code)
		}
		if strings.Contains(outJSON.String(), "\x1b") {
			t.Fatalf("mux --color=always --json %s 严禁含 ANSI: %q", sub, outJSON.String())
		}
	}
}

func assertRunMuxDetachedColors(t *testing.T) {
	t.Helper()
	spawnHook := func(context.Context, clikit.DetachedMuxSpawnRequest) (clikit.DetachedMuxSpawnResult, error) {
		return clikit.DetachedMuxSpawnResult{
			PID:        4321,
			SocketPath: "/tmp/xops-demo.sock",
			Forwards:   []clikit.DetachedMuxForwardResult{{Direction: engine.ForwardLocal, BindAddr: "127.0.0.1:8080", TargetAddr: "10.0.0.1:80"}},
		}, nil
	}
	rtOn, outOn, _ := newUXRuntime(t, &uxExecStub{}, "")
	rtOn.Hooks.SpawnDetachedMux = spawnHook
	if code := cmdssh.RunMux(context.Background(), rtOn, []string{"--color=always", "start", "-f", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("mux start -f code=%d", code)
	}
	if !strings.Contains(outOn.String(), "\x1b[32m4321\x1b[0m") || !strings.Contains(outOn.String(), "\x1b[36m/tmp/xops-demo.sock\x1b[0m") {
		t.Fatalf("mux start -f 缺少预期着色: %q", outOn.String())
	}

	rtJSON, outJSON, _ := newUXRuntime(t, &uxExecStub{}, "")
	rtJSON.Hooks.SpawnDetachedMux = spawnHook
	if code := cmdssh.RunMux(context.Background(), rtJSON, []string{"--color=always", "--json", "start", "-f", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("mux start -f --json code=%d", code)
	}
	if strings.Contains(outJSON.String(), "\x1b") {
		t.Fatalf("mux start -f --json 严禁含 ANSI: %q", outJSON.String())
	}
}
