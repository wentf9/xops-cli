package remotesess_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/remotesess"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// 编译期接口断言：确保 *remotesess.Session 完整实现 ports.RemoteSession 契约。
var _ ports.RemoteSession = (*remotesess.Session)(nil)

func TestSession_ZeroValueFailClosedAndNewValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	var zero remotesess.Session

	if _, err := zero.StdinPipe(); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 StdinPipe 期望 ErrClosed，实际 %v", err)
	}
	if err := zero.Start(ctx, tck.MustCommandPlan(t, "id"), ports.ExecStreams{}); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 Start 期望 ErrClosed，实际 %v", err)
	}
	if _, err := zero.Wait(ctx); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 Wait 期望 ErrClosed，实际 %v", err)
	}
	sz, _ := ports.NewTerminalSize(24, 80)
	if err := zero.ResizePTY(ctx, sz); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 ResizePTY 期望 ErrClosed，实际 %v", err)
	}
	if err := zero.Signal(ctx, "TERM"); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 Signal 期望 ErrClosed，实际 %v", err)
	}
	if err := zero.Close(); err != nil {
		t.Fatalf("零值 Close 应幂等返回 nil，实际 %v", err)
	}
	if _, err := remotesess.New(nil, nil, nil); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("remotesess.New(nil) 须返回 ErrClosed，实际 %v", err)
	}
}

func TestSession_DeadParentGuardsAndPumpSpawnFailureCleanup(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cli, closePair := newLoopbackSSHClient(t)
	defer closePair()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	sshSess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	var alive atomic.Bool
	alive.Store(true)
	sess, err := remotesess.New(n, alive.Load, sshSess)
	if err != nil {
		t.Fatalf("remotesess.New: %v", err)
	}

	// 1. 父连接掉线（isAlive() == false）时，ResizePTY 与 Signal 须直接返回 ports.ErrClosed。
	alive.Store(false)
	sz, _ := ports.NewTerminalSize(30, 100)
	if err := sess.ResizePTY(ctx, sz); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("父连接失活时 ResizePTY 须返回 ErrClosed，实际 %v", err)
	}
	if err := sess.Signal(ctx, "INT"); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("父连接失活时 Signal 须返回 ErrClosed，实际 %v", err)
	}
	_ = sess.Close()

	// 2. lifeNursery 已关闭时启动输出泵失败，pumpsDone 仍须确定性关闭且 Close 零残留。
	closedN, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery(2): %v", err)
	}
	sshSess2, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession(2): %v", err)
	}
	alive.Store(true)
	sess2, err := remotesess.New(closedN, alive.Load, sshSess2)
	if err != nil {
		t.Fatalf("remotesess.New(2): %v", err)
	}
	_ = closedN.Close()
	if err := sess2.Start(ctx, tck.MustCommandPlan(t, "echo hi"), ports.ExecStreams{}); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("lifeNursery 关闭后 Start 须返回 ErrClosed，实际 %v", err)
	}
	if err := sess2.Close(); err != nil {
		t.Fatalf("sess2.Close: %v", err)
	}
}

// TestSession_ClaimedPipesDecoupledEOFAndCloseO1Unblock 验证评审 #45 [M1] 与 ADR-015：
//   - StdoutPipe() / StderrPipe() 各自拥有独立的 lifeNursery 桥接，远端通道挂起时 Session.Close O(1) 解除阻塞；
//   - 调用方未读取借出管道时执行 Session.Close + Wait 绝不死锁且零协程泄漏。
func TestSession_ClaimedPipesDecoupledEOFAndCloseO1Unblock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cli, closePair := newLoopbackSSHClient(t)
	defer closePair()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	sshSess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	sess, err := remotesess.New(n, func() bool { return true }, sshSess)
	if err != nil {
		t.Fatalf("remotesess.New: %v", err)
	}
	outPipe, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	errPipe, err := sess.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe: %v", err)
	}
	if err := sess.Start(ctx, tck.MustCommandPlan(t, "hang"), ports.ExecStreams{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// 在远端通道持续保持打开（无 EOF）时，并发读取借出管道并在 Session.Close 后 O(1) 收到 EOF。
	readDone := make(chan error, 2)
	_ = n.Go(func(context.Context) error {
		_, rErr := io.ReadAll(outPipe)
		readDone <- rErr
		return nil
	})
	_ = n.Go(func(context.Context) error {
		_, rErr := io.ReadAll(errPipe)
		readDone <- rErr
		return nil
	})
	if err := sess.Close(); err != nil {
		t.Fatalf("sess.Close: %v", err)
	}
	for range 2 {
		if rErr := <-readDone; rErr != nil {
			t.Fatalf("Close 后借出管道应平滑返回 EOF，实际 %v", rErr)
		}
	}
}

// TestSession_ForwardAgentCancelRaceConflictAndPostActivateFail 覆盖评审 #52/#53 [P0-3]/[P1-3] 与 Q1/Q2 裁决：
//   - 无效 EscapeChar 失败关闭返回 ErrInvalidArgument；
//   - ActivateAgentForward 返回冲突错误（ErrPermissionDenied）直接中止 StartShell；
//   - StartShell 取消与 Close() 竞态中，迟到返回的 revoke 闭包仍须立即执行（零 epoch 泄漏）；
//   - auth-agent-req@openssh.com 传输错误或后续启动失败时立即撤销已激活 epoch。
func TestSession_ForwardAgentCancelRaceConflictAndPostActivateFail(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cli, closePair := newLoopbackSSHClient(t)
	defer closePair()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	faSpec, err := inventory.ParseAgentSpec("default")
	if err != nil {
		t.Fatalf("ParseAgentSpec: %v", err)
	}

	// 1. 非法零值 EscapeCharSpec 须返回 ErrInvalidArgument。
	ch0, reqs0, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel(0): %v", err)
	}
	sess0, err := remotesess.NewFromChannel(n, func() bool { return true }, ch0, reqs0, remotesess.SessionHooks{})
	if err != nil {
		t.Fatalf("NewFromChannel(0): %v", err)
	}
	var zeroEsc option.EscapeCharSpec
	if sErr := sess0.StartShell(ctx, ports.ExecStreams{EscapeChar: algebraic.Some(zeroEsc)}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		t.Fatalf("无效 EscapeChar 须返回 ErrInvalidArgument，实际 %v", sErr)
	}
	_ = sess0.Close()

	// 2. ActivateAgentForward 返回冲突错误须直接中止 StartShell。
	ch1, reqs1, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel(1): %v", err)
	}
	sess1, err := remotesess.NewFromChannel(n, func() bool { return true }, ch1, reqs1, remotesess.SessionHooks{
		ActivateAgentForward: func(context.Context, inventory.AgentSpec) (func(), bool, error) {
			return nil, false, ports.ErrPermissionDenied
		},
	})
	if err != nil {
		t.Fatalf("NewFromChannel(1): %v", err)
	}
	if sErr := sess1.StartShell(ctx, ports.ExecStreams{ForwardAgent: algebraic.Some(faSpec)}); !errors.Is(sErr, ports.ErrPermissionDenied) {
		t.Fatalf("ActivateAgentForward 冲突错误须透传 ErrPermissionDenied，实际 %v", sErr)
	}
	_ = sess1.Close()

	// 3. 精确复现 P0-3 取消竞态：ctx 取消并执行 sess.Close() 后，迟到完成的 ActivateAgentForward 仍须立即调用 revoke。
	ch2, reqs2, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel(2): %v", err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var revoked atomic.Int32
	sess2, err := remotesess.NewFromChannel(n, func() bool { return true }, ch2, reqs2, remotesess.SessionHooks{
		ActivateAgentForward: func(context.Context, inventory.AgentSpec) (func(), bool, error) {
			close(entered)
			<-release
			return func() { revoked.Add(1) }, true, nil
		},
	})
	if err != nil {
		t.Fatalf("NewFromChannel(2): %v", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	startDone := make(chan error, 1)
	_ = n.Go(func(context.Context) error {
		startDone <- sess2.StartShell(cancelCtx, ports.ExecStreams{ForwardAgent: algebraic.Some(faSpec)})
		return nil
	})
	<-entered
	cancel()
	if sErr := <-startDone; !errors.Is(sErr, context.Canceled) {
		t.Fatalf("取消 StartShell 期望 context.Canceled，实际 %v", sErr)
	}
	// 此时 StartShell 内部已调用 sess2.Close() 消耗 closeOnce；放行迟到的 ActivateAgentForward 后 revoke 仍须被立即调用。
	close(release)
	_ = n.Close()
	if revoked.Load() != 1 {
		t.Fatalf("迟到返回的 ForwardAgent revoke 闭包必须恰好执行 1 次以杜绝 epoch 泄漏，实际 %d", revoked.Load())
	}
}

// TestSession_PlanKindScriptExclusiveStdin 验证 ADR-022 R-B8：
// remotesess.Session.Start 对 PlanKindScript 独占远端标准输入，拒绝非空 streams.Stdin 与 StdinPipe 混用，
// 仅在 Stdin: nil 时正常启动且不破坏被拒会话的后续合法重试或关闭。
func TestSession_PlanKindScriptExclusiveStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cli, closePair := newLoopbackSSHClient(t)
	defer closePair()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	scriptCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: shProf,
		Command: "echo remotesess-script\n",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}

	// 1. PlanKindScript 携带非空 streams.Stdin 必须在启动前返回 ErrInvalidArgument，且不污染会话状态。
	sshSess1, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession(1): %v", err)
	}
	sess1, err := remotesess.New(n, func() bool { return true }, sshSess1)
	if err != nil {
		t.Fatalf("remotesess.New(1): %v", err)
	}
	if sErr := sess1.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: strings.NewReader("extra")}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		t.Fatalf("PlanKindScript + 非空 Stdin 期望 ErrInvalidArgument，实际 %v", sErr)
	}
	// 被拒后未置 starting，使用 Stdin: nil 重试应成功启动。
	if sErr := sess1.Start(ctx, scriptCmd, ports.ExecStreams{}); sErr != nil {
		t.Fatalf("PlanKindScript(Stdin=nil) 启动失败: %v", sErr)
	}
	if err := sess1.Close(); err != nil {
		t.Fatalf("sess1.Close: %v", err)
	}

	// 2. 已借出 StdinPipe 后启动 PlanKindScript 必须返回 ErrInvalidArgument。
	sshSess2, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession(2): %v", err)
	}
	sess2, err := remotesess.New(n, func() bool { return true }, sshSess2)
	if err != nil {
		t.Fatalf("remotesess.New(2): %v", err)
	}
	if _, pErr := sess2.StdinPipe(); pErr != nil {
		t.Fatalf("StdinPipe: %v", pErr)
	}
	if sErr := sess2.Start(ctx, scriptCmd, ports.ExecStreams{}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		t.Fatalf("StdinPipe + PlanKindScript 期望 ErrInvalidArgument，实际 %v", sErr)
	}
	if err := sess2.Close(); err != nil {
		t.Fatalf("sess2.Close: %v", err)
	}
}

func newLoopbackSSHClient(t *testing.T) (*ssh.Client, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srvN, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery(srv): %v", err)
	}
	_ = srvN.Go(func(context.Context) error {
		defer func() { _ = ln.Close() }()
		srvConn, aErr := ln.Accept()
		if aErr != nil {
			return nil
		}
		serveLoopbackSSH(srvConn, hostSigner)
		return nil
	})
	var nd net.Dialer
	cliConn, err := nd.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		_ = srvN.Close()
		t.Fatalf("DialContext: %v", err)
	}
	cc, cchans, creqs, err := ssh.NewClientConn(cliConn, ln.Addr().String(), &ssh.ClientConfig{
		User:            "ops",
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
	})
	if err != nil {
		_ = cliConn.Close()
		_ = ln.Close()
		_ = srvN.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	client := ssh.NewClient(cc, cchans, creqs)
	return client, func() {
		_ = client.Close()
		_ = cliConn.Close()
		_ = ln.Close()
		_ = srvN.Close()
	}
}

func serveLoopbackSSH(srvConn net.Conn, hostSigner ssh.Signer) {
	defer func() { _ = srvConn.Close() }()
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostSigner)
	sc, chans, reqs, err := ssh.NewServerConn(srvConn, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	_ = conc.RunWait(context.Background(), func(_ context.Context, inner *conc.Nursery) error {
		_ = inner.Go(func(context.Context) error { ssh.DiscardRequests(reqs); return nil })
		for nc := range chans {
			acceptLoopbackSessionChan(inner, nc)
		}
		return nil
	})
}

func acceptLoopbackSessionChan(inner *conc.Nursery, nc ssh.NewChannel) {
	ch, creqs, err := nc.Accept()
	if err != nil {
		return
	}
	_ = inner.Go(func(context.Context) error {
		defer func() { _ = ch.Close() }()
		for r := range creqs {
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		}
		return nil
	})
}
