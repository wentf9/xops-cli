package remotesess_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/remotesess"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// blockingContextReader 模拟绑定控制终端的 ports.ContextReader：先返回预设首块，随后阻塞直至 ctx 取消。
type blockingContextReader struct {
	mu           sync.Mutex
	initial      []byte
	enteredOnce  sync.Once
	enteredCh    chan struct{}
	canceled     atomic.Bool
	readReturned atomic.Bool
}

var _ ports.ContextReader = (*blockingContextReader)(nil)

func newBlockingContextReader(initial []byte) *blockingContextReader {
	return &blockingContextReader{
		initial:   bytes.Clone(initial),
		enteredCh: make(chan struct{}),
	}
}

func (r *blockingContextReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

func (r *blockingContextReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		r.canceled.Store(true)
		r.readReturned.Store(true)
		return 0, err
	}
	r.mu.Lock()
	if len(r.initial) > 0 {
		n := copy(p, r.initial)
		r.initial = r.initial[n:]
		r.mu.Unlock()
		return n, nil
	}
	r.mu.Unlock()

	r.enteredOnce.Do(func() { close(r.enteredCh) })
	<-ctx.Done()
	r.canceled.Store(true)
	r.readReturned.Store(true)
	return 0, ctx.Err()
}

// TestSession_CancelableStdinExitsImmediatelyOnRemoteExit 验证 remotesess.Session 在消费
// ports.ContextReader 时，无论通过 NewFromChannel 还是 legacy New 路径，远端退出后 Wait()
// 均立即唤醒并等待 stdin 泵确定性收敛（零阻塞、零协程泄漏）。
func TestSession_CancelableStdinExitsImmediatelyOnRemoteExit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	release := make(chan struct{})
	cli, closePair := newScriptedExitSSHClient(t, release)
	defer closePair()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	t.Run("ChannelSession_RemoteExit", func(t *testing.T) {
		ch, reqs, oErr := cli.OpenChannel("session", nil)
		if oErr != nil {
			t.Fatalf("OpenChannel: %v", oErr)
		}
		sess, sErr := remotesess.NewFromChannel(n, func() bool { return true }, ch, reqs, remotesess.SessionHooks{})
		if sErr != nil {
			t.Fatalf("NewFromChannel: %v", sErr)
		}
		verifyCancelableStdinRemoteExit(t, ctx, sess, release)
	})

	t.Run("LegacySession_RemoteExit", func(t *testing.T) {
		sshSess, oErr := cli.NewSession()
		if oErr != nil {
			t.Fatalf("NewSession: %v", oErr)
		}
		sess, sErr := remotesess.New(n, func() bool { return true }, sshSess)
		if sErr != nil {
			t.Fatalf("remotesess.New: %v", sErr)
		}
		verifyCancelableStdinRemoteExit(t, ctx, sess, nil)
	})
}

func verifyCancelableStdinRemoteExit(t *testing.T, ctx context.Context, sess *remotesess.Session, gate chan struct{}) {
	t.Helper()
	defer func() { _ = sess.Close() }()

	cr := newBlockingContextReader([]byte("prefix"))
	var outBuf bytes.Buffer
	cmdName := "quick-exit"
	if gate != nil {
		cmdName = "gated-exit"
	}
	if err := sess.Start(ctx, tck.MustCommandPlan(t, cmdName), ports.ExecStreams{
		Stdin:  cr,
		Stdout: &outBuf,
	}); err != nil {
		t.Fatalf("Start(%s): %v", cmdName, err)
	}
	if gate != nil {
		// 等待 stdin 泵确定性进入阻塞 ReadContext 后再放行远端退出，证明 Wait() 主动唤醒而非巧合早退。
		select {
		case <-cr.enteredCh:
		case <-ctx.Done():
			t.Fatalf("等待 ReadContext 阻塞超时: %v", ctx.Err())
		}
		close(gate)
	}

	out, err := sess.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait(%s): %v", cmdName, err)
	}
	if comp, ok := out.(*execution.OutcomeCompleted); !ok || !comp.Succeeded() {
		t.Fatalf("期望 OutcomeCompleted(0)，实际 %#v", out)
	}
	if outBuf.String() != "remote-done\n" {
		t.Fatalf("stdout = %q, 期望 %q", outBuf.String(), "remote-done\n")
	}
	if gate != nil && (!cr.canceled.Load() || !cr.readReturned.Load()) {
		t.Fatalf("Wait 返回前须确定性取消并收敛 ContextReader: canceled=%v returned=%v", cr.canceled.Load(), cr.readReturned.Load())
	}
}

// TestSession_CancelableStdinConvergesOnCloseAndWaitCancel 验证命令持续挂起时，
// Session.Close() 与 Wait(ctx) 取消均能确定性唤醒并收敛 ContextReader 标准输入泵（零泄漏）。
func TestSession_CancelableStdinConvergesOnCloseAndWaitCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, closePair := newScriptedExitSSHClient(t, nil)
	defer closePair()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	t.Run("CloseUnblocksCancelableStdin", func(t *testing.T) {
		verifyCloseUnblocksCancelableStdin(t, ctx, cli, n)
	})
	t.Run("WaitCancelUnblocksCancelableStdin", func(t *testing.T) {
		verifyWaitCancelUnblocksCancelableStdin(t, ctx, cli, n)
	})
	t.Run("ConcurrentStartAndCloseNoLeak", func(t *testing.T) {
		verifyConcurrentStartAndCloseCancelableStdinNoLeak(t, ctx, cli, n)
	})
}

func verifyConcurrentStartAndCloseCancelableStdinNoLeak(t *testing.T, ctx context.Context, cli *ssh.Client, n *conc.Nursery) {
	t.Helper()
	cmd := tck.MustCommandPlan(t, "hang")
	for range 12 {
		ch, reqs, err := cli.OpenChannel("session", nil)
		if err != nil {
			t.Fatalf("OpenChannel: %v", err)
		}
		sess, err := remotesess.NewFromChannel(n, func() bool { return true }, ch, reqs, remotesess.SessionHooks{})
		if err != nil {
			t.Fatalf("NewFromChannel: %v", err)
		}
		cr := newBlockingContextReader(nil)
		var wg sync.WaitGroup
		wg.Add(1)
		_ = n.Go(func(context.Context) error {
			defer wg.Done()
			_ = sess.Close()
			return nil
		})
		_ = sess.Start(ctx, cmd, ports.ExecStreams{Stdin: cr})
		wg.Wait()
		_ = sess.Close()
	}
}

func startHangingChannelSessionWithCancelableStdin(
	t *testing.T,
	ctx context.Context,
	cli *ssh.Client,
	n *conc.Nursery,
) (*remotesess.Session, *blockingContextReader) {
	t.Helper()
	ch, reqs, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	sess, err := remotesess.NewFromChannel(n, func() bool { return true }, ch, reqs, remotesess.SessionHooks{})
	if err != nil {
		t.Fatalf("NewFromChannel: %v", err)
	}
	cr := newBlockingContextReader(nil)
	if err := sess.Start(ctx, tck.MustCommandPlan(t, "hang"), ports.ExecStreams{Stdin: cr}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	select {
	case <-cr.enteredCh:
	case <-ctx.Done():
		t.Fatalf("等待 ReadContext 阻塞超时: %v", ctx.Err())
	}
	return sess, cr
}

func verifyCloseUnblocksCancelableStdin(t *testing.T, ctx context.Context, cli *ssh.Client, n *conc.Nursery) {
	t.Helper()
	sess, cr := startHangingChannelSessionWithCancelableStdin(t, ctx, cli, n)
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !cr.canceled.Load() || !cr.readReturned.Load() {
		t.Fatalf("Close 返回前须收敛 ContextReader: canceled=%v returned=%v", cr.canceled.Load(), cr.readReturned.Load())
	}
}

func verifyWaitCancelUnblocksCancelableStdin(t *testing.T, ctx context.Context, cli *ssh.Client, n *conc.Nursery) {
	t.Helper()
	sess, cr := startHangingChannelSessionWithCancelableStdin(t, ctx, cli, n)
	defer func() { _ = sess.Close() }()
	waitCtx, cancelWait := context.WithCancel(ctx)
	cancelWait()
	if _, wErr := sess.Wait(waitCtx); !errors.Is(wErr, context.Canceled) {
		t.Fatalf("取消 Wait 期望 context.Canceled，实际 %v", wErr)
	}
	if !cr.canceled.Load() || !cr.readReturned.Load() {
		t.Fatalf("Wait 取消返回前须收敛 ContextReader: canceled=%v returned=%v", cr.canceled.Load(), cr.readReturned.Load())
	}
}

func newScriptedExitSSHClient(t *testing.T, gate <-chan struct{}) (*ssh.Client, func()) {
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
		serveScriptedExitSSH(srvConn, hostSigner, gate)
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

func serveScriptedExitSSH(srvConn net.Conn, hostSigner ssh.Signer, gate <-chan struct{}) {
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
			acceptScriptedSessionChan(inner, nc, gate)
		}
		return nil
	})
}

func acceptScriptedSessionChan(inner *conc.Nursery, nc ssh.NewChannel, gate <-chan struct{}) {
	ch, creqs, err := nc.Accept()
	if err != nil {
		return
	}
	_ = inner.Go(func(context.Context) error {
		defer func() { _ = ch.Close() }()
		for r := range creqs {
			if r.Type == "exec" {
				var payload struct{ Command string }
				_ = ssh.Unmarshal(r.Payload, &payload)
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				handleScriptedExec(ch, payload.Command, gate)
				return nil
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		}
		return nil
	})
}

func handleScriptedExec(ch ssh.Channel, cmd string, gate <-chan struct{}) {
	switch cmd {
	case "gated-exit":
		if gate != nil {
			<-gate
		}
		_, _ = io.WriteString(ch, "remote-done\n")
		var status [4]byte
		binary.BigEndian.PutUint32(status[:], 0)
		_, _ = ch.SendRequest("exit-status", false, status[:])
	case "quick-exit":
		_, _ = io.WriteString(ch, "remote-done\n")
		var status [4]byte
		binary.BigEndian.PutUint32(status[:], 0)
		_, _ = ch.SendRequest("exit-status", false, status[:])
	default:
		// hang 模式保持打开直至客户端关闭通道。
		_, _ = io.Copy(io.Discard, ch)
	}
}
