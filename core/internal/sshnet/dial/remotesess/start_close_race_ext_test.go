package remotesess_test

import (
	"bytes"
	"context"
	"errors"
	"io"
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

type closeOnExecChannel struct {
	reqs        chan *ssh.Request
	closeOnce   sync.Once
	closedCh    chan struct{}
	onExec      func()
	stdoutReads atomic.Int32
	stderrReads atomic.Int32
}

var _ ssh.Channel = (*closeOnExecChannel)(nil)

func newCloseOnExecChannel() *closeOnExecChannel {
	return &closeOnExecChannel{
		reqs:     make(chan *ssh.Request),
		closedCh: make(chan struct{}),
	}
}

func (c *closeOnExecChannel) Read([]byte) (int, error) {
	c.stdoutReads.Add(1)
	<-c.closedCh
	return 0, io.EOF
}

func (c *closeOnExecChannel) Write(p []byte) (int, error) { return len(p), nil }
func (c *closeOnExecChannel) CloseWrite() error           { return nil }

func (c *closeOnExecChannel) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
		close(c.reqs)
	})
	return nil
}

func (c *closeOnExecChannel) SendRequest(name string, _ bool, _ []byte) (bool, error) {
	if name == "exec" && c.onExec != nil {
		c.onExec()
	}
	return true, nil
}

func (c *closeOnExecChannel) Stderr() io.ReadWriter { return closeOnExecStderr{ch: c} }

type closeOnExecStderr struct{ ch *closeOnExecChannel }

func (e closeOnExecStderr) Read([]byte) (int, error) {
	e.ch.stderrReads.Add(1)
	<-e.ch.closedCh
	return 0, io.EOF
}

func (closeOnExecStderr) Write(p []byte) (int, error) { return len(p), nil }

func TestSession_StartCloseDeterministicRaceNoPostClosePumps(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	t.Run("OutputPumps", func(t *testing.T) { verifyDeterministicStartCloseOutputPumps(t, ctx, n) })
	t.Run("ClaimedBridges", func(t *testing.T) { verifyDeterministicStartCloseClaimedBridges(t, ctx, n) })
}

func verifyDeterministicStartCloseOutputPumps(t *testing.T, ctx context.Context, n *conc.Nursery) {
	t.Helper()
	ch := newCloseOnExecChannel()
	sess, err := remotesess.NewFromChannel(n, func() bool { return true }, ch, ch.reqs, remotesess.SessionHooks{})
	if err != nil {
		t.Fatalf("NewFromChannel: %v", err)
	}
	ch.onExec = func() { _ = sess.Close() }

	var outBuf, errBuf bytes.Buffer
	startErr := sess.Start(ctx, tck.MustCommandPlan(t, "id"), ports.ExecStreams{
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	if !errors.Is(startErr, ports.ErrClosed) {
		t.Fatalf("Close 完成后 Start 必须返回 ErrClosed，实际 %v", startErr)
	}
	if ch.stdoutReads.Load() != 0 || ch.stderrReads.Load() != 0 {
		t.Fatalf("Close 完成后严禁启动输出泵协程: stdoutReads=%d stderrReads=%d", ch.stdoutReads.Load(), ch.stderrReads.Load())
	}
	if _, wErr := sess.Wait(ctx); !errors.Is(wErr, ports.ErrClosed) {
		t.Fatalf("已关闭会话 Wait 须返回 ErrClosed，实际 %v", wErr)
	}
}

func verifyDeterministicStartCloseClaimedBridges(t *testing.T, ctx context.Context, n *conc.Nursery) {
	t.Helper()
	ch := newCloseOnExecChannel()
	sess, err := remotesess.NewFromChannel(n, func() bool { return true }, ch, ch.reqs, remotesess.SessionHooks{})
	if err != nil {
		t.Fatalf("NewFromChannel: %v", err)
	}
	outPipe, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	errPipe, err := sess.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe: %v", err)
	}
	ch.onExec = func() { _ = sess.Close() }

	startErr := sess.Start(ctx, tck.MustCommandPlan(t, "id"), ports.ExecStreams{})
	if !errors.Is(startErr, ports.ErrClosed) {
		t.Fatalf("Close 完成后借出管道 Start 必须返回 ErrClosed，实际 %v", startErr)
	}
	if ch.stdoutReads.Load() != 0 || ch.stderrReads.Load() != 0 {
		t.Fatalf("Close 完成后严禁启动借出桥接协程: stdoutReads=%d stderrReads=%d", ch.stdoutReads.Load(), ch.stderrReads.Load())
	}
	if _, rErr := io.ReadAll(outPipe); rErr != nil {
		t.Fatalf("借出 stdoutPipe 须已平滑 EOF: %v", rErr)
	}
	if _, rErr := io.ReadAll(errPipe); rErr != nil {
		t.Fatalf("借出 stderrPipe 须已平滑 EOF: %v", rErr)
	}
}

func TestSession_ConcurrentStartAndCloseOutputsAndBridgesNoLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cli, closePair := newScriptedExitSSHClient(t, nil)
	defer closePair()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	cmd := tck.MustCommandPlan(t, "hang")
	for i := range 24 {
		runConcurrentStartCloseOnce(t, ctx, cli, n, cmd, i%2 == 1)
	}
}

func runConcurrentStartCloseOnce(
	t *testing.T,
	ctx context.Context,
	cli *ssh.Client,
	n *conc.Nursery,
	cmd execution.CommandPlan,
	claimBridges bool,
) {
	t.Helper()
	ch, reqs, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	sess, err := remotesess.NewFromChannel(n, func() bool { return true }, ch, reqs, remotesess.SessionHooks{})
	if err != nil {
		t.Fatalf("NewFromChannel: %v", err)
	}
	outPipe, errPipe, streams := prepareConcurrentStartStreams(t, sess, claimBridges)
	var wg sync.WaitGroup
	wg.Add(1)
	if gErr := n.Go(func(context.Context) error {
		defer wg.Done()
		_ = sess.Close()
		return nil
	}); gErr != nil {
		t.Fatalf("n.Go(Close): %v", gErr)
	}
	_ = sess.Start(ctx, cmd, streams)
	wg.Wait()
	_ = sess.Close()
	if claimBridges {
		_, _ = io.ReadAll(outPipe)
		_, _ = io.ReadAll(errPipe)
	}
}

func prepareConcurrentStartStreams(t *testing.T, sess *remotesess.Session, claimBridges bool) (io.Reader, io.Reader, ports.ExecStreams) {
	t.Helper()
	if !claimBridges {
		return nil, nil, ports.ExecStreams{Stdout: io.Discard, Stderr: io.Discard}
	}
	outPipe, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	errPipe, err := sess.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe: %v", err)
	}
	return outPipe, errPipe, ports.ExecStreams{}
}
