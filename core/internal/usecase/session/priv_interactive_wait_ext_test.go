package session_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type delayedWaitEscalator struct {
	releaseWait <-chan struct{}
	exitCode    int32
	waitEntered chan struct{}
	waitCalled  atomic.Bool
}

func (*delayedWaitEscalator) RunPrivileged(
	context.Context, ports.SessionOpener, ports.PrivilegeRequest, *secret.SecretBox, ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	return nil, ports.ErrUnsupported
}

func (e *delayedWaitEscalator) OpenPrivilegedStream(
	context.Context,
	//xops:borrowed
	ports.SessionOpener,
	ports.PrivilegeStreamRequest,
	//xops:borrowed
	*secret.SecretBox,
	ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	return nil, ports.ErrUnsupported
}

//xops:syncclosure
func (e *delayedWaitEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	_ ports.PrivilegeStreamRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	_ ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()
	h := &delayedWaitStreamHandle{
		owner: e,
		inBuf: &syncMemWriteCloser{},
		outR:  bytes.NewReader([]byte("elevated-out\n")),
		errR:  bytes.NewReader(nil),
	}
	if cbErr := fn(ctx, h); cbErr != nil {
		return nil, cbErr
	}
	if !e.waitCalled.Load() {
		return execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "priv_stream_closed_by_callback", "callback returned before wait")
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(e.exitCode), false)
}

type delayedWaitStreamHandle struct {
	owner *delayedWaitEscalator
	inBuf *syncMemWriteCloser
	outR  io.Reader
	errR  io.Reader
}

func (h *delayedWaitStreamHandle) Stdin() io.WriteCloser                             { return h.inBuf }
func (h *delayedWaitStreamHandle) Stdout() io.Reader                                 { return h.outR }
func (h *delayedWaitStreamHandle) Stderr() io.Reader                                 { return h.errR }
func (*delayedWaitStreamHandle) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*delayedWaitStreamHandle) Signal(context.Context, string) error                { return nil }

func (h *delayedWaitStreamHandle) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	h.owner.waitCalled.Store(true)
	select {
	case h.owner.waitEntered <- struct{}{}:
	default:
	}
	select {
	case <-h.owner.releaseWait:
		return execution.NewOutcomeCompleted(execution.NewExitCode(h.owner.exitCode), false)
	case <-ctx.Done():
		unk, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "canceled", "context canceled")
		return unk, ctx.Err()
	}
}

func TestInteractiveSSH_PrivilegedStreamAwaitsDelayedWaitAndCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})

	connPlan := mustTestPlan(t, "")
	releaseCh := make(chan struct{})
	enteredCh := make(chan struct{}, 1)
	esc := &delayedWaitEscalator{releaseWait: releaseCh, exitCode: 42, waitEntered: enteredCh}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: esc})
	defer cleanup()

	var stdout, stderr bytes.Buffer
	var gotOut execution.ExecutionOutcome
	var gotErr error
	if err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			gotOut, gotErr = rig.svc.Interactive(c, ucsess.InteractiveRequest{
				Plan:            connPlan,
				NodeID:          "priv-wait-node",
				PrivilegePolicy: algebraic.Some(sudoPol),
				Stdin:           bytes.NewReader(nil),
				Stdout:          &stdout,
				Stderr:          &stderr,
			})
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(_ context.Context) error {
			<-enteredCh
			close(releaseCh)
			return nil
		})
	}); err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if gotErr != nil || !esc.waitCalled.Load() {
		t.Fatalf("延迟 exit-status 必须经 stream.Wait 收敛无错返回: err=%v waitCalled=%v", gotErr, esc.waitCalled.Load())
	}
	comp, ok := gotOut.(*execution.OutcomeCompleted)
	if !ok {
		t.Fatalf("期望 OutcomeCompleted(42)，实际=%T (%v)", gotOut, gotOut)
	}
	if code, okCode := comp.Status().(*execution.ExitCode); !okCode {
		t.Fatalf("退出状态类型失配: got=%T", comp.Status())
	} else if cVal, okVal := code.Code(); !okVal || cVal != 42 {
		t.Fatalf("退出码失配: ok=%v got=%d, want 42", okVal, cVal)
	}

	neverRelease := make(chan struct{})
	enteredCancel := make(chan struct{}, 1)
	escCancel := &delayedWaitEscalator{releaseWait: neverRelease, exitCode: 0, waitEntered: enteredCancel}
	rig2, cleanup2 := newP2SessRig(t, p2SessRigOpts{profile: gate.PolicyProfileDirectOperator, escalator: escCancel})
	defer cleanup2()

	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var cancelErr error
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error {
			_, cancelErr = rig2.svc.Interactive(cancelCtx, ucsess.InteractiveRequest{
				Plan:            connPlan,
				NodeID:          "priv-cancel-node",
				PrivilegePolicy: algebraic.Some(sudoPol),
				Stdin:           bytes.NewReader(nil),
				Stdout:          &bytes.Buffer{},
				Stderr:          &bytes.Buffer{},
			})
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(_ context.Context) error {
			<-enteredCancel
			cancel()
			return nil
		})
	}); err != nil {
		t.Fatalf("conc.RunWait(cancel): %v", err)
	}
	if !errors.Is(cancelErr, context.Canceled) {
		t.Fatalf("取消阻塞中的 stream.Wait 期望 context.Canceled，实际=%v", cancelErr)
	}
}
