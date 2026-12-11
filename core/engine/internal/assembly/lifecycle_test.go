package assembly

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
)

func TestOpLifecycle_BeginOpReleaseIdempotent(t *testing.T) {
	lc := NewOpLifecycle()
	ctx := context.Background()

	runCtx1, release1, err := lc.BeginOp(ctx)
	if err != nil {
		t.Fatalf("BeginOp #1: %v", err)
	}
	runCtx2, release2, err := lc.BeginOp(ctx)
	if err != nil {
		t.Fatalf("BeginOp #2: %v", err)
	}

	waitCh := lc.BeginShutdown(nil)
	if waitCh == nil {
		t.Fatal("BeginShutdown with 2 inflight ops must return non-nil drainCh")
	}

	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range 8 {
			if gErr := n.Go(func(context.Context) error {
				release1()
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("conc.RunWait concurrent release1: %v", err)
	}
	release1()

	if runCtx1.Err() == nil {
		t.Fatal("runCtx1 must be canceled after release1")
	}
	if runCtx2.Err() != nil {
		t.Fatalf("runCtx2 must remain active while op2 is inflight: %v", runCtx2.Err())
	}
	select {
	case <-waitCh:
		t.Fatal("drainCh closed prematurely after double-release of op1 while op2 is still inflight")
	default:
	}

	release2()
	release2()

	drainCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := lc.WaitDrain(drainCtx, waitCh); err != nil {
		t.Fatalf("WaitDrain after all releases: %v", err)
	}
	if _, _, err := lc.BeginOp(ctx); !errors.Is(err, engineutil.ErrEngineClosed) {
		t.Fatalf("BeginOp after shutdown = %v, want ErrEngineClosed", err)
	}
}

func TestOpLifecycle_ZeroAndCancelBridge(t *testing.T) {
	var zero OpLifecycle
	var nilCtx context.Context
	if !zero.IsClosed() {
		t.Fatal("zero OpLifecycle must report closed")
	}
	if _, _, err := zero.BeginOp(context.Background()); !errors.Is(err, engineutil.ErrEngineNotInitialized) {
		t.Fatalf("zero BeginOp = %v, want ErrEngineNotInitialized", err)
	}
	lc := NewOpLifecycle()
	if _, _, err := lc.BeginOp(nilCtx); !errors.Is(err, engineutil.ErrNilContext) {
		t.Fatalf("BeginOp(nil) = %v, want ErrNilContext", err)
	}
	runCtx, release, err := lc.BeginOp(context.Background())
	if err != nil {
		t.Fatalf("BeginOp: %v", err)
	}
	cause := errors.New("shutdown-root")
	lc.Cancel(cause)
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("runCtx did not observe root Cancel")
	}
	if !errors.Is(context.Cause(runCtx), cause) {
		t.Fatalf("context.Cause(runCtx) = %v, want %v", context.Cause(runCtx), cause)
	}
	release()
	release()
}
