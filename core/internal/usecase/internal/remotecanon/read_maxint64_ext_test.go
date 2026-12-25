package remotecanon_test

import (
	"bytes"
	"context"
	"math"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestReadBoundedFile_MaxInt64NoZeroTruncation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	p, err := pathalg.ParseRemotePath("/data.txt")
	if err != nil {
		t.Fatal(err)
	}
	const want = "maxint64-remotecanon-content"
	ws, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	if _, err := rfs.WriteFileAtomic(ctx, p, ws, bytes.NewReader([]byte(want))); err != nil {
		t.Fatal(err)
	}
	lim, err := ports.NewReadLimits(math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	_, got, _, err := remotecanon.ReadBoundedFile(ctx, rfs, p, lim)
	if err != nil {
		t.Fatalf("ReadBoundedFile(MaxInt64) = %v, want nil", err)
	}
	if string(got) != want {
		t.Fatalf("ReadBoundedFile(MaxInt64) = %q, want %q", string(got), want)
	}
	_, gotReg, _, err := remotecanon.ReadBoundedRegularFile(ctx, rfs, p, lim)
	if err != nil {
		t.Fatalf("ReadBoundedRegularFile(MaxInt64) = %v, want nil", err)
	}
	if string(gotReg) != want {
		t.Fatalf("ReadBoundedRegularFile(MaxInt64) = %q, want %q", string(gotReg), want)
	}
}

func TestReadChunkExactAndHashRemoteStage_InvalidNonPositiveArgs(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	p, _ := pathalg.ParseRemotePath("/stage.part")
	ws, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	if _, err := rfs.WriteFileAtomic(ctx, p, ws, bytes.NewReader([]byte("abcd"))); err != nil {
		t.Fatal(err)
	}
	if _, err := remotecanon.ReadChunkExact(ctx, rfs, p, 0, -1); err == nil {
		t.Fatal("ReadChunkExact(want=-1) must fail closed without panic")
	}
	if _, err := remotecanon.HashRemoteStage(ctx, rfs, algebraic.Some(p), 4, 0, ports.ErrInvalidArgument); err == nil {
		t.Fatal("HashRemoteStage(chunkSize=0) must fail closed without infinite loop")
	}
	if _, err := remotecanon.HashRemoteStage(ctx, rfs, algebraic.Some(p), 4, -8, ports.ErrInvalidArgument); err == nil {
		t.Fatal("HashRemoteStage(chunkSize=-8) must fail closed without panic")
	}
}
