package credutil_test

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestGCUnreferencedOnGraph_DeletedRetainedMissingAndFault(t *testing.T) {
	ctx := context.Background()
	rng := sim.NewSeededRand(20261207)
	v := sim.NewSimVault(rng)

	rInGraph := mustRef(t, "offline", "in-graph")
	rPending := mustRef(t, "offline", "in-pending")
	rFree := mustRef(t, "offline", "free-1")
	rMissing := mustRef(t, "offline", "missing-1")

	g := buildProfileOnlySecretGraph(t, rInGraph, []string{"offline"})
	for _, ref := range []secret.Ref{rInGraph, rPending, rFree} {
		if err := secret.WithBytes([]byte("val-"+ref.Item()), func(box *secret.SecretBox) error {
			return v.PutAndVerify(ctx, ref, box)
		}); err != nil {
			t.Fatalf("PutAndVerify(%s): %v", ref, err)
		}
	}

	pending := []inventory.PendingSecretRef{{OwnerID: "lease:1", Ref: rPending}}
	res, err := credutil.GCUnreferencedOnGraph(ctx, v, g, []secret.Ref{rFree, rInGraph, rPending, rMissing, rFree}, pending)
	if err != nil {
		t.Fatalf("GCUnreferencedOnGraph: %v", err)
	}
	if len(res.Deleted) != 1 || !res.Deleted[0].Equal(rFree) {
		t.Fatalf("Deleted 期望 [%s]，实际=%v", rFree, res.Deleted)
	}
	if len(res.Retained) != 2 {
		t.Fatalf("Retained 期望 2 项，实际=%+v", res.Retained)
	}
	if len(res.Missing) != 1 || !res.Missing[0].Equal(rMissing) {
		t.Fatalf("Missing 期望 [%s]，实际=%v", rMissing, res.Missing)
	}

	var zeroRef secret.Ref
	if _, err := credutil.GCUnreferencedOnGraph(ctx, v, g, []secret.Ref{zeroRef}, nil); !errors.Is(err, credutil.ErrInvalidRequest) {
		t.Fatalf("无效候选期望 ErrInvalidRequest，实际=%v", err)
	}
	rErr := mustRef(t, "offline", "del-err")
	if err := secret.WithBytes([]byte("v"), func(box *secret.SecretBox) error { return v.PutAndVerify(ctx, rErr, box) }); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	v.Faults().InjectOnce("vault.delete", io.ErrUnexpectedEOF)
	if _, err := credutil.GCUnreferencedOnGraph(ctx, v, g, []secret.Ref{rErr}, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("vault.delete 故障期望 ErrUnexpectedEOF，实际=%v", err)
	}
	if err := v.WithSecret(ctx, rFree, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("rFree 应已被删除，实际=%v", err)
	}
}
