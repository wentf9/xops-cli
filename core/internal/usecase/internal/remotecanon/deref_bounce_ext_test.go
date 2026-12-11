package remotecanon_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestDereferenceRemoteSymlink_BounceBackBoundedByMaxHops(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	bounce := 0
	var lastBounce string
	rfs := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			if p.String() == "." {
				return mustPath(t, "/work"), nil
			}
			bounce++
			lastBounce = fmt.Sprintf("/work/bounce_%d", bounce)
			return mustPath(t, lastBounce), nil
		},
		lstatFn: func(_ context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
			if p.String() == lastBounce {
				lastBounce = ""
				return mustSymlinkStat(t, p.String(), now, uint64(bounce)), nil
			}
			return mustRegStat(t, p.String(), 4, now, true, uint64(bounce+1000)), nil
		},
	}
	ns, err := remotecanon.ProbeNamespace(ctx, rfs, ports.ErrInvalidArgument)
	if err != nil {
		t.Fatalf("ProbeNamespace: %v", err)
	}
	_, _, err = remotecanon.DereferenceRemoteSymlink(ctx, rfs, ns, mustPath(t, "/work/start"), testSentinels())
	if !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("无界回弹期望 ErrSymlinkRejected，实际=%v (bounce=%d)", err, bounce)
	}
	if bounce != pathalg.MaxSymlinkHops+1 {
		t.Fatalf("回弹次数期望精确终止于 MaxSymlinkHops+1 (%d)，实际=%d", pathalg.MaxSymlinkHops+1, bounce)
	}
}

func TestDereferenceRemoteSymlink_NonAbsRealPathFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

	rfs := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			if p.String() == "." {
				return mustPath(t, "/work"), nil
			}
			rel, err := pathalg.ParseRemotePath("rel/target.txt")
			if err != nil {
				t.Fatalf("ParseRemotePath: %v", err)
			}
			return rel, nil
		},
		lstatFn: func(_ context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
			return mustRegStat(t, p.String(), 4, now, true, 99), nil
		},
	}
	ns, err := remotecanon.ProbeNamespace(ctx, rfs, ports.ErrInvalidArgument)
	if err != nil {
		t.Fatalf("ProbeNamespace: %v", err)
	}
	_, _, err = remotecanon.DereferenceRemoteSymlink(ctx, rfs, ns, mustPath(t, "/work/file.txt"), testSentinels())
	if !errors.Is(err, ports.ErrInvalidArgument) || !i18n.HasErrorID(err, i18n.KeyUCTransferRemoteAbs) {
		t.Fatalf("非绝对 RealPath 期望 ErrInvalidArgument+KeyUCTransferRemoteAbs，实际=%v", err)
	}
}
