package tckutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

// VerifyRootLockingContract 验证沙箱内独占/共享旁路锁的参数守卫、持锁截断读写、非阻塞竞争与取消契约。
func VerifyRootLockingContract(t *testing.T, fsPort ports.ScopedRootFS, dir pathalg.LocalDir) {
	t.Helper()
	lockRel, err := pathalg.ParseLocalRootedDest("proc-01.lock")
	RequireNoErr(t, err, "ParseLocalRootedDest(lock)")
	missingLock, err := pathalg.ParseLocalRootedDest("missing-no-create.lock")
	RequireNoErr(t, err, "ParseLocalRootedDest(missingLock)")
	ctx := context.Background()
	err = fsPort.WithRoot(dir, func(root ports.RootHandle) error {
		verifyLockGuardsAndWriteTruncate(t, ctx, root, lockRel, missingLock)
		return nil
	})
	RequireNoErr(t, err, "WithRoot(LockWriteTruncate)")
	verifyExclusiveLockContention(t, ctx, fsPort, dir, lockRel)
	verifySharedLockConcurrency(t, ctx, fsPort, dir, lockRel)
	err = fsPort.WithRoot(dir, func(root ports.RootHandle) error {
		return root.Remove(lockRel)
	})
	RequireNoErr(t, err, "锁释放后 Remove")
}

func verifyLockGuardsAndWriteTruncate(t *testing.T, ctx context.Context, root ports.RootHandle, lockRel, missingLock pathalg.LocalRootedDest) {
	t.Helper()
	var nilCtx context.Context
	RequireErrIs(t, root.WithLockedFile(nilCtx, lockRel, ports.LockExclusive, true, 0o600, func(ports.LockedFile) error { return nil }), ports.ErrNilContext, "WithLockedFile(nil ctx)")
	RequireErrIs(t, root.WithLockedFile(ctx, lockRel, ports.LockExclusive, true, 0o600, nil), ports.ErrNilCallback, "WithLockedFile(nil fn)")
	RequireErr(t, root.WithLockedFile(ctx, lockRel, ports.LockModeInvalid, true, 0o600, func(ports.LockedFile) error { return nil }), "WithLockedFile(invalid mode)")
	_, err := root.TryWithLockedFile(lockRel, ports.LockExclusive, true, 0o600, nil)
	RequireErrIs(t, err, ports.ErrNilCallback, "TryWithLockedFile(nil fn)")
	_, err = root.TryWithLockedFile(lockRel, ports.LockModeInvalid, true, 0o600, func(ports.LockedFile) error { return nil })
	RequireErr(t, err, "TryWithLockedFile(invalid mode)")
	_, err = root.TryWithLockedFile(missingLock, ports.LockExclusive, false, 0o600, func(ports.LockedFile) error { return nil })
	RequireErrIs(t, err, ports.ErrNotFound, "TryWithLockedFile(create=false, missing)")
	err = root.WithLockedFile(ctx, lockRel, ports.LockExclusive, true, 0o600, func(lf ports.LockedFile) error {
		_, wErr := lf.Write([]byte("+op-1\n-op-1\n"))
		RequireNoErr(t, wErr, "LockedFile.Write")
		_, sErr := lf.Seek(0, io.SeekStart)
		RequireNoErr(t, sErr, "LockedFile.Seek")
		raw, rErr := io.ReadAll(lf)
		RequireNoErr(t, rErr, "LockedFile.ReadAll")
		RequireTrue(t, bytes.Equal(raw, []byte("+op-1\n-op-1\n")), "持锁读写内容不匹配")
		st, stErr := lf.Stat()
		RequireNoErr(t, stErr, "LockedFile.Stat")
		RequireTrue(t, st.IsValid() && st.Size() == int64(len(raw)), "LockedFile.Stat 大小不匹配")
		RequireNoErr(t, lf.Truncate(0), "Truncate(0)")
		return lf.Sync()
	})
	RequireNoErr(t, err, "WithLockedFile(WriteTruncate)")
}

func verifyExclusiveLockContention(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, dir pathalg.LocalDir, lockRel pathalg.LocalRootedDest) {
	t.Helper()
	err := fsPort.WithRoot(dir, func(root ports.RootHandle) error {
		var skipped atomic.Int32
		wErr := root.WithLockedFile(ctx, lockRel, ports.LockExclusive, true, 0o600, func(ports.LockedFile) error {
			return runLockContentionPeers(ctx, fsPort, dir, lockRel, &skipped)
		})
		RequireNoErr(t, wErr, "独占锁竞争闭包")
		RequireTrue(t, skipped.Load() == 1, "持锁期间 TryWithLockedFile 必须非阻塞返回 (false, nil)")
		return nil
	})
	RequireNoErr(t, err, "独占锁非阻塞探活与取消契约")
}

func runLockContentionPeers(ctx context.Context, fsPort ports.ScopedRootFS, dir pathalg.LocalDir, lockRel pathalg.LocalRootedDest, skipped *atomic.Int32) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			return probePeerLock(fsPort, dir, lockRel, ports.LockExclusive, false, skipped)
		}); err != nil {
			return err
		}
		return n.Go(func(c context.Context) error {
			return probeCanceledLock(c, fsPort, dir, lockRel)
		})
	})
}

func probeCanceledLock(ctx context.Context, fsPort ports.ScopedRootFS, dir pathalg.LocalDir, lockRel pathalg.LocalRootedDest) error {
	return fsPort.WithRoot(dir, func(peer ports.RootHandle) error {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		lErr := peer.WithLockedFile(cctx, lockRel, ports.LockExclusive, false, 0o600, func(ports.LockedFile) error { return nil })
		if !errors.Is(lErr, context.Canceled) {
			if lErr == nil {
				return errors.New("WithLockedFile(canceled ctx) 返回 nil，期望 context.Canceled")
			}
			return fmt.Errorf("WithLockedFile(canceled ctx) = %w, 期望 context.Canceled", lErr)
		}
		return nil
	})
}

func verifySharedLockConcurrency(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, dir pathalg.LocalDir, lockRel pathalg.LocalRootedDest) {
	t.Helper()
	err := fsPort.WithRoot(dir, func(root ports.RootHandle) error {
		var sharedOK, exclBlocked atomic.Int32
		wErr := root.WithLockedFile(ctx, lockRel, ports.LockShared, false, 0o600, func(ports.LockedFile) error {
			return runSharedLockPeers(ctx, fsPort, dir, lockRel, &sharedOK, &exclBlocked)
		})
		RequireNoErr(t, wErr, "共享锁并发验证闭包")
		RequireTrue(t, sharedOK.Load() == 1 && exclBlocked.Load() == 1, "LockShared 须允许并发共享锁且互斥独占锁")
		return nil
	})
	RequireNoErr(t, err, "共享锁并发契约")
}

func runSharedLockPeers(ctx context.Context, fsPort ports.ScopedRootFS, dir pathalg.LocalDir, lockRel pathalg.LocalRootedDest, sharedOK, exclBlocked *atomic.Int32) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			return probePeerLock(fsPort, dir, lockRel, ports.LockShared, true, sharedOK)
		}); err != nil {
			return err
		}
		return n.Go(func(context.Context) error {
			return probePeerLock(fsPort, dir, lockRel, ports.LockExclusive, false, exclBlocked)
		})
	})
}

func probePeerLock(fsPort ports.ScopedRootFS, dir pathalg.LocalDir, lockRel pathalg.LocalRootedDest, mode ports.LockMode, wantAcq bool, counter *atomic.Int32) error {
	return fsPort.WithRoot(dir, func(peer ports.RootHandle) error {
		acq, err := peer.TryWithLockedFile(lockRel, mode, false, 0o600, func(ports.LockedFile) error { return nil })
		if err == nil && acq == wantAcq {
			counter.Add(1)
		}
		return err
	})
}
