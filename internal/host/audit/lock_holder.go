package audit

import (
	"io"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type lockLogWriterState struct {
	confirmedOffset int64
	offsetKnown     bool
	needNewline     bool
}

func (s *FileSink) runLockHolder(readyCh chan<- error) error {
	defer close(s.doneCh)
	readySent := false
	signalReady := func(err error) {
		if !readySent {
			readySent = true
			readyCh <- err
		}
	}
	err := s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		return s.holdProcessLockInRoot(root, signalReady)
	})
	signalReady(err)
	return err
}

func (s *FileSink) holdProcessLockInRoot(root ports.RootHandle, signalReady func(error)) error {
	var cleanShutdown bool
	acquired, err := root.TryWithLockedFile(s.lockDest, ports.LockExclusive, true, auditFilePerm, func(lf ports.LockedFile) error {
		st, stErr := lf.Stat()
		if stErr != nil {
			signalReady(stErr)
			return stErr
		}
		if st.Size() > 0 {
			unreconciledErr := i18n.EF(ports.ErrAlreadyExists, i18n.KeyHostAuditUnreconciledLock, i18n.BoundStr("path", s.lockDest.String()))
			signalReady(unreconciledErr)
			return unreconciledErr
		}
		if rErr := truncateAndRewind(lf); rErr != nil {
			signalReady(rErr)
			return rErr
		}
		signalReady(nil)
		cleanShutdown = true
		return s.serveLockCommands(lf)
	})
	if err != nil {
		signalReady(err)
		return err
	}
	if !acquired {
		signalReady(ports.ErrLockBusy)
		return nil
	}
	if !cleanShutdown || !s.cleanClose.Load() {
		return nil
	}
	if _, rmErr := osfs.RemoveLockedFileSafely(root, s.lockDest); rmErr != nil {
		return rmErr
	}
	return nil
}

func (s *FileSink) serveLockCommands(lf ports.LockedFile) error {
	state := &lockLogWriterState{confirmedOffset: 0, offsetKnown: true}
	for {
		select {
		case cmd := <-s.cmdCh:
			cmd.reply <- applyLockCommand(lf, cmd, state)
		case <-s.closeCh:
			if s.cleanClose.Load() {
				return truncateAndRewind(lf)
			}
			return lf.Sync()
		}
	}
}

func applyLockCommand(lf ports.LockedFile, cmd lockCommand, st *lockLogWriterState) lockCommandResult {
	if cmd.kind == lockCmdCompact {
		compacted, err := compactLockWithRetained(lf, st, cmd.retainOps)
		return lockCommandResult{err: err, truncated: compacted}
	}
	if err := reanchorLockOffset(lf, st); err != nil {
		return lockCommandResult{err: err}
	}
	line := formatLockLogFrame(cmd, st.needNewline)
	if err := writeAll(lf, line); err != nil {
		rollbackLockFrame(lf, st)
		return lockCommandResult{err: i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockIOFailed)}
	}
	if cmd.kind == lockCmdUnstage && cmd.truncateAfter {
		truncated, err := compactLockAfterDrain(lf, st)
		return lockCommandResult{err: err, truncated: truncated}
	}
	if err := lf.Sync(); err != nil {
		rollbackLockFrame(lf, st)
		return lockCommandResult{err: i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockIOFailed)}
	}
	st.confirmedOffset += int64(len(line))
	st.offsetKnown = true
	st.needNewline = false
	return lockCommandResult{}
}

func reanchorLockOffset(lf ports.LockedFile, st *lockLogWriterState) error {
	if st.offsetKnown {
		return nil
	}
	pos, err := lf.Seek(0, io.SeekEnd)
	if err != nil {
		return i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockIOFailed)
	}
	st.confirmedOffset = pos
	st.offsetKnown = true
	if pos == 0 {
		st.needNewline = false
	}
	return nil
}

func compactLockAfterDrain(lf ports.LockedFile, st *lockLogWriterState) (bool, error) {
	if err := lf.Truncate(0); err != nil {
		rollbackLockFrame(lf, st)
		return false, i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockCompactFailed)
	}
	st.confirmedOffset = 0
	if _, err := lf.Seek(0, io.SeekStart); err != nil {
		st.offsetKnown = false
		st.needNewline = true
		return true, i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockCompactFailed)
	}
	if err := lf.Sync(); err != nil {
		st.offsetKnown = false
		st.needNewline = true
		return true, i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockCompactFailed)
	}
	st.offsetKnown = true
	st.needNewline = false
	return true, nil
}

// Crash-safe compaction preserving retained opIDs:
// 1. Append a durable backup of retained ops strictly past snapshotLen (EOF).
// 2. Overwrite prefix [0, snapshotLen) with snapshot and fsync.
// 3. Truncate to snapshotLen and fsync.
func compactLockWithRetained(lf ports.LockedFile, st *lockLogWriterState, retainOps []security.OperationID) (bool, error) {
	if len(retainOps) == 0 {
		return compactLockAfterDrain(lf, st)
	}
	if err := reanchorLockOffset(lf, st); err != nil {
		return false, err
	}
	snapshot := formatRetainedSnapshot(retainOps)
	snapshotLen := int64(len(snapshot))
	oldOffset := st.confirmedOffset
	if oldOffset <= snapshotLen && !st.needNewline {
		return false, nil
	}
	if err := appendRetainedBackup(lf, st, snapshot); err != nil {
		return false, err
	}
	if oldOffset < snapshotLen {
		return false, nil
	}
	return overwriteAndTruncateRetained(lf, st, snapshot, snapshotLen)
}

func appendRetainedBackup(lf ports.LockedFile, st *lockLogWriterState, snapshot []byte) error {
	backup := snapshot
	if st.needNewline && st.confirmedOffset > 0 {
		backup = make([]byte, 0, len(snapshot)+1)
		backup = append(backup, '\n')
		backup = append(backup, snapshot...)
	}
	if err := writeAll(lf, backup); err != nil {
		rollbackLockFrame(lf, st)
		return i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockCompactFailed)
	}
	if err := lf.Sync(); err != nil {
		rollbackLockFrame(lf, st)
		return i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockCompactFailed)
	}
	st.confirmedOffset += int64(len(backup))
	st.offsetKnown = true
	st.needNewline = false
	return nil
}

func overwriteAndTruncateRetained(lf ports.LockedFile, st *lockLogWriterState, snapshot []byte, snapshotLen int64) (bool, error) {
	markUnknown := func(err error) error {
		st.offsetKnown = false
		st.needNewline = true
		return i18n.WrapS(ports.ErrAuditWriteFailed, err, i18n.KeyHostAuditLockCompactFailed)
	}
	if _, err := lf.Seek(0, io.SeekStart); err != nil {
		return false, markUnknown(err)
	}
	if err := writeAll(lf, snapshot); err != nil {
		return false, markUnknown(err)
	}
	if err := lf.Sync(); err != nil {
		return false, markUnknown(err)
	}
	if err := lf.Truncate(snapshotLen); err != nil {
		return false, markUnknown(err)
	}
	st.confirmedOffset = snapshotLen
	if _, err := lf.Seek(snapshotLen, io.SeekStart); err != nil {
		return true, markUnknown(err)
	}
	if err := lf.Sync(); err != nil {
		return true, markUnknown(err)
	}
	st.offsetKnown = true
	st.needNewline = false
	return true, nil
}

func formatRetainedSnapshot(ops []security.OperationID) []byte {
	total := 0
	for _, op := range ops {
		total += len(op.String()) + 2
	}
	buf := make([]byte, 0, total)
	for _, op := range ops {
		buf = append(buf, '+')
		buf = append(buf, op.String()...)
		buf = append(buf, '\n')
	}
	return buf
}

func formatLockLogFrame(cmd lockCommand, leadingNewline bool) []byte {
	prefix := byte('-')
	if cmd.kind == lockCmdStage {
		prefix = '+'
	}
	opStr := cmd.opID.String()
	buf := make([]byte, 0, len(opStr)+3)
	if leadingNewline {
		buf = append(buf, '\n')
	}
	buf = append(buf, prefix)
	buf = append(buf, opStr...)
	return append(buf, '\n')
}

func rollbackLockFrame(lf ports.LockedFile, st *lockLogWriterState) {
	if err := lf.Truncate(st.confirmedOffset); err != nil {
		st.offsetKnown = false
		st.needNewline = true
		return
	}
	if _, err := lf.Seek(st.confirmedOffset, io.SeekStart); err != nil {
		st.offsetKnown = false
		st.needNewline = true
		return
	}
	if err := lf.Sync(); err != nil {
		st.offsetKnown = false
		st.needNewline = true
		return
	}
	st.offsetKnown = true
	st.needNewline = false
}

func truncateAndRewind(lf ports.LockedFile) error {
	if err := lf.Truncate(0); err != nil {
		return err
	}
	if _, err := lf.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return lf.Sync()
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
