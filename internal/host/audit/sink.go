package audit

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type lockCmdKind uint8

const (
	lockCmdStage lockCmdKind = iota + 1
	lockCmdUnstage
)

type lockCommand struct {
	kind          lockCmdKind
	opID          security.OperationID
	truncateAfter bool
	reply         chan error
}

//xops:opaque
//xops:failclosed
type FileSink struct {
	fs              ports.ScopedRootFS
	rootDir         pathalg.LocalDir
	auditFile       pathalg.LocalRootedDest
	lockDest        pathalg.LocalRootedDest
	procID          ports.ProcessInstanceID
	maxLockLogLines int
	nursery         *conc.Nursery
	cmdCh           chan lockCommand
	closeCh         chan struct{}
	doneCh          chan struct{}
	rwMu            sync.RWMutex
	stageMu         sync.Mutex
	active          map[security.OperationID]struct{}
	appendedLines   int
	draining        bool
	drainCh         chan struct{}
	truncations     atomic.Uint64
	cleanClose      atomic.Bool
	valid           bool
	closed          bool
}

func NewFileSink(spec SinkSpec) (*FileSink, error) {
	if spec.ScopedFS == nil || !spec.RootDir.IsValid() || !spec.ProcessID.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ScopedFS/RootDir/ProcessID"))
	}
	maxLines, err := normalizeMaxLockLogLines(spec.MaxLockLogLines)
	if err != nil {
		return nil, err
	}
	auditDest, runDest, err := resolveAuditPaths(spec.AuditFile, spec.RunDir)
	if err != nil {
		return nil, err
	}
	lockName, err := spec.ProcessID.LockFileName()
	if err != nil {
		return nil, err
	}
	lockDest, err := runDest.JoinComponent(lockName.String())
	if err != nil {
		return nil, err
	}
	if err := ensureAuditDirectories(spec.ScopedFS, spec.RootDir, auditDest, runDest); err != nil {
		return nil, err
	}
	return startLockedFileSink(spec.ScopedFS, spec.RootDir, auditDest, lockDest, spec.ProcessID, maxLines)
}

func normalizeMaxLockLogLines(raw int) (int, error) {
	if raw == 0 {
		return defaultMaxLockLogLines, nil
	}
	if raw < 0 || raw > maxAllowedLockLogLines {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange, i18n.Str("field", "MaxLockLogLines"), i18n.Int("value", raw), i18n.Int("max", maxAllowedLockLogLines))
	}
	return raw, nil
}

func NewFileSinkFromEntropy(fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, entropy ports.Entropy) (*FileSink, error) {
	procID, err := ports.NewProcessInstanceIDFrom(entropy)
	if err != nil {
		return nil, err
	}
	return NewFileSink(SinkSpec{ScopedFS: fsPort, RootDir: rootDir, ProcessID: procID})
}

func ensureAuditDirectories(fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, auditDest, runDest pathalg.LocalRootedDest) error {
	if err := fsPort.EnsureRoot(rootDir, runDirPerm); err != nil {
		return err
	}
	return fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		if err := root.MkdirAll(runDest, runDirPerm); err != nil {
			return err
		}
		if parent, ok := auditDest.Parent(); ok {
			return root.MkdirAll(parent, runDirPerm)
		}
		return nil
	})
}

func startLockedFileSink(fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, auditDest, lockDest pathalg.LocalRootedDest, procID ports.ProcessInstanceID, maxLines int) (*FileSink, error) {
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		return nil, err
	}
	s := &FileSink{
		fs:              fsPort,
		rootDir:         rootDir,
		auditFile:       auditDest,
		lockDest:        lockDest,
		procID:          procID,
		maxLockLogLines: maxLines,
		nursery:         n,
		cmdCh:           make(chan lockCommand),
		closeCh:         make(chan struct{}),
		doneCh:          make(chan struct{}),
		active:          make(map[security.OperationID]struct{}),
		valid:           true,
	}
	readyCh := make(chan error, 1)
	if gErr := n.Go(func(context.Context) error {
		return s.runLockHolder(readyCh)
	}); gErr != nil {
		_ = n.Close()
		return nil, gErr
	}
	if initErr := <-readyCh; initErr != nil {
		_ = n.Wait()
		return nil, initErr
	}
	return s, nil
}

func (s *FileSink) ProcessInstanceID() ports.ProcessInstanceID {
	if s == nil || !s.valid {
		return algebraic.Zero[ports.ProcessInstanceID]()
	}
	return s.procID
}

func (s *FileSink) LockTruncations() uint64 {
	if s == nil || !s.valid {
		return 0
	}
	return s.truncations.Load()
}

func (s *FileSink) StageOperation(ctx context.Context, opID security.OperationID) error {
	if err := s.checkOpArgs(ctx, opID); err != nil {
		return err
	}
	for {
		waitCh, done, err := s.tryStageOperation(ctx, opID)
		if err != nil || done {
			return err
		}
		select {
		case <-waitCh:
		case <-s.closeCh:
			return ports.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *FileSink) tryStageOperation(ctx context.Context, opID security.OperationID) (waitCh <-chan struct{}, done bool, err error) {
	s.rwMu.RLock()
	defer s.rwMu.RUnlock()
	if s.closed {
		return nil, true, ports.ErrClosed
	}
	s.stageMu.Lock()
	defer s.stageMu.Unlock()
	if _, exists := s.active[opID]; exists {
		return nil, true, nil
	}
	if s.draining {
		return s.drainCh, false, nil
	}
	if s.appendedLines >= s.maxLockLogLines && len(s.active) > 0 {
		s.draining = true
		s.drainCh = make(chan struct{})
		return s.drainCh, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	if err := s.sendLockCmd(ctx, lockCommand{kind: lockCmdStage, opID: opID, reply: make(chan error, 1)}); err != nil {
		return nil, true, err
	}
	s.active[opID] = struct{}{}
	s.appendedLines++
	return nil, true, nil
}

func (s *FileSink) UnstageOperation(ctx context.Context, opID security.OperationID) error {
	if err := s.checkOpArgs(ctx, opID); err != nil {
		return err
	}
	s.rwMu.RLock()
	defer s.rwMu.RUnlock()
	if s.closed {
		return ports.ErrClosed
	}
	s.stageMu.Lock()
	defer s.stageMu.Unlock()
	if _, exists := s.active[opID]; !exists {
		return nil
	}
	willBeEmpty := len(s.active) == 1
	if err := s.sendLockCmd(ctx, lockCommand{kind: lockCmdUnstage, opID: opID, truncateAfter: willBeEmpty, reply: make(chan error, 1)}); err != nil {
		return err
	}
	delete(s.active, opID)
	if willBeEmpty {
		s.appendedLines = 0
		s.truncations.Add(1)
		s.releaseDrainLocked()
		return nil
	}
	s.appendedLines++
	return nil
}

func (s *FileSink) releaseDrainLocked() {
	if s.draining && s.drainCh != nil {
		close(s.drainCh)
		s.drainCh = nil
	}
	s.draining = false
}

func (s *FileSink) sendLockCmd(ctx context.Context, cmd lockCommand) error {
	select {
	case s.cmdCh <- cmd:
	case <-s.doneCh:
		return ports.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-cmd.reply:
		return err
	case <-s.doneCh:
		return ports.ErrClosed
	}
}

func (s *FileSink) Record(ctx context.Context, entry ports.AuditEntry) error {
	if err := s.checkRecordArgs(ctx, entry); err != nil {
		return err
	}
	s.rwMu.RLock()
	defer s.rwMu.RUnlock()
	if s.closed {
		return ports.ErrClosed
	}
	rawJSON, err := entry.CanonicalJSON()
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidAuditEntry, err)
	}
	if err := s.appendAuditLineLocked(ctx, rawJSON); err != nil {
		return wrapAuditRecordError(entry, err)
	}
	return nil
}

func (s *FileSink) appendAuditLineLocked(ctx context.Context, rawJSON []byte) error {
	return s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		return osfs.WithSidecarLock(ctx, root, s.auditFile, ports.LockExclusive, auditFilePerm, func(ports.LockedFile) error {
			return root.AppendLine(s.auditFile, auditFilePerm, rawJSON)
		})
	})
}

func wrapAuditRecordError(entry ports.AuditEntry, cause error) error {
	if entry.Phase() == ports.AuditPhaseFinalized {
		if pw, err := ports.NewAuditPostWriteError(entry.OperationID(), cause); err == nil {
			return pw
		}
		return domi18n.WrapSentinel(ports.ErrAuditPostWrite, cause)
	}
	return domi18n.WrapSentinel(ports.ErrAuditWriteFailed, cause)
}

func (s *FileSink) Close() error {
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "FileSink"))
	}
	s.rwMu.Lock()
	if s.closed {
		s.rwMu.Unlock()
		return nil
	}
	s.stageMu.Lock()
	s.cleanClose.Store(len(s.active) == 0)
	s.releaseDrainLocked()
	s.stageMu.Unlock()
	s.closed = true
	close(s.closeCh)
	s.rwMu.Unlock()
	return s.nursery.Wait()
}

func (s *FileSink) checkOpArgs(ctx context.Context, opID security.OperationID) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "FileSink"))
	}
	if !opID.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "OperationID"))
	}
	return nil
}

func (s *FileSink) checkRecordArgs(ctx context.Context, entry ports.AuditEntry) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "FileSink"))
	}
	if !entry.IsValid() {
		return ports.ErrInvalidAuditEntry
	}
	return nil
}
