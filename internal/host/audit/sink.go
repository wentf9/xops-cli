package audit

import (
	"context"
	"errors"
	"maps"
	"slices"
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
	lockCmdCompact
)

type lockCommandResult struct {
	err       error
	truncated bool
}

type lockCommand struct {
	kind          lockCmdKind
	opID          security.OperationID
	truncateAfter bool
	retainOps     []security.OperationID
	reply         chan lockCommandResult
}

//xops:opaque
//xops:failclosed
type FileSink struct {
	fs                    ports.ScopedRootFS
	rootDir               pathalg.LocalDir
	auditFile             pathalg.LocalRootedDest
	lockDest              pathalg.LocalRootedDest
	procID                ports.ProcessInstanceID
	maxLockLogLines       int
	nursery               *conc.Nursery
	cmdCh                 chan lockCommand
	closeCh               chan struct{}
	doneCh                chan struct{}
	closeDoneCh           chan struct{}
	closeErr              error
	rwMu                  sync.RWMutex
	stageMu               sync.Mutex
	active                map[security.OperationID]struct{}
	retained              map[security.OperationID]struct{}
	appendedLines         int
	draining              bool
	drainCh               chan struct{}
	closing               bool
	activeDrainCh         chan struct{}
	beforeDirtyCloseHooks []func()
	truncations           atomic.Uint64
	cleanClose            atomic.Bool
	dirtyClose            atomic.Bool
	valid                 bool
	closed                bool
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
		closeDoneCh:     make(chan struct{}),
		active:          make(map[security.OperationID]struct{}),
		retained:        make(map[security.OperationID]struct{}),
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
	if s.closing {
		return nil, true, ports.ErrClosed
	}
	if s.isOpTrackedLocked(opID) {
		return nil, true, nil
	}
	if s.draining {
		return s.drainCh, false, nil
	}
	if s.appendedLines >= s.maxLockLogLines {
		if len(s.active) > 0 {
			s.draining = true
			s.drainCh = make(chan struct{})
			return s.drainCh, false, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		if err := s.compactRetainedLocked(ctx); err != nil {
			return nil, true, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	res := s.sendLockCmd(ctx, lockCommand{kind: lockCmdStage, opID: opID, reply: make(chan lockCommandResult, 1)})
	if res.err != nil {
		return nil, true, res.err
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
	if !s.isOpTrackedLocked(opID) {
		return nil
	}
	willBeEmpty := len(s.active)+len(s.retained) == 1
	res := s.sendLockCmd(ctx, lockCommand{
		kind:          lockCmdUnstage,
		opID:          opID,
		truncateAfter: willBeEmpty,
		reply:         make(chan lockCommandResult, 1),
	})
	if res.truncated {
		delete(s.active, opID)
		delete(s.retained, opID)
		s.appendedLines = 0
		if res.err == nil {
			s.truncations.Add(1)
		}
		if len(s.active) == 0 {
			s.notifyActiveDrainedLocked()
		}
		s.releaseDrainLocked()
		return res.err
	}
	if res.err != nil {
		// Unstage I/O failed before truncation; retain opID for crash reconciliation
		// so future StageOperation calls can drain and compact without deadlocking.
		s.retainActiveOpLocked(opID)
		return res.err
	}
	delete(s.active, opID)
	delete(s.retained, opID)
	s.appendedLines++
	if len(s.active) == 0 {
		s.notifyActiveDrainedLocked()
		if s.draining || s.appendedLines >= s.maxLockLogLines {
			_ = s.compactRetainedLocked(ctx)
			s.releaseDrainLocked()
		}
	}
	return nil
}

func (s *FileSink) isOpTrackedLocked(opID security.OperationID) bool {
	if _, exists := s.active[opID]; exists {
		return true
	}
	_, exists := s.retained[opID]
	return exists
}

func (s *FileSink) retainActiveOpLocked(opID security.OperationID) {
	if _, exists := s.active[opID]; exists {
		delete(s.active, opID)
		s.retained[opID] = struct{}{}
	}
	if len(s.active) == 0 {
		s.notifyActiveDrainedLocked()
		if s.draining {
			s.releaseDrainLocked()
		}
	}
}

func (s *FileSink) markOperationRetained(opID security.OperationID) {
	s.stageMu.Lock()
	s.retainActiveOpLocked(opID)
	s.stageMu.Unlock()
}

// RetainOperation moves a staged active operation to retained so it stays on
// disk for crash reconciliation without blocking future lock-compaction drain.
func (s *FileSink) RetainOperation(opID security.OperationID) {
	if s == nil || !s.valid || !opID.IsValid() {
		return
	}
	s.rwMu.RLock()
	defer s.rwMu.RUnlock()
	if s.closed {
		return
	}
	s.markOperationRetained(opID)
}

// RegisterBeforeDirtyClose registers a hook invoked synchronously by Close
// before releasing the process .lock flock whenever active staged operations
// remain in flight. Hooks must not synchronously call Close or DrainAndClose.
func (s *FileSink) RegisterBeforeDirtyClose(fn func()) {
	if s == nil || !s.valid || fn == nil {
		return
	}
	s.rwMu.Lock()
	defer s.rwMu.Unlock()
	if s.closed {
		return
	}
	s.beforeDirtyCloseHooks = append(s.beforeDirtyCloseHooks, fn)
}

func (s *FileSink) compactRetainedLocked(ctx context.Context) error {
	var retainOps []security.OperationID
	if len(s.retained) > 0 {
		retainOps = slices.Collect(maps.Keys(s.retained))
		slices.SortFunc(retainOps, security.OperationID.Compare)
	}
	res := s.sendLockCmd(ctx, lockCommand{
		kind:      lockCmdCompact,
		retainOps: retainOps,
		reply:     make(chan lockCommandResult, 1),
	})
	if res.truncated {
		s.appendedLines = 0
		if res.err == nil {
			s.truncations.Add(1)
		}
		return res.err
	}
	if res.err != nil {
		return res.err
	}
	s.appendedLines = 0
	return nil
}

func (s *FileSink) releaseDrainLocked() {
	if s.draining && s.drainCh != nil {
		close(s.drainCh)
		s.drainCh = nil
	}
	s.draining = false
}

func (s *FileSink) notifyActiveDrainedLocked() {
	if s.activeDrainCh != nil {
		close(s.activeDrainCh)
		s.activeDrainCh = nil
	}
}

func (s *FileSink) sendLockCmd(ctx context.Context, cmd lockCommand) lockCommandResult {
	select {
	case s.cmdCh <- cmd:
	case <-s.doneCh:
		return lockCommandResult{err: ports.ErrClosed}
	case <-ctx.Done():
		return lockCommandResult{err: ctx.Err()}
	}
	select {
	case res := <-cmd.reply:
		return res
	case <-s.doneCh:
		return lockCommandResult{err: ports.ErrClosed}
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
		if entry.Phase() == ports.AuditPhaseFinalized {
			s.markOperationRetained(entry.OperationID())
		}
		return domi18n.WrapSentinel(ports.ErrInvalidAuditEntry, err)
	}
	if err := s.appendAuditLineLocked(ctx, rawJSON); err != nil {
		if entry.Phase() == ports.AuditPhaseFinalized {
			s.markOperationRetained(entry.OperationID())
		}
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

// DrainAndClose stops admitting new staged operations, waits for in-flight
// active operations to finalize/unstage (or ctx cancellation), and closes the sink.
func (s *FileSink) DrainAndClose(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "FileSink"))
	}
	waitCh, alreadyClosed := s.beginDrainClose()
	if alreadyClosed {
		closeErr := s.waitCloseDone(ctx)
		if s.dirtyClose.Load() {
			return errors.Join(ports.ErrClosed, closeErr)
		}
		return closeErr
	}
	var waitErr error
	if waitCh != nil {
		select {
		case <-waitCh:
		case <-s.closeCh:
		case <-ctx.Done():
			waitErr = ctx.Err()
		}
	}
	closeErr := s.closeWithContext(ctx)
	if waitErr == nil && s.dirtyClose.Load() {
		waitErr = ports.ErrClosed
	}
	return errors.Join(waitErr, closeErr)
}

func (s *FileSink) beginDrainClose() (<-chan struct{}, bool) {
	s.rwMu.Lock()
	defer s.rwMu.Unlock()
	if s.closed {
		return nil, true
	}
	s.stageMu.Lock()
	defer s.stageMu.Unlock()
	s.closing = true
	s.releaseDrainLocked()
	if len(s.active) == 0 {
		return nil, false
	}
	if s.activeDrainCh == nil {
		s.activeDrainCh = make(chan struct{})
	}
	return s.activeDrainCh, false
}

func (s *FileSink) Close() error {
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "FileSink"))
	}
	return s.closeWithContext(context.Background())
}

func (s *FileSink) closeWithContext(ctx context.Context) (retErr error) {
	hooks, alreadyClosed := s.markClosedAndCollectHooks()
	if alreadyClosed {
		return s.waitCloseDone(ctx)
	}
	var firstPanic any
	defer func() {
		// Always stop the lock holder, persist its error, and signal waiters even if a
		// dirty-close hook panics so the exclusive process flock cannot leak.
		close(s.closeCh)
		waitErr := s.nursery.Wait()
		s.closeErr = waitErr
		if s.closeDoneCh != nil {
			close(s.closeDoneCh)
		}
		if firstPanic != nil {
			panic(firstPanic)
		}
		retErr = waitErr
	}()
	firstPanic = runDirtyCloseHooks(hooks)
	return nil
}

func (s *FileSink) waitCloseDone(ctx context.Context) error {
	if s.closeDoneCh == nil {
		if s.doneCh == nil {
			return nil
		}
		select {
		case <-s.doneCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// Prefer returning the completed close error when closeDoneCh is already closed.
	select {
	case <-s.closeDoneCh:
		return s.closeErr
	default:
	}
	select {
	case <-s.closeDoneCh:
		return s.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func runDirtyCloseHooks(hooks []func()) (firstPanic any) {
	for _, hook := range hooks {
		func() {
			defer func() {
				if r := recover(); r != nil && firstPanic == nil {
					firstPanic = r
				}
			}()
			hook()
		}()
	}
	return firstPanic
}

func (s *FileSink) markClosedAndCollectHooks() ([]func(), bool) {
	s.rwMu.Lock()
	defer s.rwMu.Unlock()
	if s.closed {
		return nil, true
	}
	s.stageMu.Lock()
	hadActive := len(s.active) > 0
	s.dirtyClose.Store(hadActive)
	s.cleanClose.Store(!hadActive && len(s.retained) == 0)
	s.closing = true
	s.releaseDrainLocked()
	s.notifyActiveDrainedLocked()
	s.stageMu.Unlock()
	var hooks []func()
	if hadActive && len(s.beforeDirtyCloseHooks) > 0 {
		hooks = slices.Clone(s.beforeDirtyCloseHooks)
	}
	s.beforeDirtyCloseHooks = nil
	s.closed = true
	return hooks, false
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
