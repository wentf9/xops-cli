package agent

import (
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	maxCachedVaults  = 64
	maxTrackedEpochs = 256
)

type epochBarrier struct {
	minEpoch  uint64
	updatedAt time.Time
}

type ServerSpec struct {
	Clock         ports.Clock
	SweepInterval time.Duration
	StartupGrace  time.Duration
	IOTimeout     time.Duration
	OnEmpty       func()
}

type cachedEntry struct {
	dek        [dekBytes]byte
	generation uint64
	epoch      uint64
	dekKeyID   string
	stores     []string
	idleTTL    time.Duration
	lastActive time.Time
}

func (e *cachedEntry) wipe() {
	if e == nil {
		return
	}
	clear(e.dek[:])
	e.dekKeyID = ""
	clear(e.stores)
	e.stores = nil
}

//xops:opaque
//xops:failclosed
type Server struct {
	clock         ports.Clock
	sweepInterval time.Duration
	startupGrace  time.Duration
	ioTimeout     time.Duration
	onEmpty       func()
	emptyOnce     sync.Once
	startedAt     time.Time

	mu         sync.Mutex
	entries    map[[vaultIDBytes]byte]*cachedEntry
	minEpochs  map[[vaultIDBytes]byte]epochBarrier
	everStored bool
	closed     bool
	closedCh   chan struct{}
	valid      bool
}

func NewServer(spec ServerSpec) (*Server, error) {
	if spec.Clock == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "Clock"))
	}
	if spec.SweepInterval < 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "SweepInterval"))
	}
	if spec.StartupGrace < 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "StartupGrace"))
	}
	if spec.IOTimeout < 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "IOTimeout"))
	}
	sweepInterval := spec.SweepInterval
	if sweepInterval == 0 {
		sweepInterval = DefaultSweepInterval
	}
	startupGrace := spec.StartupGrace
	if startupGrace == 0 {
		startupGrace = DefaultStartupGrace
	}
	ioTimeout := spec.IOTimeout
	if ioTimeout == 0 {
		ioTimeout = DefaultIOTimeout
	}
	return &Server{
		clock:         spec.Clock,
		sweepInterval: sweepInterval,
		startupGrace:  startupGrace,
		ioTimeout:     ioTimeout,
		onEmpty:       spec.OnEmpty,
		startedAt:     spec.Clock.Now(),
		entries:       make(map[[vaultIDBytes]byte]*cachedEntry),
		minEpochs:     make(map[[vaultIDBytes]byte]epochBarrier),
		closedCh:      make(chan struct{}),
		valid:         true,
	}, nil
}

func (s *Server) HandleConn(ctx context.Context, rw io.ReadWriteCloser) {
	if rw == nil {
		return
	}
	var closeOnce sync.Once
	closeRW := func() {
		closeOnce.Do(func() { _ = rw.Close() })
	}
	defer closeRW()
	if s == nil || !s.valid || ctx == nil || ctx.Err() != nil {
		return
	}
	applyDeadline(ctx, rw, s.ioTimeout)
	stop := context.AfterFunc(ctx, closeRW)
	defer stop()

	op, payload, err := readFrame(rw)
	defer clear(payload)
	if err != nil {
		if errors.Is(err, ErrProtocol) {
			_ = writeFrame(rw, statusError, nil)
		}
		return
	}
	notifyEmpty, _ := s.dispatchOp(rw, op, payload)
	closeRW()
	if notifyEmpty {
		s.tryNotifyEmpty()
	}
}

func (s *Server) dispatchOp(w io.Writer, op byte, payload []byte) (bool, error) {
	switch op {
	case opStore:
		return s.handleStore(w, payload)
	case opFetch:
		return s.handleFetch(w, payload)
	case opStatus:
		return s.handleStatus(w, payload)
	case opEvict:
		return s.handleEvict(w, payload)
	case opEvictAll:
		return s.handleEvictAll(w, payload)
	case opPing:
		return false, s.handlePing(w, payload)
	default:
		return false, writeFrame(w, statusError, nil)
	}
}

func (s *Server) handleStore(w io.Writer, payload []byte) (bool, error) {
	req, err := decodeStoreReq(payload)
	if err != nil {
		return false, writeFrame(w, statusError, nil)
	}
	defer req.wipe()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, writeFrame(w, statusError, nil)
	}
	if barrier, hasBarrier := s.minEpochs[req.key.VaultID]; hasBarrier && req.key.Epoch < barrier.minEpoch {
		s.mu.Unlock()
		return false, writeFrame(w, statusStale, nil)
	}
	existing, exists := s.entries[req.key.VaultID]
	if existing != nil && req.key.Epoch < existing.epoch {
		s.mu.Unlock()
		return false, writeFrame(w, statusStale, nil)
	}
	if !exists && len(s.entries) >= maxCachedVaults {
		s.sweepExpiredLocked()
	}
	if !exists && len(s.entries) >= maxCachedVaults {
		notifyEmpty := s.shouldNotifyEmptyLocked()
		s.mu.Unlock()
		return notifyEmpty, writeFrame(w, statusError, nil)
	}
	now := s.clock.Now()
	if !s.recordMinEpochLocked(req.key.VaultID, req.key.Epoch, now) {
		notifyEmpty := s.shouldNotifyEmptyLocked()
		s.mu.Unlock()
		return notifyEmpty, writeFrame(w, statusError, nil)
	}
	if existing != nil {
		existing.wipe()
	}
	entry := &cachedEntry{
		generation: req.key.Generation,
		epoch:      req.key.Epoch,
		dekKeyID:   req.key.DEKKeyID,
		stores:     slices.Clone(req.stores),
		idleTTL:    req.idleTTL,
		lastActive: now,
	}
	copy(entry.dek[:], req.dek[:])
	s.entries[req.key.VaultID] = entry
	s.everStored = true
	s.mu.Unlock()

	return false, writeFrame(w, statusOK, nil)
}

func (s *Server) handleFetch(w io.Writer, payload []byte) (bool, error) {
	key, err := decodeKeyReq(payload)
	if err != nil {
		return false, writeFrame(w, statusError, nil)
	}
	var dekCopy [dekBytes]byte
	defer clear(dekCopy[:])

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, writeFrame(w, statusMiss, nil)
	}
	entry, hit, notifyEmpty := s.lookupLocked(key, true)
	var storesCopy []string
	if hit {
		copy(dekCopy[:], entry.dek[:])
		storesCopy = slices.Clone(entry.stores)
	}
	s.mu.Unlock()

	if !hit {
		return notifyEmpty, writeFrame(w, statusMiss, nil)
	}
	respPayload, err := encodeFetchResp(dekCopy[:], storesCopy)
	defer clear(respPayload)
	if err != nil {
		return false, writeFrame(w, statusError, nil)
	}
	return false, writeFrame(w, statusOK, respPayload)
}

func (s *Server) handleStatus(w io.Writer, payload []byte) (bool, error) {
	key, err := decodeKeyReq(payload)
	if err != nil {
		return false, writeFrame(w, statusError, nil)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, writeFrame(w, statusMiss, nil)
	}
	_, hit, notifyEmpty := s.lookupLocked(key, false)
	s.mu.Unlock()

	if !hit {
		return notifyEmpty, writeFrame(w, statusMiss, nil)
	}
	return false, writeFrame(w, statusOK, nil)
}

func (s *Server) handleEvict(w io.Writer, payload []byte) (bool, error) {
	vaultID, minEpoch, err := decodeEvictReq(payload)
	if err != nil {
		return false, writeFrame(w, statusError, nil)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, writeFrame(w, statusOK, nil)
	}
	if entry, ok := s.entries[vaultID]; ok {
		entry.wipe()
		delete(s.entries, vaultID)
	}
	barrierOK := true
	if minEpoch > 0 {
		barrierOK = s.recordMinEpochLocked(vaultID, minEpoch, s.clock.Now())
	}
	notifyEmpty := s.shouldNotifyEmptyLocked()
	s.mu.Unlock()

	if !barrierOK {
		return notifyEmpty, writeFrame(w, statusError, nil)
	}
	return notifyEmpty, writeFrame(w, statusOK, nil)
}

func (s *Server) handleEvictAll(w io.Writer, payload []byte) (bool, error) {
	if len(payload) != 0 {
		return false, writeFrame(w, statusError, nil)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, writeFrame(w, statusOK, nil)
	}
	now := s.clock.Now()
	barrierFailed := false
	for id, entry := range s.entries {
		epoch := entry.epoch
		entry.wipe()
		delete(s.entries, id)
		// Advance barrier past the evicted entry's epoch so a delayed opStore frame arriving
		// between Unlock() and tryNotifyEmpty() cannot resurrect the evicted DEK.
		if epoch < math.MaxUint64 && !s.recordMinEpochLocked(id, epoch+1, now) {
			barrierFailed = true
		}
	}
	notifyEmpty := s.shouldNotifyEmptyLocked()
	s.mu.Unlock()

	if barrierFailed {
		return notifyEmpty, writeFrame(w, statusError, nil)
	}
	return notifyEmpty, writeFrame(w, statusOK, nil)
}

func (s *Server) handlePing(w io.Writer, payload []byte) error {
	if len(payload) != 0 {
		return writeFrame(w, statusError, nil)
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return writeFrame(w, statusError, nil)
	}
	return writeFrame(w, statusOK, nil)
}

func (s *Server) RunSweeper(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "agent.Server"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.isClosed() {
		return nil
	}
	timer := s.clock.NewTimer(s.sweepInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closedCh:
			return nil
		case <-timer.C():
			s.SweepExpired()
			timer.Reset(s.sweepInterval)
		}
	}
}

func (s *Server) SweepExpired() int {
	if s == nil || !s.valid {
		return 0
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0
	}
	evicted := s.sweepExpiredLocked()
	notifyEmpty := s.shouldNotifyEmptyLocked()
	s.mu.Unlock()
	if notifyEmpty {
		s.tryNotifyEmpty()
	}
	return evicted
}

func (s *Server) EntryCount() int {
	if s == nil || !s.valid {
		return 0
	}
	s.mu.Lock()
	n := len(s.entries)
	s.mu.Unlock()
	return n
}

func (s *Server) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	for id, entry := range s.entries {
		entry.wipe()
		delete(s.entries, id)
	}
	clear(s.minEpochs)
	s.mu.Unlock()
	return nil
}

func (s *Server) recordMinEpochLocked(vaultID [vaultIDBytes]byte, epoch uint64, now time.Time) bool {
	if epoch == 0 {
		return true
	}
	if prev, ok := s.minEpochs[vaultID]; ok {
		if epoch > prev.minEpoch {
			prev.minEpoch = epoch
		}
		prev.updatedAt = now
		s.minEpochs[vaultID] = prev
		return true
	}
	if len(s.minEpochs) >= maxTrackedEpochs && !s.evictOldestExpiredInactiveBarrierLocked(now) {
		return false
	}
	s.minEpochs[vaultID] = epochBarrier{minEpoch: epoch, updatedAt: now}
	return true
}

func (s *Server) evictOldestExpiredInactiveBarrierLocked(now time.Time) bool {
	var (
		oldestID   [vaultIDBytes]byte
		oldestTime time.Time
		found      bool
	)
	for id, rec := range s.minEpochs {
		if _, active := s.entries[id]; active {
			continue
		}
		// Retain inactive barriers for at least ioTimeout so a buffered opStore frame within
		// HandleConn's deadline cannot resurrect a just-evicted DEK.
		if now.Before(rec.updatedAt.Add(s.ioTimeout)) {
			continue
		}
		if !found || rec.updatedAt.Before(oldestTime) {
			oldestID, oldestTime, found = id, rec.updatedAt, true
		}
	}
	if found {
		delete(s.minEpochs, oldestID)
	}
	return found
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	return closed
}

func (s *Server) lookupLocked(key offline.SessionKey, refresh bool) (*cachedEntry, bool, bool) {
	entry, ok := s.entries[key.VaultID]
	if !ok || entry == nil {
		return nil, false, false
	}
	if s.isEntryExpiredLocked(entry) {
		entry.wipe()
		delete(s.entries, key.VaultID)
		return nil, false, s.shouldNotifyEmptyLocked()
	}
	if entry.generation != key.Generation || entry.epoch != key.Epoch || entry.dekKeyID != key.DEKKeyID {
		return nil, false, false
	}
	if refresh {
		entry.lastActive = s.clock.Now()
	}
	return entry, true, false
}

func (s *Server) isEntryExpiredLocked(entry *cachedEntry) bool {
	if entry.idleTTL <= 0 {
		return false
	}
	return s.clock.Since(entry.lastActive) >= entry.idleTTL
}

func (s *Server) sweepExpiredLocked() int {
	evicted := 0
	for id, entry := range s.entries {
		if entry == nil || s.isEntryExpiredLocked(entry) {
			entry.wipe()
			delete(s.entries, id)
			evicted++
		}
	}
	return evicted
}

func (s *Server) shouldNotifyEmptyLocked() bool {
	if s.closed || len(s.entries) > 0 {
		return false
	}
	return s.everStored || s.clock.Since(s.startedAt) >= s.startupGrace
}

// tryNotifyEmpty 在持锁复验仍满足空退条件时原子关闭服务端，防止并发 Store 被滞后 OnEmpty 静默清空。
func (s *Server) tryNotifyEmpty() {
	if s == nil || !s.valid || s.onEmpty == nil {
		return
	}
	s.mu.Lock()
	if !s.shouldNotifyEmptyLocked() {
		s.mu.Unlock()
		return
	}
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	onEmpty := s.onEmpty
	s.mu.Unlock()
	s.emptyOnce.Do(onEmpty)
}
