package agent

import (
	"context"
	"errors"
	"io"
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
	// minEpoch is the permanent monotonic floor (<= diskSessionEpoch).
	minEpoch uint64
	// blockUpToEpoch, when hasTransientBlock is true and now.Before(blockUntil),
	// transiently rejects opStore with Epoch <= blockUpToEpoch (covering [0..MaxUint64]
	// without overflow) after handleEvictAll, expiring automatically after ioTimeout.
	blockUpToEpoch    uint64
	hasTransientBlock bool
	blockUntil        time.Time
	updatedAt         time.Time
}

func (b epochBarrier) blocksEpoch(epoch uint64, now time.Time) bool {
	if epoch < b.minEpoch {
		return true
	}
	return b.hasTransientBlock && now.Before(b.blockUntil) && epoch <= b.blockUpToEpoch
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
	now := s.clock.Now()
	if barrier, hasBarrier := s.minEpochs[req.key.VaultID]; hasBarrier && barrier.blocksEpoch(req.key.Epoch, now) {
		s.mu.Unlock()
		return false, writeFrame(w, statusStale, nil)
	}
	existing, exists := s.entries[req.key.VaultID]
	if existing != nil && req.key.Epoch < existing.epoch {
		s.mu.Unlock()
		return false, writeFrame(w, statusStale, nil)
	}
	if !exists && len(s.entries) >= maxCachedVaults {
		s.sweepExpiredLocked(now)
	}
	if !exists && len(s.entries) >= maxCachedVaults {
		notifyEmpty := s.shouldNotifyEmptyLocked()
		s.mu.Unlock()
		return notifyEmpty, writeFrame(w, statusError, nil)
	}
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
	now := s.clock.Now()
	if entry, ok := s.entries[vaultID]; ok {
		entry.wipe()
		delete(s.entries, vaultID)
	}
	barrierOK := true
	if minEpoch > 0 {
		barrierOK = s.recordMinEpochLocked(vaultID, minEpoch, now)
	} else {
		s.onEntryDeactivatedLocked(vaultID, now)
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
		// Install a transient anti-resurrection barrier covering [0..epoch] inclusive for
		// ioTimeout so delayed opStore frames (including epoch == 0 and math.MaxUint64)
		// cannot resurrect the evicted DEK, while expiring automatically so Vault.Unlock is
		// never permanently wedged if the daemon stays alive.
		if !s.recordTransientBarrierLocked(id, epoch, now) {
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
	evicted := s.sweepExpiredLocked(s.clock.Now())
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
	if prev, ok := s.minEpochs[vaultID]; ok {
		if epoch > prev.minEpoch {
			prev.minEpoch = epoch
		}
		if prev.hasTransientBlock && (!now.Before(prev.blockUntil) || prev.minEpoch > prev.blockUpToEpoch) {
			prev.hasTransientBlock = false
			prev.blockUpToEpoch = 0
			prev.blockUntil = time.Time{}
		}
		prev.updatedAt = now
		s.minEpochs[vaultID] = prev
		return true
	}
	if len(s.minEpochs) >= maxTrackedEpochs && !s.evictOldestExpiredInactiveBarrierLocked(now) {
		// Sweep TTL-expired entries once so any vacuous epoch=0 reservation slot can be reclaimed.
		s.sweepExpiredLocked(now)
		if len(s.minEpochs) >= maxTrackedEpochs && !s.evictOldestExpiredInactiveBarrierLocked(now) {
			return false
		}
	}
	s.minEpochs[vaultID] = epochBarrier{minEpoch: epoch, updatedAt: now}
	return true
}

func (s *Server) recordTransientBarrierLocked(vaultID [vaultIDBytes]byte, epoch uint64, now time.Time) bool {
	until := now.Add(s.ioTimeout)
	if prev, ok := s.minEpochs[vaultID]; ok {
		if epoch > prev.minEpoch {
			prev.minEpoch = epoch
		}
		if prev.hasTransientBlock && now.Before(prev.blockUntil) {
			if epoch > prev.blockUpToEpoch {
				prev.blockUpToEpoch = epoch
			}
			if until.After(prev.blockUntil) {
				prev.blockUntil = until
			}
		} else {
			prev.hasTransientBlock = true
			prev.blockUpToEpoch = epoch
			prev.blockUntil = until
		}
		prev.updatedAt = now
		s.minEpochs[vaultID] = prev
		return true
	}
	if len(s.minEpochs) >= maxTrackedEpochs && !s.evictOldestExpiredInactiveBarrierLocked(now) {
		return false
	}
	s.minEpochs[vaultID] = epochBarrier{
		minEpoch:          epoch,
		blockUpToEpoch:    epoch,
		hasTransientBlock: true,
		blockUntil:        until,
		updatedAt:         now,
	}
	return true
}

func (s *Server) onEntryDeactivatedLocked(vaultID [vaultIDBytes]byte, now time.Time) {
	rec, ok := s.minEpochs[vaultID]
	if !ok {
		return
	}
	if rec.hasTransientBlock && !now.Before(rec.blockUntil) {
		rec.hasTransientBlock = false
		rec.blockUpToEpoch = 0
		rec.blockUntil = time.Time{}
	}
	if rec.minEpoch == 0 && !rec.hasTransientBlock {
		delete(s.minEpochs, vaultID)
		return
	}
	rec.updatedAt = now
	s.minEpochs[vaultID] = rec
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
		// Never evict an active transient anti-resurrection barrier before its expiry.
		if rec.hasTransientBlock && now.Before(rec.blockUntil) {
			continue
		}
		// Reclaim vacuous inactive slots (minEpoch == 0 with no active transient block)
		// before evicting any permanent minEpoch > 0 barrier.
		if rec.minEpoch == 0 {
			delete(s.minEpochs, id)
			return true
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
	now := s.clock.Now()
	if isEntryExpiredLocked(entry, now) {
		entry.wipe()
		delete(s.entries, key.VaultID)
		s.onEntryDeactivatedLocked(key.VaultID, now)
		return nil, false, s.shouldNotifyEmptyLocked()
	}
	if entry.generation != key.Generation || entry.epoch != key.Epoch || entry.dekKeyID != key.DEKKeyID {
		return nil, false, false
	}
	if refresh {
		entry.lastActive = now
		if rec, hasBarrier := s.minEpochs[key.VaultID]; hasBarrier {
			rec.updatedAt = now
			s.minEpochs[key.VaultID] = rec
		}
	}
	return entry, true, false
}

func isEntryExpiredLocked(entry *cachedEntry, now time.Time) bool {
	if entry.idleTTL <= 0 {
		return false
	}
	return now.Sub(entry.lastActive) >= entry.idleTTL
}

func (s *Server) sweepExpiredLocked(now time.Time) int {
	evicted := 0
	for id, entry := range s.entries {
		if entry == nil || isEntryExpiredLocked(entry, now) {
			entry.wipe()
			delete(s.entries, id)
			s.onEntryDeactivatedLocked(id, now)
			evicted++
		}
	}
	for id, rec := range s.minEpochs {
		if _, active := s.entries[id]; active {
			continue
		}
		if rec.minEpoch == 0 && (!rec.hasTransientBlock || !now.Before(rec.blockUntil)) {
			delete(s.minEpochs, id)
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
