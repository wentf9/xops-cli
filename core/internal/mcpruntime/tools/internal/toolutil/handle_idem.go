package toolutil

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	TunnelRequestIDDriftMsg  = "request_id {request_id} was already used with a different tunnel specification"
	TunnelRequestIDClosedMsg = "request_id {request_id} refers to a closed or expired tunnel; provide a new request_id"
	GUIRequestIDDriftMsg     = "request_id {request_id} was already used with a different GUI session specification"
	GUIRequestIDClosedMsg    = "GUI session for request_id {request_id} is already closed or expired"
)

type PTYMeta = wirecodec.PTYMeta

type handleIdemState uint8

const (
	handleIdemInFlight handleIdemState = iota
	handleIdemActive
	handleIdemClosed
)

type handleIdemRecord struct {
	state       handleIdemState
	specDigest  string
	handleToken string
	result      protocol.CallToolResult
	doneCh      chan struct{}
	seq         uint64
}

type HandleIdemTable struct {
	entries    map[string]*handleIdemRecord
	seq        uint64
	maxCap     int
	driftTmpl  string
	closedTmpl string
}

func NewHandleIdemTable(maxCap int) *HandleIdemTable {
	return NewHandleIdemTableWithMessages(maxCap, TunnelRequestIDDriftMsg, TunnelRequestIDClosedMsg)
}

func NewHandleIdemTableWithMessages(maxCap int, driftTmpl, closedTmpl string) *HandleIdemTable {
	if maxCap <= 0 {
		maxCap = MaxTunnelIdemEntries
	}
	if driftTmpl == "" {
		driftTmpl = TunnelRequestIDDriftMsg
	}
	if closedTmpl == "" {
		closedTmpl = TunnelRequestIDClosedMsg
	}
	return &HandleIdemTable{
		entries:    make(map[string]*handleIdemRecord),
		maxCap:     maxCap,
		driftTmpl:  driftTmpl,
		closedTmpl: closedTmpl,
	}
}

type HandleIdemLease struct {
	mu        *sync.Mutex
	table     *HandleIdemTable
	requestID string
	rec       *handleIdemRecord
	settled   bool
}

func (l *HandleIdemLease) AbortIfPending() {
	if l == nil || l.settled {
		return
	}
	l.settled = true
	l.mu.Lock()
	if cur, ok := l.table.entries[l.requestID]; ok && cur == l.rec {
		delete(l.table.entries, l.requestID)
	}
	close(l.rec.doneCh)
	l.mu.Unlock()
}

func (l *HandleIdemLease) CommitLocked(handleToken string, res protocol.CallToolResult) {
	if l == nil || l.settled {
		return
	}
	l.settled = true
	l.rec.state = handleIdemActive
	l.rec.handleToken = handleToken
	l.rec.result = res
	close(l.rec.doneCh)
}

func (t *HandleIdemTable) Acquire(
	ctx context.Context,
	mu *sync.Mutex,
	reqID, specDigest string,
	errClosedSentinel error,
) (protocol.CallToolResult, bool, *HandleIdemLease, error) {
	if t == nil || reqID == "" {
		return protocol.CallToolResult{}, false, nil, nil
	}
	for {
		mu.Lock()
		rec, exists := t.entries[reqID]
		if !exists {
			t.evictIfFullLocked()
			t.seq++
			rec = &handleIdemRecord{
				state:      handleIdemInFlight,
				specDigest: specDigest,
				doneCh:     make(chan struct{}),
				seq:        t.seq,
			}
			t.entries[reqID] = rec
			mu.Unlock()
			return protocol.CallToolResult{}, false, &HandleIdemLease{mu: mu, table: t, requestID: reqID, rec: rec}, nil
		}
		if rec.specDigest != specDigest {
			mu.Unlock()
			return protocol.CallToolResult{}, false, nil, fmt.Errorf("%w: %s",
				protocol.ErrInvalidParams, strings.ReplaceAll(t.driftTmpl, "{request_id}", reqID),
			)
		}
		switch rec.state {
		case handleIdemActive:
			res := rec.result
			mu.Unlock()
			return res, true, nil, nil
		case handleIdemClosed:
			mu.Unlock()
			return protocol.CallToolResult{}, false, nil, fmt.Errorf("%w: %s",
				errClosedSentinel, strings.ReplaceAll(t.closedTmpl, "{request_id}", reqID),
			)
		}
		waitCh := rec.doneCh
		mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return protocol.CallToolResult{}, false, nil, ctx.Err()
		}
	}
}

func (t *HandleIdemTable) MarkClosedLocked(reqID, handleToken string) {
	if t == nil || reqID == "" {
		return
	}
	if rec, ok := t.entries[reqID]; ok && rec.state == handleIdemActive && rec.handleToken == handleToken {
		rec.state = handleIdemClosed
	}
}

func (t *HandleIdemTable) MarkAllActiveClosedLocked() {
	if t == nil {
		return
	}
	for _, rec := range t.entries {
		if rec.state == handleIdemActive {
			rec.state = handleIdemClosed
		}
	}
}

func (t *HandleIdemTable) evictIfFullLocked() {
	if len(t.entries) < t.maxCap {
		return
	}
	var victimKey string
	var victimSeq uint64
	victimClosed := false
	for k, v := range t.entries {
		if v.state == handleIdemInFlight {
			continue
		}
		isClosed := v.state == handleIdemClosed
		if isBetterIdemVictim(victimKey, victimClosed, victimSeq, isClosed, v.seq) {
			victimKey, victimSeq, victimClosed = k, v.seq, isClosed
		}
	}
	if victimKey != "" {
		delete(t.entries, victimKey)
	}
}

func isBetterIdemVictim(victimKey string, victimClosed bool, victimSeq uint64, isClosed bool, seq uint64) bool {
	if victimKey == "" {
		return true
	}
	if isClosed != victimClosed {
		return isClosed
	}
	return seq < victimSeq
}

type TTLStopper struct {
	ch    chan struct{}
	timer ports.Timer
	once  sync.Once
}

func (s *TTLStopper) Cancel() {
	if s == nil || s.ch == nil {
		return
	}
	s.once.Do(func() {
		if s.timer != nil {
			s.timer.Stop()
		}
		close(s.ch)
	})
}

func ScheduleTTLTimer(
	nurseryPtr **conc.Nursery,
	clk ports.Clock,
	ttlSec uint64,
	onExpire func(context.Context),
) (*TTLStopper, error) {
	if ttlSec == 0 || clk == nil || onExpire == nil {
		return nil, nil
	}
	if *nurseryPtr == nil {
		n, err := conc.NewNursery(context.Background())
		if err != nil {
			return nil, err
		}
		*nurseryPtr = n
	}
	timer := clk.NewTimer(time.Duration(ttlSec) * time.Second)
	stopper := &TTLStopper{ch: make(chan struct{}), timer: timer}
	if err := (*nurseryPtr).Go(func(nCtx context.Context) error {
		defer timer.Stop()
		select {
		case <-nCtx.Done():
			return nil
		case <-stopper.ch:
			return nil
		case <-timer.C():
			select {
			case <-nCtx.Done():
				return nil
			case <-stopper.ch:
				return nil
			default:
			}
			onExpire(nCtx)
			return nil
		}
	}); err != nil {
		timer.Stop()
		return nil, err
	}
	return stopper, nil
}
