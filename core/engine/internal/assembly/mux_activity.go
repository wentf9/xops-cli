package assembly

import (
	"context"
	"errors"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

type MuxActivityHub struct {
	mu      sync.Mutex
	session *ucsess.Service
	bySock  map[string]plan.ManagedHandle[plan.KindMux]
}

func NewMuxActivityHub() *MuxActivityHub {
	return &MuxActivityHub{bySock: make(map[string]plan.ManagedHandle[plan.KindMux])}
}

func (h *MuxActivityHub) Bind(svc *ucsess.Service) {
	if h != nil {
		h.mu.Lock()
		h.session = svc
		h.mu.Unlock()
	}
}

func (h *MuxActivityHub) Register(socketPath string, handle plan.ManagedHandle[plan.KindMux], doneCh <-chan struct{}) {
	key := engineutil.NormalizeMuxSocketKey(socketPath)
	if h == nil || key == "" || !handle.IsValid() {
		return
	}
	if doneCh != nil {
		select {
		case <-doneCh:
			return
		default:
		}
	}
	h.mu.Lock()
	h.bySock[key] = handle
	h.mu.Unlock()
}

func (h *MuxActivityHub) UnregisterHandle(handle plan.ManagedHandle[plan.KindMux]) {
	if h == nil || !handle.IsValid() {
		return
	}
	h.mu.Lock()
	for k, cur := range h.bySock {
		if cur.Equal(handle) {
			delete(h.bySock, k)
		}
	}
	h.mu.Unlock()
}

func (h *MuxActivityHub) Clear() {
	if h != nil {
		h.mu.Lock()
		clear(h.bySock)
		h.mu.Unlock()
	}
}

func (h *MuxActivityHub) Notify(ctx context.Context, socketAddr string, kind mux.SocketActivityKind) {
	key := engineutil.NormalizeMuxSocketKey(socketAddr)
	if h == nil || key == "" {
		return
	}
	if kind == mux.SocketActivityClosed {
		h.mu.Lock()
		delete(h.bySock, key)
		h.mu.Unlock()
		return
	}
	if ctx == nil || ctx.Err() != nil {
		return
	}
	h.mu.Lock()
	svc, handle := h.session, h.bySock[key]
	h.mu.Unlock()
	if svc == nil || !handle.IsValid() {
		return
	}
	delta := 0
	switch kind {
	case mux.SocketActivityClientEnter:
		delta = 1
	case mux.SocketActivityClientLeave:
		delta = -1
	}
	if err := svc.TouchControlMasterActivity(ctx, handle, delta); errors.Is(err, pool.ErrHandleNotFound) || errors.Is(err, pool.ErrHandleRevoked) {
		h.mu.Lock()
		if cur, ok := h.bySock[key]; ok && cur.Equal(handle) {
			delete(h.bySock, key)
		}
		h.mu.Unlock()
	}
}
