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

// MuxActivityHub 将默认 sshnet/mux 控制套接字上的客户端进入/活跃/离开与监听关闭事件
// 安全桥接至 session.Service.TouchControlMasterActivity，保活活跃会话并在监听退出时零泄漏清理索引。
type MuxActivityHub struct {
	mu      sync.Mutex
	session *ucsess.Service
	bySock  map[string]plan.ManagedHandle[plan.KindMux]
}

// NewMuxActivityHub 构造初始为空的 ControlMaster 控制套接字活跃事件桥接器。
func NewMuxActivityHub() *MuxActivityHub {
	return &MuxActivityHub{bySock: make(map[string]plan.ManagedHandle[plan.KindMux])}
}

// Bind 绑定负责接收保活续期通知的 session.Service 实例。
func (h *MuxActivityHub) Bind(svc *ucsess.Service) {
	if h != nil {
		h.mu.Lock()
		h.session = svc
		h.mu.Unlock()
	}
}

// Register 登记套接字路径与 ManagedHandle[KindMux] 的映射；若 doneCh 已关闭则跳过登记以规避快速退出竞态残留。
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

// UnregisterHandle 按句柄精确注销其关联的全部控制套接字映射条目。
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

// Clear 清空全部控制套接字映射（用于 Engine 停机阶段）。
func (h *MuxActivityHub) Clear() {
	if h != nil {
		h.mu.Lock()
		clear(h.bySock)
		h.mu.Unlock()
	}
}

// Notify 响应 sshnet/mux 回调：监听关闭时无条件清理索引，其余活跃事件转发至 session.Service 保活。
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
