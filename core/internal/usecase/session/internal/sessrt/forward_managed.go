package sessrt

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// ManagedForward 持留池钉选可撤销 TransportConn 与 ForwarderPort 返回的 ForwardHandle，
// 确保 100% 转发（含 L3 TUN）经 ForwarderPort 统一监管且吊销时即时终止、0 泄漏（ADR-019 A1）；
// 零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ManagedForward struct {
	valid                            bool
	spec                             ports.ForwardSpec
	boundAddr                        string
	handle                           ports.ForwardHandle
	conn                             ports.TransportConn
	nursery                          *conc.Nursery
	doneCh                           chan struct{}
	closed                           atomic.Bool
	remaining                        atomic.Int32
	ioCloseOnce, doneOnce, closeOnce sync.Once
	err                              sessplan.FirstErr
}

// StartManagedForward 启动受管长驻 SSH 转发并在 Nursery 监督下监听其生命周期与连接吊销。
func StartManagedForward(
	leaseCtx, revokeCtx context.Context,
	forwarder ports.ForwarderPort,
	conn ports.TransportConn,
	spec ports.ForwardSpec,
	bindOpts ports.ForwardBindOptions,
) (*ManagedForward, error) {
	if err := leaseCtx.Err(); err != nil {
		return nil, err
	}
	fh, err := forwarder.StartForward(revokeCtx, conn, spec, bindOpts)
	if err != nil {
		return nil, err
	}
	if leaseCtx.Err() != nil || fh == nil || !fh.IsValid() || fh.BoundAddr() == "" {
		_ = sessplan.CloseClosers(fh)
		return nil, sessplan.FirstNonNilErr(leaseCtx.Err(), domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardHandle")))
	}
	mf := &ManagedForward{valid: true, spec: spec, boundAddr: fh.BoundAddr(), handle: fh, conn: conn, doneCh: make(chan struct{})}
	return finishManagedForward(revokeCtx, mf, func(wCtx context.Context) error {
		return mf.watchHandle(wCtx, fh)
	})
}

func (f *ManagedForward) watchHandle(wCtx context.Context, fh ports.ForwardHandle) error {
	defer func() { _ = f.closeIO() }()
	if wCtx.Err() != nil {
		return nil
	}
	select {
	case <-wCtx.Done():
	case <-fh.Done():
		// 仅在非主动撤销/关闭路径下记录底层转发故障或上游断连，避免与 StopForward 竞争误报 ErrClosed。
		if wCtx.Err() == nil && !f.closed.Load() {
			if fErr := fh.Err(); fErr != nil {
				f.err.Record(fErr)
			} else if !f.conn.IsAlive() {
				f.err.Record(ports.ErrClosed)
			}
		}
	}
	return nil
}

func finishManagedForward(revokeCtx context.Context, mf *ManagedForward, workers ...func(context.Context) error) (*ManagedForward, error) {
	n, err := conc.NewNursery(revokeCtx)
	if err != nil {
		_ = mf.closeIO()
		mf.markDone()
		return nil, err
	}
	mf.nursery = n
	// 仅在全部受监督协程退出且 I/O 已关闭后关闭 doneCh，建立所有 mf.err.Record -> <-info.Done() 的严格 happens-before 边。
	mf.remaining.Store(int32(len(workers)))
	for _, w := range workers {
		worker := w
		if err := n.Go(func(wCtx context.Context) error {
			defer func() {
				if mf.remaining.Add(-1) == 0 {
					_ = mf.closeIO()
					mf.markDone()
				}
			}()
			return worker(wCtx)
		}); err != nil {
			_ = mf.Close()
			return nil, err
		}
	}
	return mf, nil
}

// IsValid 仅校验托管槽位资源已正确构造，确保对端 EOF 关闭隧道后 InspectForward 仍能返回 Active()==false 快照。
func (f *ManagedForward) IsValid() bool { return f != nil && f.valid }

// IsActive 报告受管转发当前是否仍处于活跃监听/工作状态。
func (f *ManagedForward) IsActive() bool {
	return f != nil && f.valid && !f.closed.Load() && f.handle != nil && f.handle.IsValid()
}

// Spec 返回受管转发的规格快照。
func (f *ManagedForward) Spec() ports.ForwardSpec {
	if f == nil {
		return sessplan.ZeroVal[ports.ForwardSpec]()
	}
	return f.spec
}

// BoundAddr 返回受管转发的实际绑定地址。
func (f *ManagedForward) BoundAddr() string {
	if f == nil {
		return ""
	}
	return f.boundAddr
}

// Done 返回在全部受监督协程退出并关闭 I/O 后关闭的只读完成通道。
func (f *ManagedForward) Done() <-chan struct{} {
	if f == nil {
		return nil
	}
	return f.doneCh
}

// Handle 返回底层受管 ForwardHandle 视图。
func (f *ManagedForward) Handle() ports.ForwardHandle {
	if f == nil {
		return nil
	}
	return f.handle
}

// Err 返回受管转发的终态或首个底层错误。
func (f *ManagedForward) Err() error {
	if f == nil || !f.valid {
		return ports.ErrClosed
	}
	if f.handle != nil {
		return sessplan.FirstNonNilErr(f.handle.Err(), f.err.Get())
	}
	return f.err.Get()
}

func (f *ManagedForward) closeIO() error {
	var err error
	f.ioCloseOnce.Do(func() {
		f.closed.Store(true)
		err = sessplan.CloseClosers(f.handle, f.conn)
		f.err.Record(err)
	})
	return err
}

func (f *ManagedForward) markDone() {
	f.doneOnce.Do(func() { close(f.doneCh) })
}

// Close 幂等取消监督 Nursery、关闭转发句柄与底层连接，并等待全部协程排空。
func (f *ManagedForward) Close() error {
	if f == nil || !f.valid {
		return nil
	}
	f.closeOnce.Do(func() {
		f.closed.Store(true)
		f.nursery.Cancel(ports.ErrClosed)
		f.err.Record(errors.Join(f.closeIO(), f.nursery.Close()))
		f.markDone()
	})
	return f.Err()
}
