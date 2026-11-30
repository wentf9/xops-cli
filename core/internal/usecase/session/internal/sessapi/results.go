package sessapi

import (
	"bytes"
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// PTYReadResult 封装单次 ReadPTY 的不可变输出快照；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type PTYReadResult struct {
	data         []byte
	eof, valid   bool
	droppedBytes uint64
}

func (r PTYReadResult) IsValid() bool        { return r.valid }
func (r PTYReadResult) IsZero() bool         { return !r.valid }
func (r PTYReadResult) Data() []byte         { return bytes.Clone(r.data) }
func (r PTYReadResult) EOF() bool            { return r.valid && r.eof }
func (r PTYReadResult) DroppedBytes() uint64 { return r.droppedBytes }

// NewPTYReadResult 构造有效的 PTYReadResult 输出快照（data 由调用方移交所有权，访问器返回防御性拷贝）。
func NewPTYReadResult(data []byte, eof bool, droppedBytes uint64) PTYReadResult {
	return PTYReadResult{data: data, eof: eof, droppedBytes: droppedBytes, valid: true}
}

// PTYStatus 表示持久 PTY 句柄的不可变只读状态快照；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type PTYStatus struct {
	handleStatus     pool.HandleStatus
	term             string
	size             ports.TerminalSize
	bufferedBytes    int
	droppedBytes     uint64
	eof, active, val bool
}

func (st PTYStatus) IsValid() bool                   { return st.val && st.handleStatus.IsValid() }
func (st PTYStatus) IsZero() bool                    { return !st.IsValid() }
func (st PTYStatus) HandleStatus() pool.HandleStatus { return st.handleStatus }
func (st PTYStatus) Term() string                    { return st.term }
func (st PTYStatus) Size() ports.TerminalSize        { return st.size }
func (st PTYStatus) BufferedBytes() int              { return st.bufferedBytes }
func (st PTYStatus) DroppedBytes() uint64            { return st.droppedBytes }
func (st PTYStatus) EOF() bool                       { return st.val && st.eof }
func (st PTYStatus) Active() bool                    { return st.IsValid() && st.active }

// NewPTYStatus 基于连接池句柄状态与 PTY 运行态快照构造有效的 PTYStatus。
func NewPTYStatus(hs pool.HandleStatus, term string, size ports.TerminalSize, bufferedBytes int, droppedBytes uint64, eof, active bool) PTYStatus {
	return PTYStatus{
		handleStatus: hs, term: term, size: size, bufferedBytes: bufferedBytes,
		droppedBytes: droppedBytes, eof: eof, active: active, val: true,
	}
}

// ForwardInfo 封装成功启动的受管长驻转发句柄与绑定地址元信息；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ForwardInfo struct {
	handle    plan.ManagedHandle[plan.KindTunnel]
	spec      ports.ForwardSpec
	boundAddr string
	doneCh    <-chan struct{}
	waitErr   func() error
	valid     bool
}

// ForwardInfo 零值安全只读访问器与响应式停机等待方法（供 entry/cli -N 前台隧道零轮询阻塞等待）。
func (i ForwardInfo) IsValid() bool {
	return i.valid && i.handle.IsValid() && i.spec.IsValid() && i.boundAddr != ""
}
func (i ForwardInfo) IsZero() bool            { return !i.IsValid() }
func (i ForwardInfo) Spec() ports.ForwardSpec { return i.spec }
func (i ForwardInfo) BoundAddr() string       { return i.boundAddr }
func (i ForwardInfo) Handle() plan.ManagedHandle[plan.KindTunnel] {
	if !i.IsValid() {
		return sessplan.ZeroVal[plan.ManagedHandle[plan.KindTunnel]]()
	}
	return i.handle
}

// Done 返回只读完成信号通道：受管转发终止并释放本地监听/资源后关闭；零值/无效返回 nil。
func (i ForwardInfo) Done() <-chan struct{} {
	if !i.IsValid() {
		return nil
	}
	return i.doneCh
}

// Wait 阻塞等待受管转发终止或 ctx 取消，并在终止后返回终态传输错误（正常 StopForward 停止返回 nil，零值严格失败关闭）。
func (i ForwardInfo) Wait(ctx context.Context) error {
	if ctx == nil {
		return domi18n.WrapSentinel(sessplan.ErrNilContext, ports.ErrNilContext)
	}
	if !i.IsValid() || i.doneCh == nil {
		return domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardInfo"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-i.doneCh:
		if i.waitErr != nil {
			return i.waitErr()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// NewForwardInfo 构造有效的受管转发结果快照（供父包 session 在 //xops:opaque 边界外构造）。
func NewForwardInfo(handle plan.ManagedHandle[plan.KindTunnel], spec ports.ForwardSpec, boundAddr string, doneCh <-chan struct{}, waitErr func() error) ForwardInfo {
	return ForwardInfo{handle: handle, spec: spec, boundAddr: boundAddr, doneCh: doneCh, waitErr: waitErr, valid: true}
}

// ForwardStatus 表示受管隧道转发句柄的不可变只读状态快照；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ForwardStatus struct {
	handleStatus pool.HandleStatus
	spec         ports.ForwardSpec
	boundAddr    string
	active, val  bool
	err          error
}

func (st ForwardStatus) IsValid() bool {
	return st.val && st.handleStatus.IsValid() && st.spec.IsValid()
}
func (st ForwardStatus) IsZero() bool                    { return !st.IsValid() }
func (st ForwardStatus) HandleStatus() pool.HandleStatus { return st.handleStatus }
func (st ForwardStatus) Spec() ports.ForwardSpec         { return st.spec }
func (st ForwardStatus) BoundAddr() string               { return st.boundAddr }
func (st ForwardStatus) Active() bool                    { return st.IsValid() && st.active }
func (st ForwardStatus) Err() error                      { return st.err }

// NewForwardStatus 基于连接池句柄状态与受管转发运行态构造有效的 ForwardStatus。
func NewForwardStatus(hs pool.HandleStatus, spec ports.ForwardSpec, boundAddr string, active bool, err error) ForwardStatus {
	return ForwardStatus{handleStatus: hs, spec: spec, boundAddr: boundAddr, active: active, err: err, val: true}
}

// ControlMasterInfo 封装 ControlMaster 启动或复用已有主进程的不可变结果；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ControlMasterInfo struct {
	handle                algebraic.Option[plan.ManagedHandle[plan.KindMux]]
	socketPath            pathalg.LocalSourcePath
	reusedExisting, valid bool
	masterPID             uint32
	effectiveMaster       option.ControlMasterMode
	effectivePersist      option.ControlPersistSpec
	doneCh                <-chan struct{}
	waitErr               func() error
}

// ControlMasterInfo 零值安全只读访问器与响应式停机等待方法（供 entry/muxdaemon 零轮询阻塞等待）。
func (i ControlMasterInfo) IsValid() bool {
	if !i.valid || !i.socketPath.IsValid() || !i.effectiveMaster.IsSet() {
		return false
	}
	if i.reusedExisting {
		return i.handle.IsNone() && i.masterPID > 0
	}
	h, ok := i.handle.Get()
	return ok && h.IsValid()
}
func (i ControlMasterInfo) IsZero() bool { return !i.IsValid() }
func (i ControlMasterInfo) Handle() algebraic.Option[plan.ManagedHandle[plan.KindMux]] {
	return i.handle
}
func (i ControlMasterInfo) SocketPath() pathalg.LocalSourcePath         { return i.socketPath }
func (i ControlMasterInfo) ReusedExisting() bool                        { return i.IsValid() && i.reusedExisting }
func (i ControlMasterInfo) MasterPID() uint32                           { return i.masterPID }
func (i ControlMasterInfo) EffectiveMaster() option.ControlMasterMode   { return i.effectiveMaster }
func (i ControlMasterInfo) EffectivePersist() option.ControlPersistSpec { return i.effectivePersist }

// Done 返回只读完成信号通道：受管主进程退出并完成监听清理后关闭；复用外部主进程时返回已关闭通道；零值/无效返回 nil。
func (i ControlMasterInfo) Done() <-chan struct{} {
	if !i.IsValid() {
		return nil
	}
	return i.doneCh
}

// Wait 阻塞等待 ControlMaster 退出或 ctx 取消：
//   - 零值/无效时严格失败关闭返回 sessplan.ErrInvalidRequest；ctx == nil 返回 sessplan.ErrNilContext；
//   - 复用已有外部主进程时直接按 ctx 状态返回 nil / ctx.Err()；
//   - 正常 -O exit / -O stop 与 ControlPersist 空闲到期（ErrMuxPersistExpired）映射为 nil，其余传输故障原样透传（即使句柄已自动回收）。
func (i ControlMasterInfo) Wait(ctx context.Context) error {
	if ctx == nil {
		return domi18n.WrapSentinel(sessplan.ErrNilContext, ports.ErrNilContext)
	}
	if !i.IsValid() {
		return domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ControlMasterInfo"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if i.reusedExisting || i.doneCh == nil {
		return nil
	}
	select {
	case <-i.doneCh:
		if i.waitErr != nil {
			return i.waitErr()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// NewManagedControlMasterInfo 构造受本进程连接池托管的新建 ControlMasterInfo。
func NewManagedControlMasterInfo(
	handle plan.ManagedHandle[plan.KindMux],
	socketPath pathalg.LocalSourcePath,
	effMaster option.ControlMasterMode,
	effPersist option.ControlPersistSpec,
	doneCh <-chan struct{},
	waitErr func() error,
) ControlMasterInfo {
	return ControlMasterInfo{
		handle: algebraic.Some(handle), socketPath: socketPath,
		effectiveMaster: effMaster, effectivePersist: effPersist,
		doneCh: doneCh, waitErr: waitErr, valid: true,
	}
}

// NewReusedControlMasterInfo 构造复用外部已有活跃主进程时的 ControlMasterInfo。
func NewReusedControlMasterInfo(
	socketPath pathalg.LocalSourcePath,
	masterPID uint32,
	effMaster option.ControlMasterMode,
	effPersist option.ControlPersistSpec,
	doneCh <-chan struct{},
) ControlMasterInfo {
	return ControlMasterInfo{
		socketPath: socketPath, reusedExisting: true, masterPID: masterPID,
		effectiveMaster: effMaster, effectivePersist: effPersist, doneCh: doneCh, valid: true,
	}
}

// ControlMasterStatus 表示受管 ControlMaster 句柄的不可变只读状态快照；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ControlMasterStatus struct {
	handleStatus     pool.HandleStatus
	socketPath       pathalg.LocalSourcePath
	effectiveMaster  option.ControlMasterMode
	effectivePersist option.ControlPersistSpec
	active, valid    bool
	err              error
}

func (st ControlMasterStatus) IsValid() bool {
	return st.valid && st.handleStatus.IsValid() && st.socketPath.IsValid()
}
func (st ControlMasterStatus) IsZero() bool                              { return !st.IsValid() }
func (st ControlMasterStatus) HandleStatus() pool.HandleStatus           { return st.handleStatus }
func (st ControlMasterStatus) SocketPath() pathalg.LocalSourcePath       { return st.socketPath }
func (st ControlMasterStatus) EffectiveMaster() option.ControlMasterMode { return st.effectiveMaster }
func (st ControlMasterStatus) EffectivePersist() option.ControlPersistSpec {
	return st.effectivePersist
}
func (st ControlMasterStatus) Active() bool { return st.IsValid() && st.active }
func (st ControlMasterStatus) Err() error   { return st.err }

// NewControlMasterStatus 基于连接池句柄状态与 ControlMaster 运行态构造有效的 ControlMasterStatus。
func NewControlMasterStatus(
	hs pool.HandleStatus,
	socketPath pathalg.LocalSourcePath,
	effMaster option.ControlMasterMode,
	effPersist option.ControlPersistSpec,
	active bool,
	err error,
) ControlMasterStatus {
	return ControlMasterStatus{
		handleStatus: hs, socketPath: socketPath, effectiveMaster: effMaster,
		effectivePersist: effPersist, active: active, err: err, valid: true,
	}
}
