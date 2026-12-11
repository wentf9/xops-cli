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

func NewPTYReadResult(data []byte, eof bool, droppedBytes uint64) PTYReadResult {
	return PTYReadResult{data: data, eof: eof, droppedBytes: droppedBytes, valid: true}
}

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

func NewPTYStatus(hs pool.HandleStatus, term string, size ports.TerminalSize, bufferedBytes int, droppedBytes uint64, eof, active bool) PTYStatus {
	return PTYStatus{
		handleStatus: hs, term: term, size: size, bufferedBytes: bufferedBytes,
		droppedBytes: droppedBytes, eof: eof, active: active, val: true,
	}
}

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

func (i ForwardInfo) IsValid() bool {
	return i.valid && i.handle.IsValid() && i.spec.IsValid() && i.boundAddr != ""
}
func (i ForwardInfo) IsZero() bool            { return !i.IsValid() }
func (i ForwardInfo) Spec() ports.ForwardSpec { return i.spec }
func (i ForwardInfo) BoundAddr() string       { return i.boundAddr }
func (i ForwardInfo) Handle() plan.ManagedHandle[plan.KindTunnel] {
	if !i.IsValid() {
		return algebraic.Zero[plan.ManagedHandle[plan.KindTunnel]]()
	}
	return i.handle
}

func (i ForwardInfo) Done() <-chan struct{} {
	if !i.IsValid() {
		return nil
	}
	return i.doneCh
}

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

func NewForwardInfo(handle plan.ManagedHandle[plan.KindTunnel], spec ports.ForwardSpec, boundAddr string, doneCh <-chan struct{}, waitErr func() error) ForwardInfo {
	return ForwardInfo{handle: handle, spec: spec, boundAddr: boundAddr, doneCh: doneCh, waitErr: waitErr, valid: true}
}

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

func NewForwardStatus(hs pool.HandleStatus, spec ports.ForwardSpec, boundAddr string, active bool, err error) ForwardStatus {
	return ForwardStatus{handleStatus: hs, spec: spec, boundAddr: boundAddr, active: active, err: err, val: true}
}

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

func (i ControlMasterInfo) Done() <-chan struct{} {
	if !i.IsValid() {
		return nil
	}
	return i.doneCh
}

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
