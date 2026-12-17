// Package tools 实现 MCP 全部判别式工具的调度与处理器。
package tools

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	ErrInvalidConfig          = errors.New("mcpruntime/tools: invalid RegistryConfig")
	ErrRegistryNotInitialized = errors.New("mcpruntime/tools: Registry is not initialized")
	ErrServiceUnavailable     = errors.New("mcpruntime/tools: required usecase service is not configured")
	ErrHandleNotFound         = protocol.ErrHandleNotFound
)

const defaultMaxTrackedHandles = 256

//xops:opaque
//xops:failclosed
type TransferBinding struct {
	transferID security.OperationID
	plan       plan.SealedConnectionPlan
	nodeID     string
	handle     plan.ManagedHandle[plan.KindTransfer]
	direction  fsm.TransferDirection
	localRoot  algebraic.Option[pathalg.LocalDir]
	localDest  algebraic.Option[pathalg.LocalRootedDest]
	totalBytes uint64
	sessionID  string
	valid      bool
}

func (b TransferBinding) IsValid() bool {
	return b.valid && b.transferID.IsValid() && b.plan.IsValid() && b.handle.IsValid() && b.direction.IsValid()
}

func (b TransferBinding) TransferID() security.OperationID                     { return b.transferID }
func (b TransferBinding) Plan() plan.SealedConnectionPlan                      { return b.plan }
func (b TransferBinding) NodeID() string                                       { return b.nodeID }
func (b TransferBinding) Handle() plan.ManagedHandle[plan.KindTransfer]        { return b.handle }
func (b TransferBinding) Direction() fsm.TransferDirection                     { return b.direction }
func (b TransferBinding) LocalRoot() algebraic.Option[pathalg.LocalDir]        { return b.localRoot }
func (b TransferBinding) LocalDest() algebraic.Option[pathalg.LocalRootedDest] { return b.localDest }
func (b TransferBinding) TotalBytes() uint64                                   { return b.totalBytes }

func (b TransferBinding) SessionID() string {
	if !b.IsValid() {
		return ""
	}
	return b.sessionID
}

type CallMeta struct {
	Approver  ports.ApprovalPort
	SessionID string
}

type RegistryConfig struct {
	Gate           gate.Authorizer
	Inventory      *ucinv.Service
	Session        *ucsess.Service
	Transfer       *uctrans.Service
	Automation     *ucauto.Service
	Observability  *ucobs.Service
	ScopedFS       ports.ScopedRootFS
	DiagnosticSink ports.DiagnosticSink
	TransferRoot   algebraic.Option[pathalg.LocalDir]
	ArtifactRoot   algebraic.Option[pathalg.LocalDir]
	Clock          ports.Clock
	SystemBus      *events.SystemBus
	MaxHandles     int
}

type execRunner interface {
	Exec(ctx context.Context, req ucsess.ExecRequest) (execution.ExecutionOutcome, error)
	ExecWithSpill(ctx context.Context, req ucsess.ExecRequest, spec ucsess.RemoteSpillSpec) (ucsess.ExecSpillResult, error)
	ExecPrivileged(ctx context.Context, req ucsess.PrivilegeExecRequest) (execution.ExecutionOutcome, error)
	ExecPrivilegedWithSpill(ctx context.Context, req ucsess.PrivilegeExecRequest, spec ucsess.RemoteSpillSpec) (ucsess.ExecSpillResult, error)
}

type batchRunner interface {
	BatchExec(ctx context.Context, req ucauto.BatchExecRequest) (ucauto.BatchExecReport, error)
}

//xops:opaque
//xops:failclosed
type Registry struct {
	gate          gate.Authorizer
	inventory     *ucinv.Service
	session       *ucsess.Service
	execOps       execRunner
	ptyOps        wirecodec.PTYBackend
	transfer      *uctrans.Service
	batchOps      batchRunner
	observability *ucobs.Service
	guiOps        wirecodec.GUISessionBackend
	scopedFS      ports.ScopedRootFS
	diagSink      ports.DiagnosticSink
	transferRoot  algebraic.Option[pathalg.LocalDir]
	artifactRoot  algebraic.Option[pathalg.LocalDir]
	clock         ports.Clock
	bus           *events.SystemBus
	maxHandles    int

	mu            sync.Mutex
	ptyHandles    map[string]plan.ManagedHandle[plan.KindPTY]
	ptyMeta       map[string]toolutil.PTYMeta
	tunnelHandles map[string]plan.ManagedHandle[plan.KindTunnel]
	guiHandles    map[string]plan.ManagedHandle[plan.KindTunnel]
	guiMeta       map[string]*guiMetaRecord
	muxHandles    map[string]plan.ManagedHandle[plan.KindMux]
	transfers     map[string]TransferBinding
	tunnelMeta    map[string]*tunnelMetaRecord
	tunnelIdem    *toolutil.HandleIdemTable
	guiIdem       *toolutil.HandleIdemTable
	ttlNursery    *conc.Nursery
	drainingTTLs  []*conc.Nursery
	closed        bool
	httpActive    atomic.Bool
	artifactSeq   atomic.Uint64
	diagSeq       atomic.Uint64
	valid         bool
}

func NewRegistry(cfg RegistryConfig) (*Registry, error) {
	if cfg.Gate == nil {
		return nil, fmt.Errorf("%w: Gate must not be nil", ErrInvalidConfig)
	}
	if tr, ok := cfg.TransferRoot.Get(); ok && !tr.IsValid() {
		return nil, fmt.Errorf("%w: TransferRoot is invalid", ErrInvalidConfig)
	}
	if ar, ok := cfg.ArtifactRoot.Get(); ok && !ar.IsValid() {
		return nil, fmt.Errorf("%w: ArtifactRoot is invalid", ErrInvalidConfig)
	}
	if cfg.MaxHandles < 0 {
		return nil, fmt.Errorf("%w: MaxHandles cannot be negative", ErrInvalidConfig)
	}
	maxH := cfg.MaxHandles
	if maxH == 0 {
		maxH = defaultMaxTrackedHandles
	}
	var inv *ucinv.Service
	if cfg.Inventory != nil {
		inv = cfg.Inventory.ForMCPSandbox()
	}
	var execOps execRunner
	if cfg.Session != nil {
		execOps = cfg.Session
	}
	var batchOps batchRunner
	if cfg.Automation != nil {
		batchOps = cfg.Automation
	}
	return &Registry{
		gate:          cfg.Gate,
		inventory:     inv,
		session:       cfg.Session,
		execOps:       execOps,
		ptyOps:        wirecodec.NewSessionPTYBackend(cfg.Session),
		transfer:      cfg.Transfer,
		batchOps:      batchOps,
		observability: cfg.Observability,
		guiOps:        wirecodec.NewObsGUISessionBackend(cfg.Observability),
		scopedFS:      cfg.ScopedFS,
		diagSink:      cfg.DiagnosticSink,
		transferRoot:  cfg.TransferRoot,
		artifactRoot:  cfg.ArtifactRoot,
		clock:         cfg.Clock,
		bus:           cfg.SystemBus,
		maxHandles:    maxH,
		ptyHandles:    make(map[string]plan.ManagedHandle[plan.KindPTY]),
		ptyMeta:       make(map[string]toolutil.PTYMeta),
		tunnelHandles: make(map[string]plan.ManagedHandle[plan.KindTunnel]),
		guiHandles:    make(map[string]plan.ManagedHandle[plan.KindTunnel]),
		guiMeta:       make(map[string]*guiMetaRecord),
		muxHandles:    make(map[string]plan.ManagedHandle[plan.KindMux]),
		transfers:     make(map[string]TransferBinding),
		tunnelMeta:    make(map[string]*tunnelMetaRecord),
		tunnelIdem:    toolutil.NewHandleIdemTable(toolutil.MaxTunnelIdemEntries),
		guiIdem:       toolutil.NewHandleIdemTableWithMessages(toolutil.MaxTunnelIdemEntries, toolutil.GUIRequestIDDriftMsg, toolutil.GUIRequestIDClosedMsg),
		valid:         true,
	}, nil
}

func (r *Registry) SetHTTPActive(active bool) {
	if r == nil || !r.valid {
		return
	}
	r.httpActive.Store(active)
}

func (r *Registry) CallTool(ctx context.Context, name string, rawArgs jsontext.Value, approver ports.ApprovalPort) (protocol.CallToolResult, int, error) {
	return r.CallToolWithMeta(ctx, name, rawArgs, CallMeta{Approver: approver})
}

func (r *Registry) CallToolWithMeta(ctx context.Context, name string, rawArgs jsontext.Value, meta CallMeta) (protocol.CallToolResult, int, error) {
	if r == nil || !r.valid {
		return protocol.CallToolResult{}, protocol.CodeInternalError, ErrRegistryNotInitialized
	}
	if ctx == nil {
		return protocol.CallToolResult{}, protocol.CodeInvalidParams, ports.ErrNilContext
	}
	approver := meta.Approver
	if approver == nil {
		approver = ports.DeniedApprovalPort()
	}
	if r.gate.IsHalted() {
		r.ClearTrackedHandles()
		if isPureClientCancelCause(context.Cause(ctx)) {
			cancelErr := session.ClientCancelledErr()
			errRes, code, encErr := protocol.NewToolErrorResult(cancelErr)
			if encErr != nil {
				return protocol.CallToolResult{}, protocol.CodeInternalError, encErr
			}
			return errRes, code, cancelErr
		}
		return protocol.CallToolResult{}, protocol.CodeGateHalted, gateHaltedOrClientCancelErr(ctx)
	}
	var (
		res protocol.CallToolResult
		err error
	)
	switch name {
	case protocol.ToolNameNodes:
		res, err = r.callNodes(ctx, rawArgs, approver)
	case protocol.ToolNameTerminalExec:
		res, err = r.callTerminalExec(ctx, rawArgs, approver)
	case protocol.ToolNameTerminalSession:
		res, err = r.callTerminalSession(ctx, rawArgs, approver)
	case protocol.ToolNameFile:
		res, err = r.callFile(ctx, rawArgs, approver)
	case protocol.ToolNameTransfer:
		res, err = r.callTransfer(ctx, rawArgs, approver, meta.SessionID)
	case protocol.ToolNameTunnel:
		res, err = r.callTunnel(ctx, rawArgs, approver)
	case protocol.ToolNameGUI:
		res, err = r.callGUI(ctx, rawArgs, approver)
	default:
		err = fmt.Errorf("%w: unknown MCP tool %s", protocol.ErrToolNotFound, name)
	}
	if r.gate.IsHalted() {
		r.ClearTrackedHandles()
		if shouldUpgradeToolErrToGateHalted(err, context.Cause(ctx)) {
			err = gateHaltedOrClientCancelErr(ctx)
		}
	}
	if err != nil {
		errRes, code, encErr := protocol.NewToolErrorResult(err)
		if encErr != nil {
			return protocol.CallToolResult{}, protocol.CodeInternalError, encErr
		}
		return errRes, code, err
	}
	return res, 0, nil
}

func isPureClientCancelCause(ctxCause error) bool {
	return session.IsPureClientCancelCause(ctxCause)
}

func gateHaltedOrClientCancelErr(ctx context.Context) error {
	return session.GateHaltedOrClientCancelErr(ctx)
}

func shouldUpgradeToolErrToGateHalted(err, ctxCause error) bool {
	if errors.Is(err, gate.ErrGateHalted) || errors.Is(err, ports.ErrAuditPostWrite) {
		return false
	}
	if errors.Is(ctxCause, gate.ErrGateHalted) {
		return true
	}
	if isPureClientCancelCause(ctxCause) || errors.Is(err, session.ErrClientCancelled) {
		return false
	}
	return true
}
