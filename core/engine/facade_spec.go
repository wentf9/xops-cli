package engine

import (
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// 公开核心值类型、规格、枚举、嵌套返回子类型及零拷贝请求别名：
// 使受 archbound 约束的 internal/entry/** 与外部宿主仅导入 core/{domain,events,conc,engine} 即可零阻塞消费全量强类型契约。
type (
	Revision                  = ports.Revision
	DurabilityOutcome         = ports.DurabilityOutcome
	InventorySnapshot         = ports.InventorySnapshot
	CrashReconcileReport      = ports.CrashReconcileReport
	ReconcileReport           = ports.CrashReconcileReport
	VaultState                = ports.VaultState
	VaultUnlockMode           = ports.VaultUnlockMode
	VaultStatus               = ports.VaultStatus
	ForwardSpec               = ports.ForwardSpec
	ForwardDirection          = ports.ForwardDirection
	ForwardEndpointKind       = ports.ForwardEndpointKind
	ForwardBindOptionsSpec    = ports.ForwardBindOptionsSpec
	ForwardBindOptions        = ports.ForwardBindOptions
	TUNSpec                   = ports.TUNSpec
	TUNMode                   = ports.TUNMode
	MuxControlAction          = ports.MuxControlAction
	MuxControlResponse        = ports.MuxControlResponse
	MuxConnInfoSpec           = ports.MuxConnInfoSpec
	MuxConnInfo               = ports.MuxConnInfo
	ActiveForwardSnapshotSpec = ports.ActiveForwardSnapshotSpec
	ActiveForwardSnapshot     = ports.ActiveForwardSnapshot
	ActiveChannelSnapshotSpec = ports.ActiveChannelSnapshotSpec
	ActiveChannelSnapshot     = ports.ActiveChannelSnapshot
	ProcessResultSpec         = ports.ProcessResultSpec
	ProcessResult             = ports.ProcessResult
	DiagnosticEventSpec       = ports.DiagnosticRecordSpec
	DiagnosticEvent           = ports.DiagnosticRecord
	DiagnosticSink            = ports.DiagnosticSink
	PrivilegeMethod           = ports.PrivilegeMethod
	PrivilegeRequestSpec      = ports.PrivilegeRequestSpec
	PrivilegeRequest          = ports.PrivilegeRequest
	ShellProbeResult          = ports.ShellProbeResult
	TerminalSize              = ports.TerminalSize
	RemoteFileType            = ports.RemoteFileType
	RemoteFileStat            = ports.RemoteFileStat
	RemoteFileAnchor          = ports.RemoteFileAnchor
	RemoteDirEntry            = ports.RemoteDirEntry
	SecretPromptRequestSpec   = ports.SecretPromptRequestSpec
	SecretPromptRequest       = ports.SecretPromptRequest
	ApprovalSubmission        = gate.ApprovalSubmission
	HandleStatus              = pool.HandleStatus

	ResolvedTarget                   = ucinv.ResolvedTarget
	InventoryQueryRequest            = ucinv.QueryRequest
	HostMutationRequest              = ucinv.HostMutationRequest
	IdentityMutationRequest          = ucinv.IdentityMutationRequest
	NodeMutationRequest              = ucinv.NodeMutationRequest
	InventoryDoctorRequest           = ucinv.DoctorRequest
	SecretRefCheckRequest            = ucinv.SecretRefCheckRequest
	PendingEnrollmentRequest         = ucinv.PendingEnrollmentRequest
	EnrollEncryptedPrivateKeyRequest = ucinv.EnrollEncryptedPrivateKeyRequest
	MutationResult                   = ucinv.MutationResult
	ImportPreview                    = ucinv.ImportPreview
	ImportResult                     = ucinv.ImportResult
	InventoryDoctorRep               = ucinv.DoctorReport
	PendingProbeFunc                 = ucinv.PendingProbeFunc
	PendingEnrollmentResult          = ucinv.PendingEnrollmentResult
	PendingEnrollmentLease           = ucinv.PendingEnrollmentLease
	EnrollEncryptedPrivateKeyResult  = ucinv.EnrollEncryptedPrivateKeyResult

	VaultOpRequest                 = uccred.VaultControlRequest
	InteractiveVaultOpRequest      = uccred.InteractiveVaultControlRequest
	InteractiveVaultControlRequest = uccred.InteractiveVaultControlRequest
	VaultDoctorRequest             = uccred.DoctorRequest
	FindSecretReferencesRequest    = uccred.FindReferencesRequest
	WithSecretRequest              = uccred.WithSecretRequest
	DeleteSecretRequest            = uccred.DeleteSecretRequest
	GCUnreferencedRequest          = uccred.GCUnreferencedRequest
	RotateSecretRequest            = uccred.RotateSecretRequest
	InteractiveRotateSecretRequest = uccred.InteractiveRotateSecretRequest
	VaultSagaRequest               = uccred.VaultSagaRequest
	InteractiveVaultSagaRequest    = uccred.InteractiveVaultSagaRequest
	DoctorSeverity                 = uccred.DoctorSeverity
	DoctorFinding                  = uccred.DoctorFinding
	CredentialDoctorRep            = uccred.DoctorReport
	RetainedSecret                 = uccred.RetainedSecret
	GCUnreferencedResult           = uccred.GCUnreferencedResult
	SagaResult                     = uccred.SagaResult
	GraphMutator                   = uccred.GraphMutator
	OldSecretRefsResolver          = uccred.OldSecretRefsResolver
	NewSecretVerifier              = uccred.NewSecretVerifier

	ExecutionInheritanceSpec    = ucsess.ExecutionInheritanceSpec
	PTYReadRequest              = ucsess.PTYReadRequest
	PTYReadResult               = ucsess.PTYReadResult
	PTYStatus                   = ucsess.PTYStatus
	ForwardInfo                 = ucsess.ForwardInfo
	ForwardStatus               = ucsess.ForwardStatus
	ForwardActivationFailure    = ucsess.ForwardActivationFailure
	SSHForwardsActivationResult = ucsess.SSHForwardsActivationResult
	ControlMasterInfo           = ucsess.ControlMasterInfo
	ControlMasterStatus         = ucsess.ControlMasterStatus
	TextEdit                    = uctrans.TextEdit
	LocalUploadSourceKind       = uctrans.LocalUploadSourceKind
	LocalUploadSource           = uctrans.LocalUploadSource
	TransferSessionOptions      = uctrans.TransferSessionOptions
	RecoverAllTransfersRequest  = uctrans.RecoverAllAuthorizedRequest
	SCPUploadResult             = uctrans.SCPUploadResult
	SCPDownloadResult           = uctrans.SCPDownloadResult
	ReadFileResult              = uctrans.ReadFileResult
	WriteFileResult             = uctrans.WriteFileResult
	PatchFileResult             = uctrans.PatchFileResult
	ListDirResult               = uctrans.ListDirResult
	TransferHandleInfo          = uctrans.TransferHandleInfo
	WriteTransferChunkRes       = uctrans.WriteTransferChunkResult
	PullTransferChunkResult     = uctrans.PullTransferChunkResult
	CommitTransferResult        = uctrans.CommitTransferResult
	TransferRecoveryResult      = uctrans.TransferRecoveryResult
	TransferRecoveryEntry       = uctrans.TransferRecoveryEntry
	RecoverAllResult            = uctrans.RecoverAllResult
	TransferStatusSnapshot      = uctrans.TransferStatusSnapshot
	TargetNodeSpec              = ucauto.TargetNodeSpec
	TargetNode                  = ucauto.TargetNode
	NodeStreamFactory           = ucauto.NodeStreamFactory
	BatchNodeResult             = ucauto.BatchNodeResult
	BatchExecReport             = ucauto.BatchExecReport
	PlaybookRunResult           = ucauto.PlaybookRunResult
	DiskMetric                  = ucobs.DiskMetric
	ProcessMetric               = ucobs.ProcessMetric
	HostMetricsFrame            = ucobs.HostMetricsFrame
	GUIActionKind               = ucobs.GUIActionKind
	GUISessionKind              = ucobs.GUISessionKind
	ScrollDirection             = ucobs.ScrollDirection
	GUIActionSpec               = ucobs.GUIActionSpec
	GUIArtifactDest             = ucobs.GUIArtifactDest
	GUISessionSpec              = ucobs.GUISessionSpec
	ProcessedScreenshot         = ucobs.ProcessedScreenshot
	LogTargetKind               = ucobs.LogTargetKind
	LogTarget                   = ucobs.LogTarget
	ProcessSortBy               = ucobs.ProcessSortBy
	ProjectionConfig            = ucobs.ProjectionConfig
	OperationView               = ucobs.OperationView
	MetricPoint                 = ucobs.MetricPoint
	LogEntry                    = ucobs.LogEntry
	DiagnosticRecord            = ucobs.DiagnosticRecord
	PoolRecord                  = ucobs.PoolRecord
	ProjectionSnapshot          = ucobs.ProjectionSnapshot
	MetricsStreamResult         = ucobs.MetricsStreamResult
	LogStreamResult             = ucobs.LogStreamResult
	GUIExecResult               = ucobs.GUIExecResult
	GUISessionInfo              = ucobs.GUISessionInfo
	GUISessionStatus            = ucobs.GUISessionStatus
)

// 公开端口与用例枚举常量别名（零 core/ports 与 core/internal 导入即可穷尽 switch）。
const (
	VaultStateInvalid         = ports.VaultStateInvalid
	VaultStateUninitialized   = ports.VaultStateUninitialized
	VaultStateLocked          = ports.VaultStateLocked
	VaultStateUnlocked        = ports.VaultStateUnlocked
	VaultUnlockModeInvalid    = ports.VaultUnlockModeInvalid
	VaultUnlockModePassphrase = ports.VaultUnlockModePassphrase
	VaultUnlockModeKeyFile    = ports.VaultUnlockModeKeyFile
	PrivilegeMethodInvalid    = ports.PrivilegeMethodInvalid
	PrivilegeMethodSudo       = ports.PrivilegeMethodSudo
	PrivilegeMethodSu         = ports.PrivilegeMethodSu
	PrivilegeMethodDoas       = ports.PrivilegeMethodDoas
	ForwardDirectionInvalid   = ports.ForwardDirectionInvalid
	ForwardLocal              = ports.ForwardLocal
	ForwardRemote             = ports.ForwardRemote
	ForwardDynamic            = ports.ForwardDynamic
	ForwardTUN                = ports.ForwardTUN
	ForwardEndpointInvalid    = ports.ForwardEndpointInvalid
	ForwardEndpointTCP        = ports.ForwardEndpointTCP
	ForwardEndpointUnix       = ports.ForwardEndpointUnix
	TUNModeInvalid            = ports.TUNModeInvalid
	TUNModePointToPoint       = ports.TUNModePointToPoint
	TUNModeEthernet           = ports.TUNModeEthernet
	TUNUnitAny                = ports.TUNUnitAny
	MuxActionInvalid          = ports.MuxActionInvalid
	MuxActionCheck            = ports.MuxActionCheck
	MuxActionForward          = ports.MuxActionForward
	MuxActionCancel           = ports.MuxActionCancel
	MuxActionExit             = ports.MuxActionExit
	MuxActionStop             = ports.MuxActionStop
	MuxActionProxy            = ports.MuxActionProxy
	MuxActionConnInfo         = ports.MuxActionConnInfo
	MuxActionChannels         = ports.MuxActionChannels
	DiagnosticLevelMin        = ports.DiagnosticLevelMin
	DiagnosticLevelMax        = ports.DiagnosticLevelMax
	RemoteFileTypeInvalid     = ports.RemoteFileTypeInvalid
	RemoteFileRegular         = ports.RemoteFileRegular
	RemoteFileDir             = ports.RemoteFileDir
	RemoteFileSymlink         = ports.RemoteFileSymlink
	RemoteFileOther           = ports.RemoteFileOther
	DoctorSeverityInvalid     = uccred.DoctorSeverityInvalid
	DoctorSeverityInfo        = uccred.DoctorSeverityInfo
	DoctorSeverityWarn        = uccred.DoctorSeverityWarn
	DoctorSeverityError       = uccred.DoctorSeverityError
	LocalUploadSourceInvalid  = uctrans.LocalUploadSourceInvalid
	LocalUploadSourceOperator = uctrans.LocalUploadSourceOperator
	LocalUploadSourceScoped   = uctrans.LocalUploadSourceScoped
	LogTargetInvalid          = ucobs.LogTargetInvalid
	LogTargetFile             = ucobs.LogTargetFile
	LogTargetDocker           = ucobs.LogTargetDocker
	ProcessSortInvalid        = ucobs.ProcessSortInvalid
	ProcessSortCPU            = ucobs.ProcessSortCPU
	ProcessSortMem            = ucobs.ProcessSortMem
	GUIActionInvalid          = ucobs.GUIActionInvalid
	GUIActionScreenshot       = ucobs.GUIActionScreenshot
	GUIActionClick            = ucobs.GUIActionClick
	GUIActionDoubleClick      = ucobs.GUIActionDoubleClick
	GUIActionRightClick       = ucobs.GUIActionRightClick
	GUIActionMove             = ucobs.GUIActionMove
	GUIActionDrag             = ucobs.GUIActionDrag
	GUIActionScroll           = ucobs.GUIActionScroll
	GUIActionType             = ucobs.GUIActionType
	GUIActionKey              = ucobs.GUIActionKey
	ScrollDirectionInvalid    = ucobs.ScrollDirectionInvalid
	ScrollUp                  = ucobs.ScrollUp
	ScrollDown                = ucobs.ScrollDown
	ScrollLeft                = ucobs.ScrollLeft
	ScrollRight               = ucobs.ScrollRight
	GUISessionInvalid         = ucobs.GUISessionInvalid
	GUISessionX11             = ucobs.GUISessionX11
	GUISessionVNC             = ucobs.GUISessionVNC
)

// 不透明值类型公开构造器与解析器薄转发函数（严禁 var NewX = ... 以满足 xopsvet/noimplicit）。
func NewSecretPromptRequest(s SecretPromptRequestSpec) (SecretPromptRequest, error) {
	return mapRes(ports.NewSecretPromptRequest(s))
}
func ParseVaultState(raw string) (VaultState, error) { return mapRes(ports.ParseVaultState(raw)) }
func ParseVaultUnlockMode(raw string) (VaultUnlockMode, error) {
	return mapRes(ports.ParseVaultUnlockMode(raw))
}
func NewPrivilegeRequest(s PrivilegeRequestSpec) (PrivilegeRequest, error) {
	return mapRes(ports.NewPrivilegeRequest(s))
}
func ParsePrivilegeMethod(s string) (PrivilegeMethod, error) {
	return mapRes(ports.ParsePrivilegeMethod(s))
}
func NewForwardSpec(d ForwardDirection, b, t string) (ForwardSpec, error) {
	return mapRes(ports.NewForwardSpec(d, b, t))
}
func NewTypedForwardSpec(d ForwardDirection, bk ForwardEndpointKind, b string, tk ForwardEndpointKind, t string) (ForwardSpec, error) {
	return mapRes(ports.NewTypedForwardSpec(d, bk, b, tk, t))
}
func NewForwardTUNSpec(tun TUNSpec) (ForwardSpec, error) { return mapRes(ports.NewForwardTUNSpec(tun)) }
func DefaultForwardBindOptions() ForwardBindOptions      { return ports.DefaultForwardBindOptions() }
func NewForwardBindOptions(s ForwardBindOptionsSpec) (ForwardBindOptions, error) {
	return mapRes(ports.NewForwardBindOptions(s))
}

// ForwardBindOptionsFromPolicy 将已折叠四层 OpenSSH 策略投影为不可变 ForwardBindOptions，
// 供 cmdssh 与 muxdaemon 单源复用（覆盖 GatewayPorts / StreamLocalBindUnlink / StreamLocalBindMask / AddressFamily）。
func ForwardBindOptionsFromPolicy(pol option.EffectivePolicy) (ForwardBindOptions, error) {
	return engineutil.ForwardBindOptionsFromPolicy(pol)
}
func NewDiagnosticEvent(s DiagnosticEventSpec) (DiagnosticEvent, error) {
	return mapRes(ports.NewDiagnosticRecord(s))
}
func NewMuxConnInfo(s MuxConnInfoSpec) (MuxConnInfo, error) {
	return mapRes(ports.NewMuxConnInfo(s))
}
func NewActiveForwardSnapshot(s ActiveForwardSnapshotSpec) (ActiveForwardSnapshot, error) {
	return mapRes(ports.NewActiveForwardSnapshot(s))
}
func NewActiveChannelSnapshot(s ActiveChannelSnapshotSpec) (ActiveChannelSnapshot, error) {
	return mapRes(ports.NewActiveChannelSnapshot(s))
}
func NewProcessResult(s ProcessResultSpec) (ProcessResult, error) {
	return mapRes(ports.NewProcessResult(s))
}
func NewTUNSpec(m TUNMode, l, r uint32) (TUNSpec, error) { return mapRes(ports.NewTUNSpec(m, l, r)) }
func ParseForwardDirection(s string) (ForwardDirection, error) {
	return mapRes(ports.ParseForwardDirection(s))
}
func ParseForwardEndpointKind(s string) (ForwardEndpointKind, error) {
	return mapRes(ports.ParseForwardEndpointKind(s))
}
func ParseTUNMode(raw string) (TUNMode, error) { return mapRes(ports.ParseTUNMode(raw)) }
func ParseMuxControlAction(s string) (MuxControlAction, error) {
	return mapRes(ports.ParseMuxControlAction(s))
}
func ParseRevision(raw string) (Revision, error)        { return mapRes(ports.ParseRevision(raw)) }
func NewTerminalSize(c, r uint16) (TerminalSize, error) { return mapRes(ports.NewTerminalSize(c, r)) }
func NewRemoteFileAnchor(t RemoteFileType, h bool, d, i uint64) (RemoteFileAnchor, error) {
	return mapRes(ports.NewRemoteFileAnchor(t, h, d, i))
}
func ParseRemoteFileType(s string) (RemoteFileType, error) {
	return mapRes(ports.ParseRemoteFileType(s))
}
func ParseDoctorSeverity(s string) (DoctorSeverity, error) {
	return mapRes(uccred.ParseDoctorSeverity(s))
}
func NewTextEdit(o, n string, all bool) (TextEdit, error) {
	return mapRes(uctrans.NewTextEdit(o, n, all))
}
func NewOperatorUploadSource(s pathalg.LocalSourcePath, p pathalg.SymlinkPolicy) (LocalUploadSource, error) {
	return mapRes(uctrans.NewOperatorUploadSource(s, p))
}
func NewScopedUploadSource(r pathalg.LocalDir, d pathalg.LocalRootedDest) (LocalUploadSource, error) {
	return mapRes(uctrans.NewScopedUploadSource(r, d))
}
func NewTargetNode(s TargetNodeSpec) (TargetNode, error) { return mapRes(ucauto.NewTargetNode(s)) }
func ParseLogTargetKind(s string) (LogTargetKind, error) { return mapRes(ucobs.ParseLogTargetKind(s)) }
func ParseGUIActionKind(s string) (GUIActionKind, error) { return mapRes(ucobs.ParseGUIActionKind(s)) }
func ParseGUISessionKind(s string) (GUISessionKind, error) {
	return mapRes(ucobs.ParseGUISessionKind(s))
}
func ParseScrollDirection(s string) (ScrollDirection, error) {
	return mapRes(ucobs.ParseScrollDirection(s))
}
func ParseProcessSortBy(s string) (ProcessSortBy, error) { return mapRes(ucobs.ParseProcessSortBy(s)) }
func NewFileLogTarget(p pathalg.RemotePath) (LogTarget, error) {
	return mapRes(ucobs.NewFileLogTarget(p))
}
func NewDockerLogTarget(c string) (LogTarget, error) { return mapRes(ucobs.NewDockerLogTarget(c)) }

// NewApprovalSubmission 校验用户审批判定、信封 SHA-256 摘要与可选完整信封，构造公开 ApprovalSubmission。
func NewApprovalSubmission(verdict security.Verdict, envelopeDigest security.Digest, envelope algebraic.Option[security.ApprovalEnvelope], comment string) (ApprovalSubmission, error) {
	return engineutil.NewApprovalSubmission(verdict, envelopeDigest, envelope, comment)
}

// ApprovalChallenge 封装护栏签发的两步审批挑战信封与摘要，供 CLI/TUI/外部宿主处理结构化审批。
//
//xops:opaque
//xops:failclosed
type ApprovalChallenge struct {
	envelope  security.ApprovalEnvelope
	digest    security.Digest
	escalated bool
	reason    string
	reasonMsg algebraic.Option[domi18n.Message]
	valid     bool
}

// ExtractApprovalChallenge 从任意 Engine 返回的 error 链中提取结构化两步审批挑战。
func ExtractApprovalChallenge(err error) (ApprovalChallenge, bool) {
	if ch, ok := errors.AsType[*gate.ApprovalChallengeError](err); ok && ch != nil && ch.IsValid() {
		return ApprovalChallenge{envelope: ch.Envelope(), digest: ch.EnvelopeDigest(), escalated: ch.Escalated(), reason: ch.Reason(), reasonMsg: ch.ReasonMessage(), valid: true}, true
	}
	return ApprovalChallenge{}, false
}
func (c ApprovalChallenge) IsValid() bool {
	return c.valid && c.envelope.IsValid() && c.digest.IsValid()
}
func (c ApprovalChallenge) Envelope() security.ApprovalEnvelope { return c.envelope }
func (c ApprovalChallenge) EnvelopeDigest() security.Digest     { return c.digest }
func (c ApprovalChallenge) Escalated() bool                     { return c.valid && c.escalated }
func (c ApprovalChallenge) Reason() string                      { return c.reason }

// ReasonMessage / ReasonParam 暴露结构化审批原因（封闭原因按语种渲染，无效零值失败关闭至默认审批原因）。
func (c ApprovalChallenge) ReasonMessage() algebraic.Option[domi18n.Message] {
	return engineutil.ValidOrZero(c.IsValid(), c.reasonMsg)
}
func (c ApprovalChallenge) ReasonParam(key string) domi18n.Param {
	return engineutil.ChallengeReasonParam(c.IsValid(), c.reasonMsg, c.reason, key)
}

// 本包导出的不可变规范哨兵错误，供组合根与受 archbound 约束的 internal/entry/** 通过 errors.Is 精确区分运行期故障类别。
var (
	ErrNilContext               = engineutil.ErrNilContext
	ErrInvalidConfig            = engineutil.ErrInvalidConfig
	ErrEngineNotInitialized     = engineutil.ErrEngineNotInitialized
	ErrEngineClosed             = engineutil.ErrEngineClosed
	ErrEngineHalted             = engineutil.ErrEngineHalted
	ErrInvalidRequest           = engineutil.ErrInvalidRequest
	ErrInvalidProfile           = engineutil.ErrInvalidProfile
	ErrInvalidFallback          = engineutil.ErrInvalidFallback
	ErrInvalidRequestTTY        = engineutil.ErrInvalidRequestTTY
	ErrReconcilerUnavailable    = engineutil.ErrReconcilerUnavailable
	ErrVaultUnavailable         = engineutil.ErrVaultUnavailable
	ErrMCPServerNotInitialized  = engineutil.ErrMCPServerNotInitialized
	ErrProjectionNotInitialized = engineutil.ErrProjectionNotInitialized
	ErrApprovalRequired         = engineutil.ErrApprovalRequired
	ErrApprovalRejected         = engineutil.ErrApprovalRejected
	ErrAuthorizationDenied      = engineutil.ErrAuthorizationDenied
	ErrScopeEscalated           = engineutil.ErrScopeEscalated
	ErrNotFound                 = engineutil.ErrNotFound
	ErrAlreadyExists            = engineutil.ErrAlreadyExists
	ErrRevisionConflict         = engineutil.ErrRevisionConflict
	ErrStillReferenced          = engineutil.ErrStillReferenced
	ErrImportConflict           = engineutil.ErrImportConflict
	ErrUncertainDurability      = engineutil.ErrUncertainDurability
	ErrOutcomeUnknown           = engineutil.ErrOutcomeUnknown
	ErrVaultLocked              = engineutil.ErrVaultLocked
	ErrSecretNotFound           = engineutil.ErrSecretNotFound
	ErrAuthFailed               = engineutil.ErrAuthFailed
	ErrHostKeyUnknown           = engineutil.ErrHostKeyUnknown
	ErrHostKeyMismatch          = engineutil.ErrHostKeyMismatch
	ErrHostKeyRevoked           = engineutil.ErrHostKeyRevoked
	ErrDialFailed               = engineutil.ErrDialFailed
	ErrControlMasterDisabled    = engineutil.ErrControlMasterDisabled
	ErrMuxUnavailable           = engineutil.ErrMuxUnavailable
	ErrHandleNotFound           = engineutil.ErrHandleNotFound
	ErrHandleRevoked            = engineutil.ErrHandleRevoked
	ErrInteractionUnavailable   = engineutil.ErrInteractionUnavailable
	ErrInteractionCanceled      = engineutil.ErrInteractionCanceled
	ErrRemoteAnchorMismatch     = engineutil.ErrRemoteAnchorMismatch
	ErrRemoteIsDir              = engineutil.ErrRemoteIsDir
	ErrNotRegularFile           = engineutil.ErrNotRegularFile
	ErrPatchConflict            = engineutil.ErrPatchConflict
	ErrDigestMismatch           = engineutil.ErrDigestMismatch
	ErrSymlinkRejected          = engineutil.ErrSymlinkRejected
	ErrCorruptData              = engineutil.ErrCorruptData
	ErrLimitExceeded            = engineutil.ErrLimitExceeded
	ErrUnsupported              = engineutil.ErrUnsupported
	ErrCanonicalizeFailed       = engineutil.ErrCanonicalizeFailed
	ErrEscapeDisconnected       = engineutil.ErrEscapeDisconnected
)

func zeroVal[T any]() T                       { return engineutil.ZeroVal[T]() }
func mapRes[T any](v T, err error) (T, error) { return engineutil.MapRes(v, err) }
func mapEngineError(err error) error          { return engineutil.MapEngineError(err) }

// ReferenceConflict 封装因仍被其他资产反向引用或 5 位置/Pending 凭据占用而拒绝删除的只读结构化冲突详情（零明文）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ReferenceConflict struct {
	assetKind, subject string
	assetRefs          []inventory.AssetReference
	secretRefs         []inventory.SecretReference
	valid              bool
}

// ExtractReferenceConflict 从任意 Engine 返回的 error 链中提取资产反向引用或 5 位置/Pending 凭据引用冲突详情。
func ExtractReferenceConflict(err error) (ReferenceConflict, bool) {
	if data, ok := engineutil.ExtractRefConflictData(err); ok {
		return ReferenceConflict{
			assetKind: data.AssetKind, subject: data.Subject,
			assetRefs: data.AssetRefs, secretRefs: data.SecretRefs, valid: true,
		}, true
	}
	return ReferenceConflict{}, false
}

// IsValid / IsZero / AssetKind / Subject / AssetReferences / SecretReferences 提供结构化引用冲突只读访问器。
func (c ReferenceConflict) IsValid() bool {
	return c.valid && c.subject != "" && (len(c.assetRefs) > 0 || len(c.secretRefs) > 0)
}
func (c ReferenceConflict) IsZero() bool { return !c.IsValid() }
func (c ReferenceConflict) AssetKind() string {
	return engineutil.ValidOrZero(c.IsValid(), c.assetKind)
}
func (c ReferenceConflict) Subject() string { return engineutil.ValidOrZero(c.IsValid(), c.subject) }
func (c ReferenceConflict) AssetReferences() []inventory.AssetReference {
	return engineutil.ValidOrZero(c.IsValid(), slices.Clone(c.assetRefs))
}
func (c ReferenceConflict) SecretReferences() []inventory.SecretReference {
	return engineutil.ValidOrZero(c.IsValid(), slices.Clone(c.secretRefs))
}
