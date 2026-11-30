package engine

import (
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
