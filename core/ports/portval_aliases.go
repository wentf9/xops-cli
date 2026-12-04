package ports

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports/portval"
)

// 诊断级别边界与共享枚举常量由 portval 单源重导出。
const (
	DiagnosticLevelMin = portval.DiagnosticLevelMin
	DiagnosticLevelMax = portval.DiagnosticLevelMax

	VaultUnlockModeInvalid    = portval.VaultUnlockModeInvalid
	VaultUnlockModePassphrase = portval.VaultUnlockModePassphrase
	VaultUnlockModeKeyFile    = portval.VaultUnlockModeKeyFile

	PrivilegeMethodInvalid = portval.PrivilegeMethodInvalid
	PrivilegeMethodSudo    = portval.PrivilegeMethodSudo
	PrivilegeMethodSu      = portval.PrivilegeMethodSu
	PrivilegeMethodDoas    = portval.PrivilegeMethodDoas

	PrivilegeStreamModeInvalid          = portval.PrivilegeStreamModeInvalid
	PrivilegeStreamModeInteractiveShell = portval.PrivilegeStreamModeInteractiveShell
	PrivilegeStreamModeSFTPServer       = portval.PrivilegeStreamModeSFTPServer
	PrivilegeStreamModeCommand          = portval.PrivilegeStreamModeCommand

	PrivilegePromptUnset    = portval.PrivilegePromptUnset
	PrivilegePromptOnDemand = portval.PrivilegePromptOnDemand
	PrivilegePromptForce    = portval.PrivilegePromptForce
	PrivilegePromptDeny     = portval.PrivilegePromptDeny
)

// 下述类型别名与构造转发函数完整重导出子包 core/ports/portval，
// 保持 core/ports 既有公开契约 100% 二进制与源码兼容；
// //xops:opaque 与 //xops:failclosed 契约唯一归属 portval 定义处，绝不在别名处重复标注。
type (
	SecretPromptRequestSpec  = portval.SecretPromptRequestSpec
	SecretPromptRequest      = portval.SecretPromptRequest
	ConfirmRequestSpec       = portval.ConfirmRequestSpec
	ConfirmRequest           = portval.ConfirmRequest
	TextPromptRequestSpec    = portval.TextPromptRequestSpec
	TextPromptRequest        = portval.TextPromptRequest
	ApprovalDecisionResponse = portval.ApprovalDecisionResponse

	LocalIdentityInfoSpec = portval.LocalIdentityInfoSpec
	LocalIdentityInfo     = portval.LocalIdentityInfo
	ProcessSpecInput      = portval.ProcessSpecInput
	ProcessSpec           = portval.ProcessSpec
	ProcessResultSpec     = portval.ProcessResultSpec
	ProcessResult         = portval.ProcessResult
	TerminalSize          = portval.TerminalSize
	DiagnosticRecordSpec  = portval.DiagnosticRecordSpec
	DiagnosticRecord      = portval.DiagnosticRecord

	MuxConnInfoSpec           = portval.MuxConnInfoSpec
	MuxConnInfo               = portval.MuxConnInfo
	ActiveForwardSnapshotSpec = portval.ActiveForwardSnapshotSpec
	ActiveForwardSnapshot     = portval.ActiveForwardSnapshot
	ActiveChannelSnapshotSpec = portval.ActiveChannelSnapshotSpec
	ActiveChannelSnapshot     = portval.ActiveChannelSnapshot

	Revision                  = portval.Revision
	InventorySnapshot         = portval.InventorySnapshot
	DurabilityOutcome         = portval.DurabilityOutcome
	JournalGenerationSnapshot = portval.JournalGenerationSnapshot
	FileImportOptionsSpec     = portval.FileImportOptionsSpec
	FileImportOptions         = portval.FileImportOptions

	VaultUnlockMode            = portval.VaultUnlockMode
	PrivilegeMethod            = portval.PrivilegeMethod
	PrivilegeStreamMode        = portval.PrivilegeStreamMode
	PrivilegePromptMode        = portval.PrivilegePromptMode
	PrivilegeStreamRequestSpec = portval.PrivilegeStreamRequestSpec
	PrivilegeStreamRequest     = portval.PrivilegeStreamRequest

	VaultKDFParamsSpec        = portval.VaultKDFParamsSpec
	VaultKDFParams            = portval.VaultKDFParams
	VaultInspectReportSpec    = portval.VaultInspectReportSpec
	VaultInspectReport        = portval.VaultInspectReport
	VaultRewrapRequestSpec    = portval.VaultRewrapRequestSpec
	VaultRewrapRequest        = portval.VaultRewrapRequest
	VaultRewrapReportSpec     = portval.VaultRewrapReportSpec
	VaultRewrapReport         = portval.VaultRewrapReport
	VaultReencryptRequestSpec = portval.VaultReencryptRequestSpec
	VaultReencryptRequest     = portval.VaultReencryptRequest
	VaultReencryptReportSpec  = portval.VaultReencryptReportSpec
	VaultReencryptReport      = portval.VaultReencryptReport
	VaultCloneRequestSpec     = portval.VaultCloneRequestSpec
	VaultCloneRequest         = portval.VaultCloneRequest
	VaultCloneReportSpec      = portval.VaultCloneReportSpec
	VaultCloneReport          = portval.VaultCloneReport
	VaultRestoreRequestSpec   = portval.VaultRestoreRequestSpec
	VaultRestoreRequest       = portval.VaultRestoreRequest
	VaultRestoreReportSpec    = portval.VaultRestoreReportSpec
	VaultRestoreReport        = portval.VaultRestoreReport
	VaultPruneRequestSpec     = portval.VaultPruneRequestSpec
	VaultPruneRequest         = portval.VaultPruneRequest
	VaultPruneReportSpec      = portval.VaultPruneReportSpec
	VaultPruneReport          = portval.VaultPruneReport
)

// 交互提示与审批回执值对象构造薄转发函数。
func NewSecretPromptRequest(spec SecretPromptRequestSpec) (SecretPromptRequest, error) {
	return portval.NewSecretPromptRequest(spec)
}
func NewConfirmRequest(spec ConfirmRequestSpec) (ConfirmRequest, error) {
	return portval.NewConfirmRequest(spec)
}
func NewTextPromptRequest(spec TextPromptRequestSpec) (TextPromptRequest, error) {
	return portval.NewTextPromptRequest(spec)
}
func NewApprovalDecisionResponse(verdict security.Verdict, envelopeDigest security.Digest, comment string) (ApprovalDecisionResponse, error) {
	return portval.NewApprovalDecisionResponse(verdict, envelopeDigest, comment)
}

// 系统身份、子进程与终端尺寸值对象构造薄转发函数。
func NewLocalIdentityInfo(spec LocalIdentityInfoSpec) (LocalIdentityInfo, error) {
	return portval.NewLocalIdentityInfo(spec)
}
func NewProcessSpec(in ProcessSpecInput) (ProcessSpec, error) {
	return portval.NewProcessSpec(in)
}
func NewProcessResult(spec ProcessResultSpec) (ProcessResult, error) {
	return portval.NewProcessResult(spec)
}
func NewTerminalSize(cols, rows uint16) (TerminalSize, error) {
	return portval.NewTerminalSize(cols, rows)
}
func NewDiagnosticRecord(spec DiagnosticRecordSpec) (DiagnosticRecord, error) {
	return portval.NewDiagnosticRecord(spec)
}

// 多路复用主连接元信息与活跃转发/通道快照值对象构造薄转发函数。
func NewMuxConnInfo(spec MuxConnInfoSpec) (MuxConnInfo, error) {
	return portval.NewMuxConnInfo(spec)
}
func NewActiveForwardSnapshot(spec ActiveForwardSnapshotSpec) (ActiveForwardSnapshot, error) {
	return portval.NewActiveForwardSnapshot(spec)
}
func NewActiveChannelSnapshot(spec ActiveChannelSnapshotSpec) (ActiveChannelSnapshot, error) {
	return portval.NewActiveChannelSnapshot(spec)
}

// 资产存储、CAS 持久化、WAL 世代与离线文件导入选项值对象构造薄转发函数。
func ParseRevision(raw string) (Revision, error) {
	return portval.ParseRevision(raw)
}
func NewInventorySnapshot(revision Revision, graph inventory.Graph) (InventorySnapshot, error) {
	return portval.NewInventorySnapshot(revision, graph)
}
func NewDurabilityCommitted(revision Revision) (DurabilityOutcome, error) {
	return portval.NewDurabilityCommitted(revision)
}
func NewDurabilityNotApplied(detail string) (DurabilityOutcome, error) {
	return portval.NewDurabilityNotApplied(detail)
}
func NewDurabilityAppliedNotDurable(revision algebraic.Option[Revision], detail string) (DurabilityOutcome, error) {
	return portval.NewDurabilityAppliedNotDurable(revision, detail)
}
func NewDurabilityOutcomeUnknown(detail string) (DurabilityOutcome, error) {
	return portval.NewDurabilityOutcomeUnknown(detail)
}
func NewJournalGenerationSnapshot(generation uint64, records []fsm.TransferJournalRecord) (JournalGenerationSnapshot, error) {
	return portval.NewJournalGenerationSnapshot(generation, records)
}
func NewCorruptJournalGenerationSnapshot(generation uint64, cause error, partialPrefix ...fsm.TransferJournalRecord) (JournalGenerationSnapshot, error) {
	return portval.NewCorruptJournalGenerationSnapshot(generation, cause, partialPrefix...)
}
func DefaultFileImportOptions() FileImportOptions {
	return portval.DefaultFileImportOptions()
}
func NewFileImportOptions(spec FileImportOptionsSpec) (FileImportOptions, error) {
	return portval.NewFileImportOptions(spec)
}

// 枚举解析、提权流与离线凭据库运维值对象构造薄转发函数（ADR-020）。
func ParseVaultUnlockMode(s string) (VaultUnlockMode, error) {
	return portval.ParseVaultUnlockMode(s)
}
func ParsePrivilegeMethod(s string) (PrivilegeMethod, error) {
	return portval.ParsePrivilegeMethod(s)
}
func ParsePrivilegeStreamMode(s string) (PrivilegeStreamMode, error) {
	return portval.ParsePrivilegeStreamMode(s)
}
func ParsePrivilegePromptMode(s string) (PrivilegePromptMode, error) {
	return portval.ParsePrivilegePromptMode(s)
}
func ResolveEffectivePrivilegePasswordRef(
	reqRef algebraic.Option[secret.Ref],
	promptMode PrivilegePromptMode,
	nodeRef algebraic.Option[secret.Ref],
) algebraic.Option[secret.Ref] {
	return portval.ResolveEffectivePrivilegePasswordRef(reqRef, promptMode, nodeRef)
}
func NewPrivilegeStreamRequest(spec PrivilegeStreamRequestSpec) (PrivilegeStreamRequest, error) {
	return portval.NewPrivilegeStreamRequest(spec)
}
func NewVaultKDFParams(spec VaultKDFParamsSpec) (VaultKDFParams, error) {
	return portval.NewVaultKDFParams(spec)
}
func NewVaultInspectReport(spec VaultInspectReportSpec) (VaultInspectReport, error) {
	return portval.NewVaultInspectReport(spec)
}
func NewVaultRewrapRequest(spec VaultRewrapRequestSpec) (VaultRewrapRequest, error) {
	return portval.NewVaultRewrapRequest(spec)
}
func NewVaultRewrapReport(spec VaultRewrapReportSpec) (VaultRewrapReport, error) {
	return portval.NewVaultRewrapReport(spec)
}
func NewVaultReencryptRequest(spec VaultReencryptRequestSpec) (VaultReencryptRequest, error) {
	return portval.NewVaultReencryptRequest(spec)
}
func NewVaultReencryptReport(spec VaultReencryptReportSpec) (VaultReencryptReport, error) {
	return portval.NewVaultReencryptReport(spec)
}
func NewVaultCloneRequest(spec VaultCloneRequestSpec) (VaultCloneRequest, error) {
	return portval.NewVaultCloneRequest(spec)
}
func NewVaultCloneReport(spec VaultCloneReportSpec) (VaultCloneReport, error) {
	return portval.NewVaultCloneReport(spec)
}
func NewVaultRestoreRequest(spec VaultRestoreRequestSpec) (VaultRestoreRequest, error) {
	return portval.NewVaultRestoreRequest(spec)
}
func NewVaultRestoreReport(spec VaultRestoreReportSpec) (VaultRestoreReport, error) {
	return portval.NewVaultRestoreReport(spec)
}
func NewVaultPruneRequest(spec VaultPruneRequestSpec) (VaultPruneRequest, error) {
	return portval.NewVaultPruneRequest(spec)
}
func NewVaultPruneReport(spec VaultPruneReportSpec) (VaultPruneReport, error) {
	return portval.NewVaultPruneReport(spec)
}
