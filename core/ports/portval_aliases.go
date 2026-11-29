package ports

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports/portval"
)

// 诊断级别边界常量由 portval 单源重导出。
const (
	DiagnosticLevelMin = portval.DiagnosticLevelMin
	DiagnosticLevelMax = portval.DiagnosticLevelMax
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
	OpenSSHVirtualHostSpec    = portval.OpenSSHVirtualHostSpec
	OpenSSHVirtualHost        = portval.OpenSSHVirtualHost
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

// 资产存储、CAS 持久化、WAL 世代与 OpenSSH 虚拟主机值对象构造薄转发函数。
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
func NewOpenSSHVirtualHost(spec OpenSSHVirtualHostSpec) (OpenSSHVirtualHost, error) {
	return portval.NewOpenSSHVirtualHost(spec)
}
