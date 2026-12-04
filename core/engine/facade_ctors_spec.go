package engine

import (
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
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

// ForwardBindOptionsFromPolicy 将已折叠四层选项策略投影为不可变 ForwardBindOptions，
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
func ParseDoctorFixClass(s string) (DoctorFixClass, error) {
	return mapRes(uccred.ParseDoctorFixClass(s))
}
func ParseDoctorFixStatus(s string) (DoctorFixStatus, error) {
	return mapRes(uccred.ParseDoctorFixStatus(s))
}
func NewLocalizedDoctorFixAction(class DoctorFixClass, status DoctorFixStatus, subject string, msg domi18n.Message, cause error) DoctorFixAction {
	return uccred.NewLocalizedDoctorFixAction(class, status, subject, msg, cause)
}
func ParsePrivilegeStreamMode(s string) (PrivilegeStreamMode, error) {
	return mapRes(ports.ParsePrivilegeStreamMode(s))
}

// ParsePrivilegePromptMode 解析提权口令交互提示模式（auto/force/deny）。
func ParsePrivilegePromptMode(s string) (PrivilegePromptMode, error) {
	return mapRes(ports.ParsePrivilegePromptMode(s))
}

// ResolveEffectivePrivilegePasswordRef 按全仓唯一优先序（RequestRef > PromptMode==Force > NodeRef）
// 求解生效的显式提权凭据引用。
func ResolveEffectivePrivilegePasswordRef(
	reqRef algebraic.Option[secret.Ref],
	promptMode PrivilegePromptMode,
	nodeRef algebraic.Option[secret.Ref],
) algebraic.Option[secret.Ref] {
	return ports.ResolveEffectivePrivilegePasswordRef(reqRef, promptMode, nodeRef)
}
func NewPrivilegeStreamRequest(s PrivilegeStreamRequestSpec) (PrivilegeStreamRequest, error) {
	return mapRes(ports.NewPrivilegeStreamRequest(s))
}
func NewVaultKDFParams(s VaultKDFParamsSpec) (VaultKDFParams, error) {
	return mapRes(ports.NewVaultKDFParams(s))
}
func NewVaultRewrapRequest(s VaultRewrapRequestSpec) (VaultRewrapRequest, error) {
	return mapRes(ports.NewVaultRewrapRequest(s))
}
func NewVaultReencryptRequest(s VaultReencryptRequestSpec) (VaultReencryptRequest, error) {
	return mapRes(ports.NewVaultReencryptRequest(s))
}
func NewVaultCloneRequest(s VaultCloneRequestSpec) (VaultCloneRequest, error) {
	return mapRes(ports.NewVaultCloneRequest(s))
}
func NewVaultRestoreRequest(s VaultRestoreRequestSpec) (VaultRestoreRequest, error) {
	return mapRes(ports.NewVaultRestoreRequest(s))
}
func NewVaultPruneRequest(s VaultPruneRequestSpec) (VaultPruneRequest, error) {
	return mapRes(ports.NewVaultPruneRequest(s))
}
func NewTextEdit(o, n string, all bool) (TextEdit, error) {
	return mapRes(uctrans.NewTextEdit(o, n, all))
}
func NewTextEditWithOptions(o, n string, opts TextEditOptions) (TextEdit, error) {
	return mapRes(uctrans.NewTextEditWithOptions(o, n, opts))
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
func ParseAssetKind(raw string) (AssetKind, error)   { return mapRes(resolver.ParseAssetKind(raw)) }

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
	ErrAmbiguousTarget          = engineutil.ErrAmbiguousTarget
	ErrEscapeDisconnected       = engineutil.ErrEscapeDisconnected
	ErrNoTargets                = engineutil.ErrNoTargets
	ErrAuditPostWrite           = engineutil.ErrAuditPostWrite
)

func zeroVal[T any]() T                       { return engineutil.ZeroVal[T]() }
func mapRes[T any](v T, err error) (T, error) { return engineutil.MapRes(v, err) }
func mapEngineError(err error) error          { return engineutil.MapEngineError(err) }

// ReferenceConflict 封装因仍被其他资产反向引用或 6 位置/Pending 凭据占用而拒绝删除的只读结构化冲突详情（零明文）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ReferenceConflict struct {
	assetKind, subject string
	assetRefs          []inventory.AssetReference
	secretRefs         []inventory.SecretReference
	valid              bool
}

// ExtractReferenceConflict 从任意 Engine 返回的 error 链中提取资产反向引用或 6 位置/Pending 凭据引用冲突详情。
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
