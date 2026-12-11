package engine

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func HostLocalPathFlavor() pathalg.LocalPathFlavor         { return osfs.HostLocalPathFlavor() }
func MaxControlSocketPathBytes() int                       { return osfs.MaxUnixSocketPathBytes() }
func ParseOutputEncoding(s string) (OutputEncoding, error) { return engineutil.ParseOutputEncoding(s) }
func NewScopedKeyAllowlist(baseDir algebraic.Option[pathalg.LocalDir], specs []ScopedKeyFileSpec) (ScopedKeyAllowlist, error) {
	return mapRes(dial.NewScopedKeyAllowlist(baseDir, specs))
}

const (
	ScopedKeyFileInvalid, ScopedKeyFilePrivateKey, ScopedKeyFilePublicOrCert = dial.ScopedKeyFileInvalid, dial.ScopedKeyFilePrivateKey, dial.ScopedKeyFilePublicOrCert
	OutputEncodingInvalid, OutputEncodingAuto                                = engineutil.OutputEncodingInvalid, engineutil.OutputEncodingAuto
	OutputEncodingUTF8, OutputEncodingRaw                                    = engineutil.OutputEncodingUTF8, engineutil.OutputEncodingRaw
	AuditCommandModeInvalid                                                  = security.AuditCommandModeInvalid
	AuditCommandModeRedacted                                                 = security.AuditCommandModeRedacted
	AuditCommandModeFull                                                     = security.AuditCommandModeFull
	AuditCommandModeOff                                                      = security.AuditCommandModeOff
	MCPDefaultMaxMessageBytes                                                = ports.MCPDefaultMaxMessageBytes
	MCPMaxMessageBytes                                                       = ports.MCPMaxMessageBytes
	MCPDefaultHTTPChunkSize                                                  = ports.MCPDefaultHTTPChunkSize
	MCPMinHTTPChunkSize                                                      = ports.MCPMinHTTPChunkSize
	MCPMaxHTTPChunkSize                                                      = ports.MCPMaxHTTPChunkSize
	MCPDefaultMaxHTTPSessions                                                = ports.MCPDefaultMaxHTTPSessions
	MCPDefaultMaxAuthConcurrency                                             = ports.MCPDefaultMaxAuthConcurrency
	MCPMaxAuthConcurrency                                                    = ports.MCPMaxAuthConcurrency
	MCPDefaultMaxStdioRequests                                               = ports.MCPDefaultMaxStdioRequests
	MCPMaxStdioRequests                                                      = ports.MCPMaxStdioRequests
)

func ParseAuditCommandMode(s string) (AuditCommandMode, error) {
	return mapRes(security.ParseAuditCommandMode(s))
}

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
func ForwardBindOptionsFromPolicy(pol option.EffectivePolicy) (ForwardBindOptions, error) {
	return engineutil.ForwardBindOptionsFromPolicy(pol)
}
func NewDiagnosticEvent(s DiagnosticEventSpec) (DiagnosticEvent, error) {
	return mapRes(ports.NewDiagnosticRecord(s))
}
func NewMuxConnInfo(s MuxConnInfoSpec) (MuxConnInfo, error) { return mapRes(ports.NewMuxConnInfo(s)) }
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
func ParseRevision(raw string) (Revision, error) { return mapRes(ports.ParseRevision(raw)) }
func ParseOptionalRevision(raw string) (algebraic.Option[Revision], error) {
	return mapRes(ports.ParseOptionalRevision(raw))
}
func ClassifyErrorCode(err error) string                { return engineutil.ClassifyErrorCode(err) }
func NewTerminalSize(c, r uint16) (TerminalSize, error) { return mapRes(ports.NewTerminalSize(c, r)) }
func NewRemoteFileAnchor(t RemoteFileType, h bool, d, i uint64) (RemoteFileAnchor, error) {
	return mapRes(ports.NewRemoteFileAnchor(t, h, d, i))
}
func NewRemoteStatVFS(s RemoteStatVFSSpec) (RemoteStatVFS, error) {
	return mapRes(ports.NewRemoteStatVFS(s))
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

func ParsePrivilegePromptMode(s string) (PrivilegePromptMode, error) {
	return mapRes(ports.ParsePrivilegePromptMode(s))
}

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
func NewMigrateSecretsResult(s MigrateSecretsResultSpec) (MigrateSecretsResult, error) {
	return mapRes(uccred.NewMigrateSecretsResult(s))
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

func ParseRememberPromptedMode(raw string) (RememberPromptedMode, error) {
	return mapRes(inventory.ParseRememberPromptedMode(raw))
}

var (
	ErrNilContext               = engineutil.ErrNilContext
	ErrInvalidConfig            = engineutil.ErrInvalidConfig
	ErrEngineNotInitialized     = engineutil.ErrEngineNotInitialized
	ErrEngineClosed             = engineutil.ErrEngineClosed
	ErrEngineHalted             = engineutil.ErrEngineHalted
	ErrInvalidRequest           = engineutil.ErrInvalidRequest
	ErrInvalidProfile           = engineutil.ErrInvalidProfile
	ErrInvalidRequestTTY        = engineutil.ErrInvalidRequestTTY
	ErrReconcilerUnavailable    = engineutil.ErrReconcilerUnavailable
	ErrVaultUnavailable         = engineutil.ErrVaultUnavailable
	ErrMCPServerNotInitialized  = engineutil.ErrMCPServerNotInitialized
	ErrProjectionNotInitialized = engineutil.ErrProjectionNotInitialized
	ErrApprovalRequired         = engineutil.ErrApprovalRequired
	ErrApprovalRejected         = engineutil.ErrApprovalRejected
	ErrApprovalCanceled         = engineutil.ErrApprovalCanceled
	ErrApprovalExpired          = engineutil.ErrApprovalExpired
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

func mapRes[T any](v T, err error) (T, error) { return engineutil.MapRes(v, err) }
func mapEngineError(err error) error          { return engineutil.MapEngineError(err) }

type ReferenceConflict = engineutil.ReferenceConflict

func ExtractReferenceConflict(err error) (ReferenceConflict, bool) {
	return engineutil.ExtractReferenceConflict(err)
}

type ApprovalContext = engineutil.ApprovalContext

func ExtractApprovalContext(err error) (ApprovalContext, bool) {
	return engineutil.ExtractApprovalContext(err)
}
