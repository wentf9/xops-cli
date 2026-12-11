package engineutil

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type coreSourcePkg struct {
	alias  string
	relDir string
}

func coreErrorSourcePackages() []coreSourcePkg {
	return []coreSourcePkg{
		{alias: "resolver", relDir: filepath.Join("..", "..", "..", "internal", "usecase", "resolver")},
		{alias: "ucinv", relDir: filepath.Join("..", "..", "..", "internal", "usecase", "inventory")},
		{alias: "ucauto", relDir: filepath.Join("..", "..", "..", "internal", "usecase", "automation")},
		{alias: "uctrans", relDir: filepath.Join("..", "..", "..", "internal", "usecase", "transfer")},
		{alias: "ucsess", relDir: filepath.Join("..", "..", "..", "internal", "usecase", "session")},
		{alias: "uccred", relDir: filepath.Join("..", "..", "..", "internal", "usecase", "credential")},
		{alias: "ucobs", relDir: filepath.Join("..", "..", "..", "internal", "usecase", "observability")},
		{alias: "gate", relDir: filepath.Join("..", "..", "..", "internal", "gate")},
		{alias: "pool", relDir: filepath.Join("..", "..", "..", "internal", "pool")},
		{alias: "ports", relDir: filepath.Join("..", "..", "..", "ports")},
	}
}

func scanExportedErrVars(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	fset := token.NewFileSet()
	seen := make(map[string]bool)
	var out []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, pErr := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, 0)
		if pErr != nil {
			t.Fatalf("ParseFile(%s): %v", entry.Name(), pErr)
		}
		collectExportedErrDecls(file, seen, &out)
	}
	slices.Sort(out)
	return out
}

func collectExportedErrDecls(file *ast.File, seen map[string]bool, out *[]string) {
	for _, decl := range file.Decls {
		collectExportedErrDecl(decl, seen, out)
	}
}

func collectExportedErrDecl(decl ast.Decl, seen map[string]bool, out *[]string) {
	gen, ok := decl.(*ast.GenDecl)
	if !ok || gen.Tok != token.VAR {
		return
	}
	for _, spec := range gen.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, ident := range vs.Names {
			if strings.HasPrefix(ident.Name, "Err") && ast.IsExported(ident.Name) && !seen[ident.Name] {
				seen[ident.Name] = true
				*out = append(*out, ident.Name)
			}
		}
	}
}

func publicEngineSentinels() []error {
	return []error{
		ErrNilContext, ErrInvalidConfig, ErrEngineNotInitialized, ErrEngineClosed, ErrEngineHalted,
		ErrInvalidRequest, ErrInvalidProfile, ErrInvalidRequestTTY,
		ErrReconcilerUnavailable, ErrVaultUnavailable, ErrMCPServerNotInitialized, ErrProjectionNotInitialized,
		ErrApprovalRequired, ErrApprovalCanceled, ErrApprovalExpired, ErrApprovalRejected, ErrAuthorizationDenied, ErrScopeEscalated,
		ErrNotFound, ErrAlreadyExists, ErrRevisionConflict, ErrStillReferenced, ErrImportConflict,
		ErrUncertainDurability, ErrOutcomeUnknown, ErrVaultLocked, ErrSecretNotFound,
		ErrAuthFailed, ErrHostKeyUnknown, ErrHostKeyMismatch, ErrHostKeyRevoked, ErrDialFailed,
		ErrControlMasterDisabled, ErrMuxUnavailable, ErrHandleNotFound, ErrHandleRevoked,
		ErrInteractionUnavailable, ErrInteractionCanceled, ErrRemoteAnchorMismatch, ErrRemoteIsDir,
		ErrNotRegularFile, ErrPatchConflict, ErrDigestMismatch, ErrSymlinkRejected,
		ErrCorruptData, ErrLimitExceeded, ErrUnsupported,
		ErrAmbiguousTarget, ErrEscapeDisconnected, ErrNoTargets, ErrAuditPostWrite,
	}
}

func directReexportedSentinels() []error {
	return []error{ErrAmbiguousTarget, ErrEscapeDisconnected, ErrNoTargets, ErrAuditPostWrite, ErrApprovalCanceled, ErrApprovalExpired}
}

func coreSourceSentinelRegistry() map[string]error {
	out := make(map[string]error, 210)
	registerUsecaseSentinels(out)
	registerRuntimeAndPortSentinels(out)
	return out
}

func registerUsecaseSentinels(m map[string]error) {
	m["resolver.ErrInvalidTarget"] = resolver.ErrInvalidTarget
	m["resolver.ErrAssetNotFound"] = resolver.ErrAssetNotFound
	m["resolver.ErrInvalidRequest"] = resolver.ErrInvalidRequest
	m["resolver.ErrNoTargets"] = resolver.ErrNoTargets

	m["ucinv.ErrNilContext"] = ucinv.ErrNilContext
	m["ucinv.ErrInvalidConfig"] = ucinv.ErrInvalidConfig
	m["ucinv.ErrServiceNotInitialized"] = ucinv.ErrServiceNotInitialized
	m["ucinv.ErrInvalidTarget"] = ucinv.ErrInvalidTarget
	m["ucinv.ErrUnsupportedOrigin"] = ucinv.ErrUnsupportedOrigin
	m["ucinv.ErrMissingUsername"] = ucinv.ErrMissingUsername
	m["ucinv.ErrNoAuthMethod"] = ucinv.ErrNoAuthMethod
	m["ucinv.ErrProxyJumpCycle"] = ucinv.ErrProxyJumpCycle
	m["ucinv.ErrProxyJumpDepthExceeded"] = ucinv.ErrProxyJumpDepthExceeded
	m["ucinv.ErrNilCallback"] = ucinv.ErrNilCallback
	m["ucinv.ErrInvalidRequest"] = ucinv.ErrInvalidRequest
	m["ucinv.ErrStoreUnavailable"] = ucinv.ErrStoreUnavailable
	m["ucinv.ErrGateUnavailable"] = ucinv.ErrGateUnavailable
	m["ucinv.ErrVaultUnavailable"] = ucinv.ErrVaultUnavailable
	m["ucinv.ErrKeySignerUnavailable"] = ucinv.ErrKeySignerUnavailable
	m["ucinv.ErrInteractionUnavailable"] = ucinv.ErrInteractionUnavailable
	m["ucinv.ErrClockUnavailable"] = ucinv.ErrClockUnavailable
	m["ucinv.ErrAssetNotFound"] = ucinv.ErrAssetNotFound
	m["ucinv.ErrAssetAlreadyExists"] = ucinv.ErrAssetAlreadyExists
	m["ucinv.ErrAssetStillReferenced"] = ucinv.ErrAssetStillReferenced
	m["ucinv.ErrSecretStillReferenced"] = ucinv.ErrSecretStillReferenced
	m["ucinv.ErrUnknownImportFormat"] = ucinv.ErrUnknownImportFormat
	m["ucinv.ErrImportConflict"] = ucinv.ErrImportConflict
	m["ucinv.ErrCommitNotApplied"] = ucinv.ErrCommitNotApplied
	m["ucinv.ErrUncertainDurability"] = ucinv.ErrUncertainDurability
	m["ucinv.ErrCommitOutcomeUnknown"] = ucinv.ErrCommitOutcomeUnknown
	m["ucinv.ErrLeaseExpired"] = ucinv.ErrLeaseExpired
	m["ucinv.ErrEnrollmentAborted"] = ucinv.ErrEnrollmentAborted
	m["ucinv.ErrEnrollmentUncertain"] = ucinv.ErrEnrollmentUncertain
	m["ucinv.ErrKeyFingerprintMismatch"] = ucinv.ErrKeyFingerprintMismatch
	m["ucinv.ErrAmbiguousTarget"] = ucinv.ErrAmbiguousTarget

	m["ucauto.ErrNilContext"] = ucauto.ErrNilContext
	m["ucauto.ErrInvalidConfig"] = ucauto.ErrInvalidConfig
	m["ucauto.ErrServiceNotInitialized"] = ucauto.ErrServiceNotInitialized
	m["ucauto.ErrInvalidRequest"] = ucauto.ErrInvalidRequest
	m["ucauto.ErrNoTargets"] = ucauto.ErrNoTargets
	m["ucauto.ErrOperatorReadUnavailable"] = ucauto.ErrOperatorReadUnavailable
	m["ucauto.ErrScopedFSUnavailable"] = ucauto.ErrScopedFSUnavailable
	m["ucauto.ErrInventoryUnavailable"] = ucauto.ErrInventoryUnavailable
	m["ucauto.ErrTemplateRender"] = ucauto.ErrTemplateRender
	m["ucauto.ErrBatchFailed"] = ucauto.ErrBatchFailed
	m["ucauto.ErrPlaybookFailed"] = ucauto.ErrPlaybookFailed
	m["ucauto.ErrPlaybookAborted"] = ucauto.ErrPlaybookAborted
	m["ucauto.ErrUncertainOutcome"] = ucauto.ErrUncertainOutcome
	m["ucauto.ErrUncertainDurability"] = ucauto.ErrUncertainDurability
	m["ucauto.ErrUnsupportedAction"] = ucauto.ErrUnsupportedAction
	m["ucauto.ErrSymlinkPolicyDenied"] = ucauto.ErrSymlinkPolicyDenied

	m["uctrans.ErrNilContext"] = uctrans.ErrNilContext
	m["uctrans.ErrInvalidConfig"] = uctrans.ErrInvalidConfig
	m["uctrans.ErrServiceNotInitialized"] = uctrans.ErrServiceNotInitialized
	m["uctrans.ErrInvalidRequest"] = uctrans.ErrInvalidRequest
	m["uctrans.ErrOperatorReadUnavailable"] = uctrans.ErrOperatorReadUnavailable
	m["uctrans.ErrScopedFSUnavailable"] = uctrans.ErrScopedFSUnavailable
	m["uctrans.ErrJournalStoreUnavailable"] = uctrans.ErrJournalStoreUnavailable
	m["uctrans.ErrPatchConflict"] = uctrans.ErrPatchConflict
	m["uctrans.ErrPatchNoMatch"] = uctrans.ErrPatchNoMatch
	m["uctrans.ErrPatchAmbiguous"] = uctrans.ErrPatchAmbiguous
	m["uctrans.ErrUncertainCommit"] = uctrans.ErrUncertainCommit
	m["uctrans.ErrCorruptJournal"] = uctrans.ErrCorruptJournal
	m["uctrans.ErrTransferNotFound"] = uctrans.ErrTransferNotFound
	m["uctrans.ErrTransferHandleMismatch"] = uctrans.ErrTransferHandleMismatch
	m["uctrans.ErrSymlinkPolicyDenied"] = uctrans.ErrSymlinkPolicyDenied
	m["uctrans.ErrRemoteObjectUnsupported"] = uctrans.ErrRemoteObjectUnsupported
	m["uctrans.ErrDigestMismatch"] = uctrans.ErrDigestMismatch

	m["ucsess.ErrNilContext"] = ucsess.ErrNilContext
	m["ucsess.ErrInvalidConfig"] = ucsess.ErrInvalidConfig
	m["ucsess.ErrServiceNotInitialized"] = ucsess.ErrServiceNotInitialized
	m["ucsess.ErrInvalidRequest"] = ucsess.ErrInvalidRequest
	m["ucsess.ErrInvalidRequestTTY"] = ucsess.ErrInvalidRequestTTY
	m["ucsess.ErrPortUnavailable"] = ucsess.ErrPortUnavailable
	m["ucsess.ErrInvalidProbeResult"] = ucsess.ErrInvalidProbeResult
	m["ucsess.ErrEscalationScopeChanged"] = ucsess.ErrEscalationScopeChanged
	m["ucsess.ErrPTYClosed"] = ucsess.ErrPTYClosed
	m["ucsess.ErrControlMasterDisabled"] = ucsess.ErrControlMasterDisabled
	m["ucsess.ErrMuxMasterUnavailable"] = ucsess.ErrMuxMasterUnavailable
	m["ucsess.ErrMuxPersistExpired"] = ucsess.ErrMuxPersistExpired
	m["ucsess.ErrEscapeDisconnected"] = ucsess.ErrEscapeDisconnected
	m["ucsess.ErrHandleNotFound"] = ucsess.ErrHandleNotFound
	m["ucsess.ErrHandleRevoked"] = ucsess.ErrHandleRevoked
	m["ucsess.ErrHandleGenerationMismatch"] = ucsess.ErrHandleGenerationMismatch
	m["ucsess.ErrHandleBindingMismatch"] = ucsess.ErrHandleBindingMismatch

	m["uccred.ErrNilContext"] = uccred.ErrNilContext
	m["uccred.ErrNilCallback"] = uccred.ErrNilCallback
	m["uccred.ErrInvalidConfig"] = uccred.ErrInvalidConfig
	m["uccred.ErrServiceNotInitialized"] = uccred.ErrServiceNotInitialized
	m["uccred.ErrInvalidRequest"] = uccred.ErrInvalidRequest
	m["uccred.ErrInvalidSecretBox"] = uccred.ErrInvalidSecretBox
	m["uccred.ErrVaultControlUnavailable"] = uccred.ErrVaultControlUnavailable
	m["uccred.ErrStoreUnavailable"] = uccred.ErrStoreUnavailable
	m["uccred.ErrInteractionUnavailable"] = uccred.ErrInteractionUnavailable
	m["uccred.ErrPassphraseConfirmMismatch"] = uccred.ErrPassphraseConfirmMismatch
	m["uccred.ErrSecretStillReferenced"] = uccred.ErrSecretStillReferenced
	m["uccred.ErrSagaRolledBack"] = uccred.ErrSagaRolledBack
	m["uccred.ErrUncertainDurability"] = uccred.ErrUncertainDurability
	m["uccred.ErrSagaUncertain"] = uccred.ErrSagaUncertain
	m["uccred.ErrVaultMaintenanceUnavailable"] = uccred.ErrVaultMaintenanceUnavailable
	m["uccred.ErrVaultConfigSyncFailed"] = uccred.ErrVaultConfigSyncFailed
	m["uccred.ErrDoctorFixUnavailable"] = uccred.ErrDoctorFixUnavailable

	m["ucobs.ErrNilContext"] = ucobs.ErrNilContext
	m["ucobs.ErrInvalidConfig"] = ucobs.ErrInvalidConfig
	m["ucobs.ErrServiceNotInitialized"] = ucobs.ErrServiceNotInitialized
	m["ucobs.ErrInvalidRequest"] = ucobs.ErrInvalidRequest
	m["ucobs.ErrPOSIXShellRequired"] = ucobs.ErrPOSIXShellRequired
	m["ucobs.ErrInvalidLogTarget"] = ucobs.ErrInvalidLogTarget
	m["ucobs.ErrInvalidGUIInput"] = ucobs.ErrInvalidGUIInput
	m["ucobs.ErrScreenshotInvalid"] = ucobs.ErrScreenshotInvalid
	m["ucobs.ErrScopedFSUnavailable"] = ucobs.ErrScopedFSUnavailable
	m["ucobs.ErrForwarderUnavailable"] = ucobs.ErrForwarderUnavailable
	m["ucobs.ErrProjectionClosed"] = ucobs.ErrProjectionClosed
	m["ucobs.ErrUncertainOutcome"] = ucobs.ErrUncertainOutcome
	m["ucobs.ErrSymlinkPolicyDenied"] = ucobs.ErrSymlinkPolicyDenied
}

func registerRuntimeAndPortSentinels(m map[string]error) {
	m["gate.ErrNilContext"] = gate.ErrNilContext
	m["gate.ErrNilAuthorizer"] = gate.ErrNilAuthorizer
	m["gate.ErrNilCallback"] = gate.ErrNilCallback
	m["gate.ErrInvalidConfig"] = gate.ErrInvalidConfig
	m["gate.ErrInvalidPolicy"] = gate.ErrInvalidPolicy
	m["gate.ErrInvalidProfile"] = gate.ErrInvalidProfile
	m["gate.ErrInvalidRequest"] = gate.ErrInvalidRequest
	m["gate.ErrInvalidOutcome"] = gate.ErrInvalidOutcome
	m["gate.ErrCapabilityMismatch"] = gate.ErrCapabilityMismatch
	m["gate.ErrGateNotInitialized"] = gate.ErrGateNotInitialized
	m["gate.ErrGateHalted"] = gate.ErrGateHalted
	m["gate.ErrInvalidPermit"] = gate.ErrInvalidPermit
	m["gate.ErrPermitRevoked"] = gate.ErrPermitRevoked
	m["gate.ErrAuthorizationDenied"] = gate.ErrAuthorizationDenied
	m["gate.ErrCanonicalizeProbeFailed"] = gate.ErrCanonicalizeProbeFailed
	m["gate.ErrApprovalRequired"] = gate.ErrApprovalRequired
	m["gate.ErrApprovalRejected"] = gate.ErrApprovalRejected
	m["gate.ErrApprovalCanceled"] = gate.ErrApprovalCanceled
	m["gate.ErrApprovalExpired"] = gate.ErrApprovalExpired
	m["gate.ErrApprovalReplayed"] = gate.ErrApprovalReplayed
	m["gate.ErrApprovalMismatch"] = gate.ErrApprovalMismatch
	m["gate.ErrApprovalInvalidated"] = gate.ErrApprovalInvalidated
	m["gate.ErrPendingLimitExceeded"] = gate.ErrPendingLimitExceeded
	m["gate.ErrScopeEscalated"] = gate.ErrScopeEscalated
	m["gate.ErrAuditStageFailed"] = gate.ErrAuditStageFailed
	m["gate.ErrAuditPreWriteFailed"] = gate.ErrAuditPreWriteFailed
	m["gate.ErrAuditUnstageFailed"] = gate.ErrAuditUnstageFailed
	m["gate.ErrReconcilerUnavailable"] = gate.ErrReconcilerUnavailable
	m["gate.ErrOperationPanicked"] = gate.ErrOperationPanicked
	m["gate.ErrOperationAborted"] = gate.ErrOperationAborted

	m["pool.ErrPoolNotInitialized"] = pool.ErrPoolNotInitialized
	m["pool.ErrInvalidPoolConfig"] = pool.ErrInvalidPoolConfig
	m["pool.ErrPoolClosed"] = pool.ErrPoolClosed
	m["pool.ErrGateHalted"] = pool.ErrGateHalted
	m["pool.ErrNilContext"] = pool.ErrNilContext
	m["pool.ErrNilCallback"] = pool.ErrNilCallback
	m["pool.ErrInvalidPlan"] = pool.ErrInvalidPlan
	m["pool.ErrEmptyPlanList"] = pool.ErrEmptyPlanList
	m["pool.ErrPoolCapacityExceeded"] = pool.ErrPoolCapacityExceeded
	m["pool.ErrParentEpochChanged"] = pool.ErrParentEpochChanged
	m["pool.ErrInvalidTransportConn"] = pool.ErrInvalidTransportConn
	m["pool.ErrLeaseInvalid"] = pool.ErrLeaseInvalid
	m["pool.ErrLeaseExpired"] = pool.ErrLeaseExpired
	m["pool.ErrLeaseRevoked"] = pool.ErrLeaseRevoked
	m["pool.ErrHopRetired"] = pool.ErrHopRetired
	m["pool.ErrTeardownEscalated"] = pool.ErrTeardownEscalated
	m["pool.ErrInvalidResource"] = pool.ErrInvalidResource
	m["pool.ErrInvalidHandle"] = pool.ErrInvalidHandle
	m["pool.ErrHandleNotFound"] = pool.ErrHandleNotFound
	m["pool.ErrHandleRevoked"] = pool.ErrHandleRevoked
	m["pool.ErrHandleGenerationMismatch"] = pool.ErrHandleGenerationMismatch
	m["pool.ErrHandleBindingMismatch"] = pool.ErrHandleBindingMismatch
	m["pool.ErrHandleTypeMismatch"] = pool.ErrHandleTypeMismatch
	m["pool.ErrHandleLimitExceeded"] = pool.ErrHandleLimitExceeded

	m["ports.ErrNilContext"] = ports.ErrNilContext
	m["ports.ErrNilCallback"] = ports.ErrNilCallback
	m["ports.ErrNilReceiver"] = ports.ErrNilReceiver
	m["ports.ErrInvalidArgument"] = ports.ErrInvalidArgument
	m["ports.ErrUnsupported"] = ports.ErrUnsupported
	m["ports.ErrClosed"] = ports.ErrClosed
	m["ports.ErrNotFound"] = ports.ErrNotFound
	m["ports.ErrAlreadyExists"] = ports.ErrAlreadyExists
	m["ports.ErrPermissionDenied"] = ports.ErrPermissionDenied
	m["ports.ErrLimitExceeded"] = ports.ErrLimitExceeded
	m["ports.ErrRevisionConflict"] = ports.ErrRevisionConflict
	m["ports.ErrCorruptData"] = ports.ErrCorruptData
	m["ports.ErrInvalidRevision"] = ports.ErrInvalidRevision
	m["ports.ErrInvalidDurability"] = ports.ErrInvalidDurability
	m["ports.ErrInvalidLockMode"] = ports.ErrInvalidLockMode
	m["ports.ErrInvalidReadLimits"] = ports.ErrInvalidReadLimits
	m["ports.ErrLockBusy"] = ports.ErrLockBusy
	m["ports.ErrNotRegularFile"] = ports.ErrNotRegularFile
	m["ports.ErrSymlinkRejected"] = ports.ErrSymlinkRejected
	m["ports.ErrHandleExpired"] = ports.ErrHandleExpired
	m["ports.ErrVaultLocked"] = ports.ErrVaultLocked
	m["ports.ErrSecretNotFound"] = ports.ErrSecretNotFound
	m["ports.ErrSecretVerifyFailed"] = ports.ErrSecretVerifyFailed
	m["ports.ErrHostKeyMismatch"] = ports.ErrHostKeyMismatch
	m["ports.ErrHostKeyUnknown"] = ports.ErrHostKeyUnknown
	m["ports.ErrHostKeyRevoked"] = ports.ErrHostKeyRevoked
	m["ports.ErrSignerUnavailable"] = ports.ErrSignerUnavailable
	m["ports.ErrDialFailed"] = ports.ErrDialFailed
	m["ports.ErrAuthFailed"] = ports.ErrAuthFailed
	m["ports.ErrMuxUnavailable"] = ports.ErrMuxUnavailable
	m["ports.ErrRemoteAnchorMismatch"] = ports.ErrRemoteAnchorMismatch
	m["ports.ErrRemoteIsDir"] = ports.ErrRemoteIsDir
	m["ports.ErrAuditWriteFailed"] = ports.ErrAuditWriteFailed
	m["ports.ErrAuditPostWrite"] = ports.ErrAuditPostWrite
	m["ports.ErrAuditHalted"] = ports.ErrAuditHalted
	m["ports.ErrInvalidAuditEntry"] = ports.ErrInvalidAuditEntry
	m["ports.ErrInvalidProcessInstanceID"] = ports.ErrInvalidProcessInstanceID
	m["ports.ErrInteractionUnavailable"] = ports.ErrInteractionUnavailable
	m["ports.ErrInteractionCanceled"] = ports.ErrInteractionCanceled
	m["ports.ErrApprovalChannelUnavailable"] = ports.ErrApprovalChannelUnavailable
	m["ports.ErrEntropyShortRead"] = ports.ErrEntropyShortRead
	m["ports.ErrInvalidTTYSize"] = ports.ErrInvalidTTYSize
}

func exemptCoreSentinels() map[string]string {
	return map[string]string{
		"ucinv.ErrNilContext":               "Engine.beginOp 入口已拦截 nil context",
		"ucauto.ErrNilContext":              "Engine.beginOp 入口已拦截 nil context",
		"uctrans.ErrNilContext":             "Engine.beginOp 入口已拦截 nil context",
		"ucsess.ErrNilContext":              "Engine.beginOp 入口已拦截 nil context",
		"uccred.ErrNilContext":              "Engine.beginOp 入口已拦截 nil context",
		"ucobs.ErrNilContext":               "Engine.beginOp 入口已拦截 nil context",
		"gate.ErrNilContext":                "Engine.beginOp 入口已拦截 nil context",
		"pool.ErrNilContext":                "Engine.beginOp 入口已拦截 nil context",
		"ports.ErrNilContext":               "Engine.beginOp 入口已拦截 nil context",
		"ucinv.ErrInvalidConfig":            "Engine.New 装配期已由 WrapInitErr 包装",
		"ucinv.ErrServiceNotInitialized":    "Engine.New 保证内部服务已初始化",
		"ucinv.ErrNilCallback":              "作用域闭包由用例层闭合传入非空回调",
		"ucinv.ErrGateUnavailable":          "Engine.New 保证门控已装配",
		"ucinv.ErrClockUnavailable":         "Engine.New 保证时钟已装配",
		"ucauto.ErrInvalidConfig":           "Engine.New 装配期已由 WrapInitErr 包装",
		"ucauto.ErrServiceNotInitialized":   "Engine.New 保证内部服务已初始化",
		"uctrans.ErrInvalidConfig":          "Engine.New 装配期已由 WrapInitErr 包装",
		"uctrans.ErrServiceNotInitialized":  "Engine.New 保证内部服务已初始化",
		"ucsess.ErrInvalidConfig":           "Engine.New 装配期已由 WrapInitErr 包装",
		"ucsess.ErrServiceNotInitialized":   "Engine.New 保证内部服务已初始化",
		"uccred.ErrNilCallback":             "作用域闭包由用例层闭合传入非空回调",
		"uccred.ErrInvalidConfig":           "Engine.New 装配期已由 WrapInitErr 包装",
		"uccred.ErrServiceNotInitialized":   "Engine.New 保证内部服务已初始化",
		"ucobs.ErrInvalidConfig":            "Engine.New 装配期已由 WrapInitErr 包装",
		"ucobs.ErrServiceNotInitialized":    "Engine.New 保证内部服务已初始化",
		"gate.ErrNilAuthorizer":             "Engine.New 保证门控授权器非空",
		"gate.ErrNilCallback":               "作用域闭包由用例层闭合传入非空回调",
		"gate.ErrInvalidConfig":             "Engine.New 装配期已由 WrapInitErr 包装",
		"gate.ErrGateNotInitialized":        "Engine.New 保证内部门控已初始化",
		"gate.ErrInvalidOutcome":            "内部门控结果状态机契约错误",
		"gate.ErrCapabilityMismatch":        "编译期泛型能力令牌内部不变量",
		"gate.ErrInvalidPermit":             "仅包内未初始化或伪造许可内部防御不变量",
		"pool.ErrPoolNotInitialized":        "Engine.New 保证内部连接池已初始化",
		"pool.ErrInvalidPoolConfig":         "Engine.New 装配期已由 WrapInitErr 包装",
		"pool.ErrNilCallback":               "作用域闭包由用例层闭合传入非空回调",
		"pool.ErrInvalidTransportConn":      "底层拨号器端口实现契约违例",
		"pool.ErrLeaseInvalid":              "WithLease 作用域闭包保证租约有效",
		"pool.ErrInvalidResource":           "用例层向 Pool 注册 nil 资源的内部编程错误",
		"ports.ErrNilCallback":              "作用域闭包由上层保证回调非空",
		"ports.ErrNilReceiver":              "零值或 nil 接收者内部编程契约",
		"ports.ErrInvalidDurability":        "存储端口提交结果值对象内部契约",
		"ports.ErrInvalidLockMode":          "锁端口模式枚举内部契约",
		"ports.ErrInvalidReadLimits":        "只读文件上限值对象内部契约",
		"ports.ErrInvalidAuditEntry":        "审计日志条目内部构造契约",
		"ports.ErrInvalidProcessInstanceID": "进程实例标识内部构造契约",
		"ucinv.ErrCommitNotApplied":         "CAS 确认未生效终态标记，内部携带真实底层错误",
		"ucinv.ErrEnrollmentAborted":        "首连登记中止清理终态标记，内部携带真实失败根因",
		"ucauto.ErrBatchFailed":             "批量执行节点失败聚合终态标记，保持运行失败语义",
		"ucauto.ErrPlaybookFailed":          "Playbook 步骤失败终态标记，保持运行失败语义",
		"ucauto.ErrPlaybookAborted":         "Playbook 中止终态标记，保持运行中止语义",
		"uccred.ErrSagaRolledBack":          "Vault Saga 安全回滚终态标记，内部携带真实根因哨兵",
		"ucsess.ErrInvalidProbeResult":      "探测端口违例或由底层 ports.ErrUnsupported 承载非 POSIX 语义",
		"ucsess.ErrMuxPersistExpired":       "ControlPersist 空闲到期内部信号，Wait 边界已收敛为 nil",
		"gate.ErrAuditStageFailed":          "审计预登记底层 I/O 故障，保留审计失败语义",
		"gate.ErrCanonicalizeProbeFailed":   "第一阶段规范化远端探测失败包装标记，内部携带真实底层参数/网络/软链错误，严禁静态盲映 ErrAuthorizationDenied",
		"gate.ErrAuditPreWriteFailed":       "审计前置落盘 I/O 故障，保留审计失败语义",
		"gate.ErrAuditUnstageFailed":        "审计撤销清理阶段故障，保留审计失败语义",
		"gate.ErrOperationPanicked":         "回调 panic 捕获故障，保留崩溃诊断语义",
		"gate.ErrOperationAborted":          "运行期中断标记，伴随 context.Canceled/ErrEngineClosed 返回",
		"ports.ErrClosed":                   "底层通道/句柄/端口已关闭，不等价于 Engine 整体关闭",
		"ports.ErrLockBusy":                 "非阻塞文件锁瞬态占用信号（崩溃对账内部消费）",
		"ports.ErrAuditWriteFailed":         "审计落盘底层 I/O 故障，保留原始审计失败语义",
		"ports.ErrEntropyShortRead":         "系统 CSPRNG 熵源短读致命基础设施故障",
	}
}

func TestEngineErrorBoundary_ASTExhaustiveContract(t *testing.T) {
	reg := coreSourceSentinelRegistry()
	exempts := exemptCoreSentinels()
	discovered := discoverAllCoreSentinels(t)

	assertCoreSentinelRegistryBijection(t, discovered, reg)
	assertExhaustiveSentinelCoverage(t, discovered, reg, exempts)
	assertEngineErrorRulesIdempotenceAndFidelity(t)
}

func discoverAllCoreSentinels(t *testing.T) map[string]bool {
	t.Helper()
	discovered := make(map[string]bool, 210)
	for _, pkg := range coreErrorSourcePackages() {
		names := scanExportedErrVars(t, pkg.relDir)
		if len(names) == 0 {
			t.Fatalf("源包 %s (%s) 未扫描到任何导出 Err* 哨兵", pkg.alias, pkg.relDir)
		}
		for _, name := range names {
			discovered[pkg.alias+"."+name] = true
		}
	}
	if len(discovered) < 205 {
		t.Fatalf("10 个核心源包扫描到的导出 Err* 数量异常偏少: got=%d want>=205", len(discovered))
	}
	return discovered
}

func assertCoreSentinelRegistryBijection(t *testing.T, discovered map[string]bool, reg map[string]error) {
	t.Helper()
	for key := range discovered {
		if _, ok := reg[key]; !ok {
			t.Errorf("新导出核心哨兵 %s 未登记至 coreSourceSentinelRegistry，请同步更新映射规则或显式豁免表", key)
		}
	}
	for key, errVal := range reg {
		if !discovered[key] {
			t.Errorf("coreSourceSentinelRegistry 存在陈旧条目 %s（源包已移除）", key)
		}
		if errVal == nil {
			t.Errorf("coreSourceSentinelRegistry[%s] 为 nil", key)
		}
	}
}

func assertExhaustiveSentinelCoverage(
	t *testing.T,
	discovered map[string]bool,
	reg map[string]error,
	exempts map[string]string,
) {
	t.Helper()
	pubs := publicEngineSentinels()
	reexports := directReexportedSentinels()

	for key, reason := range exempts {
		if !discovered[key] {
			t.Errorf("exemptCoreSentinels 存在陈旧豁免 %s（源包已无此哨兵）", key)
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("exemptCoreSentinels[%s] 必须给出非空豁免理由", key)
		}
	}
	for key, srcErr := range reg {
		mapped := MapEngineError(srcErr)
		isMappedToPub := matchesAnySentinel(mapped, pubs)
		isReexported := matchesAnySentinel(srcErr, reexports)
		_, isExempt := exempts[key]
		if isExempt && (isMappedToPub || isReexported) {
			t.Errorf("哨兵 %s 已进入映射表或直接重导出，不得同时留在 exemptCoreSentinels 中", key)
		}
		if !isExempt && !isMappedToPub && !isReexported {
			t.Errorf("运行期核心哨兵 %s 未归属 {映射表, 同 Key 等价, 直接重导出, 显式豁免}，将泄漏为未分类错误", key)
		}
	}
}

func matchesAnySentinel(err error, targets []error) bool {
	for _, tgt := range targets {
		if errors.Is(err, tgt) {
			return true
		}
	}
	return false
}

func assertEngineErrorRulesIdempotenceAndFidelity(t *testing.T) {
	t.Helper()
	rules := engineErrorRules()
	for i, r := range rules {
		assertSingleEngineErrRule(t, i, r)
	}
	mappedPW := MapEngineError(ports.ErrAuditPostWrite)
	if !errors.Is(mappedPW, ErrAuditPostWrite) || errors.Is(mappedPW, ErrEngineHalted) {
		t.Fatalf("ports.ErrAuditPostWrite 不得静态盲映 ErrEngineHalted: mapped=%v", mappedPW)
	}
	joined := errors.Join(ucinv.ErrInvalidRequest, ucauto.ErrNoTargets)
	mappedJoined := MapEngineError(joined)
	if !errors.Is(mappedJoined, ErrInvalidRequest) || !errors.Is(mappedJoined, ErrNoTargets) {
		t.Fatalf("组合错误丢失哨兵链: %v", mappedJoined)
	}
	if !strings.Contains(mappedJoined.Error(), ucauto.ErrNoTargets.Error()) || strings.Contains(mappedJoined.Error(), ucinv.ErrInvalidRequest.Error()) {
		t.Fatalf("组合错误折叠失配（应抑制同义 ErrInvalidRequest 并保留 ErrNoTargets）: %q", mappedJoined.Error())
	}
}

func assertSingleEngineErrRule(t *testing.T, idx int, r engineErrRule) {
	t.Helper()
	if r.src == nil || r.pub == nil {
		t.Fatalf("engineErrorRules[%d] 含 nil 哨兵", idx)
	}
	mapped := MapEngineError(r.src)
	if !errors.Is(mapped, r.pub) || !errors.Is(mapped, r.src) {
		t.Fatalf("rule[%d] 映射丢失 errors.Is 链: src=%v pub=%v mapped=%v", idx, r.src, r.pub, mapped)
	}
	if mapped.Error() != domi18n.CanonicalError(mapped) {
		t.Fatalf("rule[%d] CanonicalError 失配: err=%q canonical=%q", idx, mapped.Error(), domi18n.CanonicalError(mapped))
	}
	again := MapEngineError(mapped)
	if again.Error() != mapped.Error() {
		t.Fatalf("rule[%d] MapEngineError 非幂等: first=%q second=%q", idx, mapped.Error(), again.Error())
	}
	if r.mode == errMapRollupPreserveSource {
		if !strings.Contains(mapped.Error(), r.src.Error()) || mapped.Error() == r.pub.Error() {
			t.Fatalf("rule[%d] errMapRollupPreserveSource 必须保留源诊断文案: got=%q src=%q pub=%q", idx, mapped.Error(), r.src.Error(), r.pub.Error())
		}
		return
	}
	if mapped.Error() != r.pub.Error() {
		t.Fatalf("rule[%d] errMapAliasSuppress 同义替换应折叠为 pub 文案: got=%q want=%q", idx, mapped.Error(), r.pub.Error())
	}
}
