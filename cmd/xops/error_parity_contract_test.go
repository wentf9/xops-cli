package main

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func isCanonicalMachineErrorCode(code string) bool {
	if code == "" {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func TestErrorParityContract_PortsEngineAndCLIKitAgreeOnAllSharedSentinels(t *testing.T) {
	defer goleak.VerifyNone(t)

	portSentinels := []struct {
		name string
		err  error
	}{
		{"ErrNilContext", ports.ErrNilContext},
		{"ErrAuditPostWrite", ports.ErrAuditPostWrite},
		{"ErrAuditHalted", ports.ErrAuditHalted},
		{"ErrApprovalChannelUnavailable", ports.ErrApprovalChannelUnavailable},
		{"ErrPermissionDenied", ports.ErrPermissionDenied},
		{"ErrVaultLocked", ports.ErrVaultLocked},
		{"ErrSecretNotFound", ports.ErrSecretNotFound},
		{"ErrRevisionConflict", ports.ErrRevisionConflict},
		{"ErrNotFound", ports.ErrNotFound},
		{"ErrAlreadyExists", ports.ErrAlreadyExists},
		{"ErrAuthFailed", ports.ErrAuthFailed},
		{"ErrSignerUnavailable", ports.ErrSignerUnavailable},
		{"ErrHostKeyUnknown", ports.ErrHostKeyUnknown},
		{"ErrHostKeyMismatch", ports.ErrHostKeyMismatch},
		{"ErrHostKeyRevoked", ports.ErrHostKeyRevoked},
		{"ErrDialFailed", ports.ErrDialFailed},
		{"ErrMuxUnavailable", ports.ErrMuxUnavailable},
		{"ErrHandleExpired", ports.ErrHandleExpired},
		{"ErrInteractionUnavailable", ports.ErrInteractionUnavailable},
		{"ErrInteractionCanceled", ports.ErrInteractionCanceled},
		{"ErrRemoteAnchorMismatch", ports.ErrRemoteAnchorMismatch},
		{"ErrRemoteIsDir", ports.ErrRemoteIsDir},
		{"ErrNotRegularFile", ports.ErrNotRegularFile},
		{"ErrSymlinkRejected", ports.ErrSymlinkRejected},
		{"ErrCorruptData", ports.ErrCorruptData},
		{"ErrSecretVerifyFailed", ports.ErrSecretVerifyFailed},
		{"ErrLimitExceeded", ports.ErrLimitExceeded},
		{"ErrUnsupported", ports.ErrUnsupported},
		{"ErrInvalidRevision", ports.ErrInvalidRevision},
		{"ErrInvalidTTYSize", ports.ErrInvalidTTYSize},
		{"ErrInvalidArgument", ports.ErrInvalidArgument},
		{"context.Canceled", context.Canceled},
		{"context.DeadlineExceeded", context.DeadlineExceeded},
	}

	for _, tc := range portSentinels {
		assertThreeLayerPortSentinelParity(t, tc.name, tc.err)
		assertThreeLayerPortSentinelParity(t, "wrapped:"+tc.name, fmt.Errorf("outer: %w", tc.err))
	}

	assertEngineAndCLIKitSentinelParity(t)
	assertCLIKitExclusiveAndFallbackCodes(t)
}

func assertThreeLayerPortSentinelParity(t *testing.T, label string, err error) {
	t.Helper()
	portCode, ok := ports.ClassifyErrorCode(err)
	if !ok || !isCanonicalMachineErrorCode(portCode) {
		t.Fatalf("%s: ports.ClassifyErrorCode = (%q, %v), want canonical non-empty code", label, portCode, ok)
	}
	engCode := engine.ClassifyErrorCode(err)
	cliCode := clikit.ClassifyErrorCode(err)
	if engCode != portCode || cliCode != portCode {
		t.Fatalf("%s 跨层错误码漂移: ports=%q engine=%q clikit=%q", label, portCode, engCode, cliCode)
	}
}

func assertEngineAndCLIKitSentinelParity(t *testing.T) {
	t.Helper()
	engineSentinels := []struct {
		name string
		err  error
	}{
		{"ErrNilContext", engine.ErrNilContext},
		{"ErrInvalidConfig", engine.ErrInvalidConfig},
		{"ErrEngineNotInitialized", engine.ErrEngineNotInitialized},
		{"ErrEngineClosed", engine.ErrEngineClosed},
		{"ErrEngineHalted", engine.ErrEngineHalted},
		{"ErrAuditPostWrite", engine.ErrAuditPostWrite},
		{"ErrInvalidProfile", engine.ErrInvalidProfile},
		{"ErrInvalidRequestTTY", engine.ErrInvalidRequestTTY},
		{"ErrReconcilerUnavailable", engine.ErrReconcilerUnavailable},
		{"ErrMCPServerNotInitialized", engine.ErrMCPServerNotInitialized},
		{"ErrProjectionNotInitialized", engine.ErrProjectionNotInitialized},
		{"ErrApprovalRequired", engine.ErrApprovalRequired},
		{"ErrApprovalCanceled", engine.ErrApprovalCanceled},
		{"ErrApprovalExpired", engine.ErrApprovalExpired},
		{"ErrApprovalRejected", engine.ErrApprovalRejected},
		{"ErrAuthorizationDenied", engine.ErrAuthorizationDenied},
		{"ErrScopeEscalated", engine.ErrScopeEscalated},
		{"ErrNotFound", engine.ErrNotFound},
		{"ErrAlreadyExists", engine.ErrAlreadyExists},
		{"ErrRevisionConflict", engine.ErrRevisionConflict},
		{"ErrStillReferenced", engine.ErrStillReferenced},
		{"ErrImportConflict", engine.ErrImportConflict},
		{"ErrUncertainDurability", engine.ErrUncertainDurability},
		{"ErrOutcomeUnknown", engine.ErrOutcomeUnknown},
		{"ErrVaultUnavailable", engine.ErrVaultUnavailable},
		{"ErrVaultLocked", engine.ErrVaultLocked},
		{"ErrSecretNotFound", engine.ErrSecretNotFound},
		{"ErrAuthFailed", engine.ErrAuthFailed},
		{"ErrHostKeyUnknown", engine.ErrHostKeyUnknown},
		{"ErrHostKeyMismatch", engine.ErrHostKeyMismatch},
		{"ErrHostKeyRevoked", engine.ErrHostKeyRevoked},
		{"ErrDialFailed", engine.ErrDialFailed},
		{"ErrControlMasterDisabled", engine.ErrControlMasterDisabled},
		{"ErrMuxUnavailable", engine.ErrMuxUnavailable},
		{"ErrHandleNotFound", engine.ErrHandleNotFound},
		{"ErrHandleRevoked", engine.ErrHandleRevoked},
		{"ErrInteractionUnavailable", engine.ErrInteractionUnavailable},
		{"ErrInteractionCanceled", engine.ErrInteractionCanceled},
		{"ErrRemoteAnchorMismatch", engine.ErrRemoteAnchorMismatch},
		{"ErrRemoteIsDir", engine.ErrRemoteIsDir},
		{"ErrNotRegularFile", engine.ErrNotRegularFile},
		{"ErrPatchConflict", engine.ErrPatchConflict},
		{"ErrDigestMismatch", engine.ErrDigestMismatch},
		{"ErrSymlinkRejected", engine.ErrSymlinkRejected},
		{"ErrCorruptData", engine.ErrCorruptData},
		{"ErrLimitExceeded", engine.ErrLimitExceeded},
		{"ErrUnsupported", engine.ErrUnsupported},
		{"ErrEscapeDisconnected", engine.ErrEscapeDisconnected},
		{"ErrNoTargets", engine.ErrNoTargets},
		{"ErrAmbiguousTarget", engine.ErrAmbiguousTarget},
		{"ErrInvalidRequest", engine.ErrInvalidRequest},
	}

	for _, tc := range engineSentinels {
		for _, sample := range []error{tc.err, fmt.Errorf("wrap: %w", tc.err)} {
			engCode := engine.ClassifyErrorCode(sample)
			cliCode := clikit.ClassifyErrorCode(sample)
			if !isCanonicalMachineErrorCode(engCode) || engCode == "runtime_error" {
				t.Fatalf("engine.%s 未命中显式错误码规则: got=%q", tc.name, engCode)
			}
			if cliCode != engCode {
				t.Fatalf("engine.%s 双层错误码漂移: engine=%q clikit=%q", tc.name, engCode, cliCode)
			}
		}
	}
}

func assertCLIKitExclusiveAndFallbackCodes(t *testing.T) {
	t.Helper()
	if engine.ClassifyErrorCode(nil) != "ok" || clikit.ClassifyErrorCode(nil) != "ok" {
		t.Fatalf("nil 错误期望 ok: engine=%q clikit=%q", engine.ClassifyErrorCode(nil), clikit.ClassifyErrorCode(nil))
	}
	if _, ok := ports.ClassifyErrorCode(nil); ok {
		t.Fatal("ports.ClassifyErrorCode(nil) 期望 false")
	}
	unknown := errors.New("unclassified-sentinel")
	if engine.ClassifyErrorCode(unknown) != "runtime_error" || clikit.ClassifyErrorCode(unknown) != "runtime_error" {
		t.Fatalf("未知错误期望 runtime_error: engine=%q clikit=%q", engine.ClassifyErrorCode(unknown), clikit.ClassifyErrorCode(unknown))
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{clikit.ErrUsage, "usage_error"},
		{clikit.ErrInvalidConfig, "invalid_config"},
		{clikit.ErrAppNotInitialized, "app_not_initialized"},
		{clikit.ErrNotConfigured, "not_configured"},
		{clikit.ErrUnsupportedRunner, "unsupported_runner"},
	} {
		if got := clikit.ClassifyErrorCode(tc.err); got != tc.want {
			t.Fatalf("clikit 专属哨兵 %v 错误码失配: got=%q want=%q", tc.err, got, tc.want)
		}
	}
}

func TestErrorParityContract_DelegationASTInvariants(t *testing.T) {
	engineCodes := parseRepoGoFile(t, "core", "engine", "internal", "engineutil", "error_codes.go")
	if !funcCallsQualifiedSymbol(findFuncDecl(t, engineCodes, "ClassifyErrorCode"), "ports", "ClassifyErrorCode") {
		t.Fatal("core/engine/internal/engineutil/error_codes.go 未委托 ports.ClassifyErrorCode")
	}

	cliJSON := parseRepoGoFile(t, "internal", "entry", "cli", "clikit", "jsonout.go")
	if !funcCallsQualifiedSymbol(findFuncDecl(t, cliJSON, "ClassifyErrorCode"), "engine", "ClassifyErrorCode") {
		t.Fatal("internal/entry/cli/clikit/jsonout.go 未委托 engine.ClassifyErrorCode")
	}
	if funcRefsAnyPkgSymbolWithPrefix(findFuncDecl(t, cliJSON, "cliErrorCodeRules"), "engine", "Err") {
		t.Fatal("clikit.cliErrorCodeRules 禁止手写复制 engine.Err* 映射规则（必须委托 engine.ClassifyErrorCode）")
	}

	migrateMain := parseRepoGoFile(t, "cmd", "xops-migrate", "main.go")
	if !funcCallsQualifiedSymbol(findFuncDecl(t, migrateMain, "classifyCLIErrorCode"), "ports", "ClassifyErrorCode") {
		t.Fatal("cmd/xops-migrate/main.go 的 classifyCLIErrorCode 未委托 ports.ClassifyErrorCode")
	}
}

func funcCallsQualifiedSymbol(fn *ast.FuncDecl, pkgIdent, sym string) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == pkgIdent && sel.Sel.Name == sym {
			found = true
			return false
		}
		return true
	})
	return found
}

func funcRefsAnyPkgSymbolWithPrefix(fn *ast.FuncDecl, pkgIdent, prefix string) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == pkgIdent && len(sel.Sel.Name) >= len(prefix) && sel.Sel.Name[:len(prefix)] == prefix {
			found = true
			return false
		}
		return true
	})
	return found
}
