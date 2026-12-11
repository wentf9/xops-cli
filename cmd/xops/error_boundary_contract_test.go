package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func scanEngineFacadeSentinels(t *testing.T) []string {
	t.Helper()
	specPath := filepath.Join("..", "..", "core", "engine", "facade_ctors_spec.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, specPath, nil, 0)
	if err != nil {
		t.Fatalf("ParseFile(%s): %v", specPath, err)
	}
	seen := make(map[string]bool)
	var out []string
	for _, decl := range file.Decls {
		collectExportedFacadeErrDecl(decl, seen, &out)
	}
	slices.Sort(out)
	return out
}

func collectExportedFacadeErrDecl(decl ast.Decl, seen map[string]bool, out *[]string) {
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

func exportedEngineSentinelMap() map[string]error {
	return map[string]error{
		"ErrNilContext":               engine.ErrNilContext,
		"ErrInvalidConfig":            engine.ErrInvalidConfig,
		"ErrEngineNotInitialized":     engine.ErrEngineNotInitialized,
		"ErrEngineClosed":             engine.ErrEngineClosed,
		"ErrEngineHalted":             engine.ErrEngineHalted,
		"ErrInvalidRequest":           engine.ErrInvalidRequest,
		"ErrInvalidProfile":           engine.ErrInvalidProfile,
		"ErrInvalidRequestTTY":        engine.ErrInvalidRequestTTY,
		"ErrReconcilerUnavailable":    engine.ErrReconcilerUnavailable,
		"ErrVaultUnavailable":         engine.ErrVaultUnavailable,
		"ErrMCPServerNotInitialized":  engine.ErrMCPServerNotInitialized,
		"ErrProjectionNotInitialized": engine.ErrProjectionNotInitialized,
		"ErrApprovalRequired":         engine.ErrApprovalRequired,
		"ErrApprovalRejected":         engine.ErrApprovalRejected,
		"ErrApprovalCanceled":         engine.ErrApprovalCanceled,
		"ErrApprovalExpired":          engine.ErrApprovalExpired,
		"ErrAuthorizationDenied":      engine.ErrAuthorizationDenied,
		"ErrScopeEscalated":           engine.ErrScopeEscalated,
		"ErrNotFound":                 engine.ErrNotFound,
		"ErrAlreadyExists":            engine.ErrAlreadyExists,
		"ErrRevisionConflict":         engine.ErrRevisionConflict,
		"ErrStillReferenced":          engine.ErrStillReferenced,
		"ErrImportConflict":           engine.ErrImportConflict,
		"ErrUncertainDurability":      engine.ErrUncertainDurability,
		"ErrOutcomeUnknown":           engine.ErrOutcomeUnknown,
		"ErrVaultLocked":              engine.ErrVaultLocked,
		"ErrSecretNotFound":           engine.ErrSecretNotFound,
		"ErrAuthFailed":               engine.ErrAuthFailed,
		"ErrHostKeyUnknown":           engine.ErrHostKeyUnknown,
		"ErrHostKeyMismatch":          engine.ErrHostKeyMismatch,
		"ErrHostKeyRevoked":           engine.ErrHostKeyRevoked,
		"ErrDialFailed":               engine.ErrDialFailed,
		"ErrControlMasterDisabled":    engine.ErrControlMasterDisabled,
		"ErrMuxUnavailable":           engine.ErrMuxUnavailable,
		"ErrHandleNotFound":           engine.ErrHandleNotFound,
		"ErrHandleRevoked":            engine.ErrHandleRevoked,
		"ErrInteractionUnavailable":   engine.ErrInteractionUnavailable,
		"ErrInteractionCanceled":      engine.ErrInteractionCanceled,
		"ErrRemoteAnchorMismatch":     engine.ErrRemoteAnchorMismatch,
		"ErrRemoteIsDir":              engine.ErrRemoteIsDir,
		"ErrNotRegularFile":           engine.ErrNotRegularFile,
		"ErrPatchConflict":            engine.ErrPatchConflict,
		"ErrDigestMismatch":           engine.ErrDigestMismatch,
		"ErrSymlinkRejected":          engine.ErrSymlinkRejected,
		"ErrCorruptData":              engine.ErrCorruptData,
		"ErrLimitExceeded":            engine.ErrLimitExceeded,
		"ErrUnsupported":              engine.ErrUnsupported,
		"ErrAmbiguousTarget":          engine.ErrAmbiguousTarget,
		"ErrEscapeDisconnected":       engine.ErrEscapeDisconnected,
		"ErrNoTargets":                engine.ErrNoTargets,
		"ErrAuditPostWrite":           engine.ErrAuditPostWrite,
	}
}

func TestCLIErrorBoundary_ASTExhaustiveEngineSentinels(t *testing.T) {
	names := scanEngineFacadeSentinels(t)
	reg := exportedEngineSentinelMap()
	if len(names) < 50 {
		t.Fatalf("core/engine/facade_ctors_spec.go 导出 Err* 数量异常: got=%d want>=50", len(names))
	}
	nameSet := make(map[string]bool, len(names))
	for _, name := range names {
		nameSet[name] = true
		if _, ok := reg[name]; !ok {
			t.Errorf("core/engine 新导出哨兵 %s 未登记至 exportedEngineSentinelMap，请同步更新 clikit.ClassifyErrorCode", name)
		}
	}
	for name, sentinel := range reg {
		if !nameSet[name] {
			t.Errorf("exportedEngineSentinelMap 存在陈旧条目 %s", name)
		}
		if sentinel == nil {
			t.Errorf("exportedEngineSentinelMap[%s] 为 nil", name)
			continue
		}
		code := clikit.ClassifyErrorCode(sentinel)
		if code == "" || code == "ok" || code == "runtime_error" {
			t.Errorf("engine.%s 未被 clikit.ClassifyErrorCode 精确映射，退化为 %q", name, code)
		}
	}
	assertCLIErrorCodePrecedenceAndBilingual(t)
}

func assertCLIErrorCodePrecedenceAndBilingual(t *testing.T) {
	t.Helper()
	noTargetsWrapped := domi18n.WrapSentinel(engine.ErrInvalidRequest, engine.ErrNoTargets)
	ambiguousWrapped := domi18n.WrapSentinel(engine.ErrInvalidRequest, engine.ErrAmbiguousTarget)
	haltedPostWrite := domi18n.WrapSentinel(engine.ErrEngineHalted, engine.ErrAuditPostWrite)
	canceledWrapped := domi18n.WrapSentinel(engine.ErrApprovalRejected, engine.ErrApprovalCanceled)
	expiredWrapped := domi18n.WrapSentinel(engine.ErrApprovalRejected, engine.ErrApprovalExpired)

	cases := []struct {
		name string
		err  error
		want string
	}{
		{"ErrNoTargets", engine.ErrNoTargets, "no_targets"},
		{"ErrInvalidRequest+ErrNoTargets", noTargetsWrapped, "no_targets"},
		{"ErrAmbiguousTarget", engine.ErrAmbiguousTarget, "ambiguous_target"},
		{"ErrInvalidRequest+ErrAmbiguousTarget", ambiguousWrapped, "ambiguous_target"},
		{"ErrAuditPostWrite", engine.ErrAuditPostWrite, "audit_post_write_error"},
		{"ErrEngineHalted+ErrAuditPostWrite", haltedPostWrite, "engine_halted"},
		{"ErrApprovalRequired", engine.ErrApprovalRequired, "approval_required"},
		{"ErrApprovalCanceled", engine.ErrApprovalCanceled, "approval_canceled"},
		{"ErrApprovalRejected+ErrApprovalCanceled", canceledWrapped, "approval_canceled"},
		{"ErrApprovalExpired", engine.ErrApprovalExpired, "approval_expired"},
		{"ErrApprovalRejected+ErrApprovalExpired", expiredWrapped, "approval_expired"},
		{"ErrApprovalRejected", engine.ErrApprovalRejected, "approval_rejected"},
	}
	for _, tc := range cases {
		if got := clikit.ClassifyErrorCode(tc.err); got != tc.want {
			t.Errorf("ClassifyErrorCode(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)
	for _, item := range []struct {
		name string
		err  error
	}{
		{"no_targets_wrapped", noTargetsWrapped},
		{"ambiguous_wrapped", ambiguousWrapped},
		{"halted_post_write", haltedPostWrite},
		{"approval_canceled_wrapped", canceledWrapped},
		{"approval_expired_wrapped", expiredWrapped},
	} {
		enRendered := enLoc.RenderError(item.err)
		if enRendered != item.err.Error() {
			t.Errorf("%s 违反 enLoc.RenderError == err.Error(): loc=%q raw=%q", item.name, enRendered, item.err.Error())
		}
		zhRendered := zhLoc.RenderError(item.err)
		if zhRendered == "" || zhRendered == enRendered || strings.Contains(zhRendered, "engine:") || strings.Contains(zhRendered, "gate:") || strings.Contains(zhRendered, "usecase/") {
			t.Errorf("%s 中文渲染失配或泄漏英文前缀: zh=%q en=%q", item.name, zhRendered, enRendered)
		}
	}
}
