package i18nguard

import (
	"testing"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
)

func TestPermanentSkipAndRule2BoundaryMatrix(t *testing.T) {
	cases := []struct {
		pkg               string
		wantSkipAll       bool
		wantRule2Enforced bool
	}{
		{pkg: vetutil.ModulePrefix + "/core/ports/tck", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/sim", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/tools/xopsvet/analyzers/i18nguard", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/engine_test", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/host/sys_test", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/entry/cli_test", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/cmd/xops_test", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/cmd/xops-migrate_test", wantSkipAll: true, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/wizard_test", wantSkipAll: true, wantRule2Enforced: false},

		// 用户边界层：强制执行规则 2（禁止裸 errors.New / fmt.Errorf / 非 LocalizableView 自定义错误）。
		{pkg: vetutil.ModulePrefix + "/core/engine", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/core/engine/internal/engineutil", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/internal/entry/cli", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/internal/entry/cli/cmdops", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/internal/entry/tui", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/internal/entry/sftpshell", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/internal/entry/mcpcmd", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/cmd/xops", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/cmd/xops/internal/cmdwire", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/cmd/xops-migrate", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/wizard", wantSkipAll: false, wantRule2Enforced: true},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/wizard/sub", wantSkipAll: false, wantRule2Enforced: true},

		// 非用户边界层：仅跳过规则 2，规则 1/3/4/5 仍全仓生效。
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/conc", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal/rootcatalog", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/termstyle", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/cliflag", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/algebraic", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/fsm", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/pathalg", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/ports", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/events", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/osfs", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/foundation/actor", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/foundation/trace", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/foundation/textcodec", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/pool", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/gate", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/sshnet/dial", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/usecase/session", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/core/internal/mcpruntime/protocol", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/host/sys", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/host/sys/interact", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/host/sys/agent", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/host/store", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/host/vault/offline", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/host/audit", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/apply", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/transform", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/legacyschema", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/legacyvault", wantSkipAll: false, wantRule2Enforced: false},
		{pkg: vetutil.ModulePrefix + "/internal/migrate/wizardx", wantSkipAll: false, wantRule2Enforced: false},
	}
	for _, tc := range cases {
		info := vetutil.ClassifyPackage(tc.pkg)
		if got := isAlwaysSkippedPkg(info); got != tc.wantSkipAll {
			t.Errorf("isAlwaysSkippedPkg(%q) = %v, want %v", tc.pkg, got, tc.wantSkipAll)
		}
		if got := isRule2EnforcedPkg(info); got != tc.wantRule2Enforced {
			t.Errorf("isRule2EnforcedPkg(%q) = %v, want %v", tc.pkg, got, tc.wantRule2Enforced)
		}
	}
}

func TestIsMessageIDOwnerPkg(t *testing.T) {
	cases := []struct {
		pkg  string
		want bool
	}{
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n", want: true},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/domainkeys", want: true},
		{pkg: vetutil.ModulePrefix + "/internal/i18n", want: true},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/clikeys", want: true},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal", want: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/textalg", want: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/errchain", want: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", want: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog/common", want: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/sub/internal/fake", want: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal", want: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal/rootcatalog", want: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal/rootcatalog/cli", want: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/sub/internal/fake", want: false},
		{pkg: vetutil.ModulePrefix + "/core/engine", want: false},
	}
	for _, tc := range cases {
		if got := isMessageIDOwnerPkg(tc.pkg); got != tc.want {
			t.Errorf("isMessageIDOwnerPkg(%q) = %v, want %v", tc.pkg, got, tc.want)
		}
	}
}

func TestRule4SentinelAndSkeletonPredicates(t *testing.T) {
	assertStringPredicate(t, "isSafetyRedlineSentinel", isSafetyRedlineSentinel,
		[]string{
			"ErrOutcomeUnknown", "ErrAuditHalted", "ErrGateHalted", "ErrUncertainDurability",
			"ErrUncertainCommit", "ErrUncertainOutcome", "ErrSagaUncertain", "ErrEnrollmentUncertain",
			"ErrCommitOutcomeUnknown", "ErrNonLoopbackAddress", "ErrOrphanedProcessGroup",
			"ErrIncludeDepthExceeded", "ErrIncludeCycle",
		},
		[]string{"ErrInvalidConfig", "ErrUsage", "ErrMissingAssetRef", "ErrNotFound", ""},
	)
	assertStringPredicate(t, "isGenericInputSentinel", isGenericInputSentinel,
		[]string{"ErrInvalidConfig", "ErrInvalidArgument", "ErrUsage", "ErrCorruptData", "ErrCorruptJournal", "ErrCatalogCorrupt"},
		[]string{"ErrMissingAssetRef", "ErrOutcomeUnknown", "ErrAuditHalted", "ErrUsageExtra", "ErrNotFound", ""},
	)
	assertStringPredicate(t, "isGenericSkeletonKey", isGenericSkeletonKey,
		[]string{
			"common.field_invalid", "common.field_value_invalid", "common.value_invalid",
			"common.op_failed", "common.op_target_failed", "host.sys.syscall_failed",
		},
		[]string{"common.not_found", "common.detail", "inventory.node_missing_asset_ref", "mcp.non_loopback_bind"},
	)
}

func assertStringPredicate(t *testing.T, label string, fn func(string) bool, wantTrue, wantFalse []string) {
	t.Helper()
	for _, s := range wantTrue {
		if !fn(s) {
			t.Errorf("%s(%q) = false, want true", label, s)
		}
	}
	for _, s := range wantFalse {
		if fn(s) {
			t.Errorf("%s(%q) = true, want false", label, s)
		}
	}
}

func TestRule5ParamProseSlots(t *testing.T) {
	for _, k := range []string{"reason", "detail", "op"} {
		if !isForbiddenConstValueSlot(k) {
			t.Errorf("isForbiddenConstValueSlot(%q) = false, want true", k)
		}
		if isSingleIdentParamSlot(k) {
			t.Errorf("isSingleIdentParamSlot(%q) = true, want false", k)
		}
	}
	for _, k := range []string{"field", "kind", "component", "feature", "expected", "action"} {
		if !isSingleIdentParamSlot(k) {
			t.Errorf("isSingleIdentParamSlot(%q) = false, want true", k)
		}
		if isForbiddenConstValueSlot(k) {
			t.Errorf("isForbiddenConstValueSlot(%q) = true, want false", k)
		}
	}
	for _, k := range []string{"options", "cmd", "allowed", "target", "value", "flag", "path", ""} {
		if isForbiddenConstValueSlot(k) || isSingleIdentParamSlot(k) {
			t.Errorf("展示/技术槽位 %q 不应命中规则 5 拦截集合", k)
		}
	}
}

func TestIsCompiledCatalogPkgPath(t *testing.T) {
	cases := []struct {
		pkg  string
		want bool
	}{
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal/compiledcatalog", want: true},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal/compiledcatalog [" + vetutil.ModulePrefix + "/internal/i18n/internal/compiledcatalog.test]", want: true},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal/compiledcatalog/sub", want: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n/internal/compiledcatalog_test", want: false},
		{pkg: vetutil.ModulePrefix + "/internal/i18n", want: false},
		{pkg: vetutil.ModulePrefix + "/core/domain/i18n/internal/corecatalog", want: false},
		{pkg: vetutil.ModulePrefix + "/core/engine", want: false},
	}
	for _, tc := range cases {
		if got := isCompiledCatalogPkgPath(tc.pkg); got != tc.want {
			t.Errorf("isCompiledCatalogPkgPath(%q) = %v, want %v", tc.pkg, got, tc.want)
		}
	}
}
