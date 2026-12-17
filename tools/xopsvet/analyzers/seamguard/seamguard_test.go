package seamguard

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func allRulesActiveForTest() []SeamRule {
	rules := defaultRules()
	for i := range rules {
		rules[i].Active = true
	}
	return rules
}

func TestSeamGuardActive(t *testing.T) {
	testdata := analysistest.TestData()
	analysistest.Run(
		t,
		testdata,
		NewAnalyzer(),
		"github.com/wentf9/xops-cli/cmd/xops",
		"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon",
		"github.com/wentf9/xops-cli/core/internal/usecase/baduc",
		"github.com/wentf9/xops-cli/internal/buildinfo",
		"github.com/wentf9/xops-cli/internal/entry/cli/badflag",
		"github.com/wentf9/xops-cli/internal/entry/cli/badproxy",
		"github.com/wentf9/xops-cli/internal/entry/cli/clikit",
		"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh",
		"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer",
		"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch",
		"github.com/wentf9/xops-cli/internal/entry/muxdaemon",
		"github.com/wentf9/xops-cli/internal/host/pathwire",
	)
}

func TestSeamGuardAllRuleKinds(t *testing.T) {
	testdata := analysistest.TestData()
	analysistest.Run(
		t,
		testdata,
		newAnalyzerWithRules(allRulesActiveForTest()),
		"github.com/wentf9/xops-cli/cmd/xops",
		"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch",
		"github.com/wentf9/xops-cli/internal/entry/cli/badproxy",
		"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer",
		"github.com/wentf9/xops-cli/internal/host/pathwire",
		"github.com/wentf9/xops-cli/internal/buildinfo",
	)
}

func TestDefaultRulesIntegrity(t *testing.T) {
	rules := defaultRules()
	if len(rules) != 16 {
		t.Fatalf("expected 16 seamguard rules, got %d", len(rules))
	}
	seenIDs := make(map[string]bool, len(rules))
	activeIDs := make([]string, 0, len(rules))
	var inactiveIDs []string
	for _, r := range rules {
		assertRuleValid(t, r, seenIDs)
		if r.Active {
			activeIDs = append(activeIDs, r.ID)
		} else {
			inactiveIDs = append(inactiveIDs, r.ID)
		}
	}
	if len(inactiveIDs) > 0 {
		t.Fatalf("expected all seamguard rules active (0 inactive), got inactive=%v", inactiveIDs)
	}
	for _, wantActive := range []string{
		"SG-01", "SG-02", "SG-04", "SG-05",
		"SG-10a", "SG-11", "SG-14",
		"SG-15a", "SG-15b", "SG-17", "SG-18", "SG-19", "SG-20",
		"SG-21", "SG-22", "SG-23",
	} {
		if !slices.Contains(activeIDs, wantActive) {
			t.Fatalf("expected %s to be active; active=%v", wantActive, activeIDs)
		}
	}
	for _, removedID := range []string{
		"SG-03", "SG-06", "SG-07", "SG-08", "SG-09", "SG-10b", "SG-12", "SG-13", "SG-16",
	} {
		if slices.Contains(activeIDs, removedID) {
			t.Fatalf("expected removed rule %s to be absent; active=%v", removedID, activeIDs)
		}
	}
}

func assertRuleValid(t *testing.T, r SeamRule, seenIDs map[string]bool) {
	t.Helper()
	if r.ID == "" || seenIDs[r.ID] {
		t.Fatalf("invalid or duplicate rule ID: %q", r.ID)
	}
	seenIDs[r.ID] = true
	if r.CanonicalAPI == "" || r.Diagnostic == "" || r.ActivationRef == "" {
		t.Fatalf("rule %s missing metadata", r.ID)
	}
	assertRuleTargetsValid(t, r)
	assertRuleKindConfig(t, r)
}

func assertRuleTargetsValid(t *testing.T, r SeamRule) {
	t.Helper()
	if r.Kind != RuleKindRawANSISGR && r.Kind != RuleKindInterfaceMethod && len(r.Targets) == 0 {
		t.Fatalf("rule %s has no targets", r.ID)
	}
	for _, tgt := range r.Targets {
		if tgt.PkgPath == "" || len(tgt.Names) == 0 {
			t.Fatalf("rule %s has incomplete target: %+v", r.ID, tgt)
		}
	}
}

func assertRuleKindConfig(t *testing.T, r SeamRule) {
	t.Helper()
	switch r.Kind {
	case RuleKindCall, RuleKindSymbolUse, RuleKindRawANSISGR, RuleKindReturnSymbol:
	case RuleKindCallArgPrefix:
		if len(r.ArgPrefixes) == 0 {
			t.Fatalf("rule %s missing ArgPrefixes", r.ID)
		}
	case RuleKindCallArgExact:
		if len(r.ArgExactValues) == 0 {
			t.Fatalf("rule %s missing ArgExactValues", r.ID)
		}
	case RuleKindInterfaceMethod:
		if len(r.MethodNames) == 0 {
			t.Fatalf("rule %s missing MethodNames", r.ID)
		}
	default:
		t.Fatalf("rule %s has invalid kind %d", r.ID, r.Kind)
	}
}

func TestMatchPkgPrefixBoundary(t *testing.T) {
	if !matchPkgPrefix("internal/entry", "internal/entry") {
		t.Fatal("exact match failed")
	}
	if !matchPkgPrefix("internal/entry/cli/cmdssh", "internal/entry") {
		t.Fatal("subpkg match failed")
	}
	if matchPkgPrefix("internal/entry2", "internal/entry") {
		t.Fatal("sibling prefix false match")
	}
	if matchPkgPrefix("cmd/xops", "") {
		t.Fatal("empty prefix should not match")
	}
}
