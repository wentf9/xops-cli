package autoplan_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestExtractCommandPlanTextsAndPlaybookScriptBypassGuard(t *testing.T) {
	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	cmdArgv, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Argv: []string{"sh", "deploy.sh", "--force"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan argv: %v", err)
	}
	wantArgv := []string{"sh deploy.sh --force", "sh", "deploy.sh", "--force"}
	if got := cmdtexts.FromCommandPlan(cmdArgv); !slices.Equal(got, wantArgv) {
		t.Fatalf("unexpected argv texts: got=%v want=%v", got, wantArgv)
	}
	cmdMulti, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Command: "echo a\r\n  curl https://x  \n\necho a",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan multiline: %v", err)
	}
	gotMulti := cmdtexts.FromCommandPlan(cmdMulti)
	wantMulti := []string{"echo a\r\n  curl https://x  \n\necho a", "echo a", "curl https://x"}
	if !slices.Equal(gotMulti, wantMulti) {
		t.Fatalf("unexpected multiline texts: got=%v want=%v", gotMulti, wantMulti)
	}

	scSrc, err := pathalg.ParseLocalSourcePath("/ops/scripts/drop_prod.sh")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{
		Source: scSrc, SymlinkPolicy: pathalg.SymlinkReject, Args: []string{"--env", "danger.sh", "--ok"},
	})
	if err != nil {
		t.Fatalf("NewStepScript: %v", err)
	}
	sid, _ := playbook.ParseStepID("s1")
	st, err := playbook.NewStep(playbook.StepSpec{ID: sid, Name: "run", Action: scAct})
	if err != nil {
		t.Fatalf("NewStep: %v", err)
	}
	pbID, _ := playbook.ParsePlaybookID("pb-sc-texts")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "script texts", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	nid, _ := inventory.ParseNodeID("n1")
	srcs := map[string][]byte{autoplan.SourceCacheKey(scSrc, pathalg.SymlinkReject): []byte("echo safe\n")}
	gotPB, err := autoplan.CollectPlaybookCommandTexts(pb, []autoplan.TargetMeta{{NodeID: nid}}, srcs)
	if err != nil {
		t.Fatalf("CollectPlaybookCommandTexts: %v", err)
	}
	for _, want := range []string{"/ops/scripts/drop_prod.sh", "drop_prod.sh", "echo safe", "--env danger.sh --ok", "danger.sh"} {
		if !slices.Contains(gotPB, want) {
			t.Fatalf("CollectPlaybookCommandTexts 缺失 %q，实际=%v", want, gotPB)
		}
	}
}

func TestSixLevelExecutionAndPrivilegePrecedence(t *testing.T) {
	pCLI, _ := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	pStep, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	pSet, _ := execution.POSIXLaunchProfile(execution.InterpreterZsh, execution.LoginModeInherit)
	pNode, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})
	pGlob, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	noneP := algebraic.None[execution.LaunchProfile]()

	cases := []struct {
		name                            string
		cli, step, settings, node, glob algebraic.Option[execution.LaunchProfile]
		wantInterp                      execution.Interpreter
	}{
		{"cli_wins", algebraic.Some(pCLI), algebraic.Some(pStep), algebraic.Some(pSet), algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterSH},
		{"step_wins", noneP, algebraic.Some(pStep), algebraic.Some(pSet), algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterBash},
		{"settings_wins", noneP, noneP, algebraic.Some(pSet), algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterZsh},
		{"node_wins", noneP, noneP, noneP, algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterCsh},
		{"global_wins", noneP, noneP, noneP, noneP, algebraic.Some(pGlob), execution.InterpreterFish},
		{"server_fallback", noneP, noneP, noneP, noneP, noneP, execution.InterpreterServer},
	}
	for _, tc := range cases {
		got := autoplan.ResolvePlaybookProfile(tc.cli, tc.step, tc.settings, tc.node, tc.glob)
		if got.Interpreter() != tc.wantInterp {
			t.Fatalf("%s: got %v want %v", tc.name, got.Interpreter(), tc.wantInterp)
		}
	}

	fishSrv, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if scProf := autoplan.ResolveScriptProfile(noneP, noneP, algebraic.Some(fishSrv), noneP, noneP); scProf.Interpreter() != execution.InterpreterFish {
		t.Fatalf("expected fish script upgrade, got %v", scProf.Interpreter())
	}

	pNone, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	pSudo, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	pDoas, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	nonePr := algebraic.None[inventory.PrivilegePolicy]()
	eff := autoplan.ResolveEffectivePrivilege(nonePr, algebraic.Some(pNone), algebraic.Some(pSudo), algebraic.Some(pDoas))
	if autoplan.HasActivePrivilege(eff) {
		t.Fatalf("step explicit none must override lower sudo/doas")
	}
	if m, ok := autoplan.ParseAutoProbePrivilegeMethod("Welcome MOTD\n  XOPS_PRIV=doas \n"); !ok || m != ports.PrivilegeMethodDoas {
		t.Fatalf("expected doas probe parse with MOTD tolerance, got (%v, %v)", m, ok)
	}
	if _, ok := autoplan.ParseAutoProbePrivilegeMethod("XOPS_PRIV=none\n"); ok {
		t.Fatalf("XOPS_PRIV=none must fail closed")
	}
	if _, ok := autoplan.ParseAutoProbePrivilegeMethod("doas\n"); ok {
		t.Fatalf("bare MOTD word without XOPS_PRIV= prefix must fail closed")
	}
}

func TestShouldRetryStepAndPlaybookSettingsResolvers(t *testing.T) {
	exit1, _ := execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	exit0, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	unk, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "lost", "reset")
	nsDial, _ := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "dial", "timeout")
	nsAuth, _ := execution.NewOutcomeNotStarted(execution.StartPhaseAuthorize, "scope", "denied")

	if !autoplan.ShouldRetryStep(playbook.StepStatusFailed, exit1, 0, 2) {
		t.Fatalf("definite exit 1 within budget must retry")
	}
	if !autoplan.ShouldRetryStep(playbook.StepStatusFailed, nsDial, 1, 2) {
		t.Fatalf("transient dial not_started within budget must retry")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusFailed, exit1, 2, 2) {
		t.Fatalf("exhausted retry budget must stop")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusOutcomeUnknown, unk, 0, 5) ||
		autoplan.ShouldRetryStep(playbook.StepStatusFailed, unk, 0, 5) {
		t.Fatalf("OutcomeUnknown must never retry")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusFailed, nsAuth, 0, 5) {
		t.Fatalf("StartPhaseAuthorize failure must not retry")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusChanged, exit0, 0, 5) {
		t.Fatalf("succeeded step must not retry")
	}

	st, err := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{
		Concurrency: algebraic.Some[uint32](4),
		Timeout:     algebraic.Some(algebraic.FromStdDuration(30 * time.Second)),
	})
	if err != nil {
		t.Fatalf("NewPlaybookSettings: %v", err)
	}
	if c := autoplan.ResolvePlaybookConcurrency(0, algebraic.Some(st), 8); c != 4 {
		t.Fatalf("expected settings concurrency 4, got %d", c)
	}
	if c := autoplan.ResolvePlaybookConcurrency(2, algebraic.Some(st), 8); c != 2 {
		t.Fatalf("expected CLI concurrency 2, got %d", c)
	}
	cliTo := algebraic.FromStdDuration(10 * time.Second)
	if to, ok := autoplan.ResolvePlaybookTimeout(algebraic.Some(cliTo), algebraic.Some(st)).Get(); !ok || !to.Equal(cliTo) {
		t.Fatalf("expected CLI timeout 10s, got (%v, %v)", to, ok)
	}
	if to, ok := autoplan.ResolvePlaybookTimeout(algebraic.None[algebraic.Duration](), algebraic.Some(st)).Get(); !ok || to.Std() != 30*time.Second {
		t.Fatalf("expected settings timeout 30s, got (%v, %v)", to, ok)
	}
}

func TestPrivilegeDialectRawPromptHashAndTargetDefaultProfileDigest(t *testing.T) {
	for _, d := range []execution.LaunchDialect{execution.DialectPowerShell, execution.DialectCmd, execution.DialectRaw} {
		if err := cmdbind.ValidatePrivilegeOuterDialect(d, autoplan.ErrInvalidRequest); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("期望 ValidatePrivilegeOuterDialect(%v) 返回 ErrUnsupported，实际=%v", d, err)
		}
	}
	for _, d := range []execution.LaunchDialect{execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh, execution.DialectUnknown} {
		if err := cmdbind.ValidatePrivilegeOuterDialect(d, autoplan.ErrInvalidRequest); err != nil {
			t.Fatalf("期望 ValidatePrivilegeOuterDialect(%v) == nil，实际=%v", d, err)
		}
	}

	const pat = `(?i)custom-pass:\s*$`
	suPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(pat),
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	wantSum := sha256.Sum256([]byte(pat))
	wantTag := "su/non_interactive=false/prompt=" + hex.EncodeToString(wantSum[:])
	if got := autoplan.FormatPrivilegePolicy(suPol); got != wantTag || len(strings.TrimPrefix(got, "su/non_interactive=false/prompt=")) != 64 {
		t.Fatalf("FormatPrivilegePolicy 期望完整 64 字符 SHA-256 hex %q，实际=%q", wantTag, got)
	}

	connPlan := mustBuildAutoplanTestPlan(t)
	assertTargetDefaultProfileDigest(t, connPlan)

	assertNodePrivilegeDigestStepBoundary(t, connPlan, suPol)
}

func mustBuildAutoplanTestPlan(t *testing.T) plan.SealedConnectionPlan {
	t.Helper()
	ch, _ := netaddr.ParseCanonicalHost("10.50.0.1")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "n-prof", u, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	connPlan, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return connPlan
}

func assertTargetDefaultProfileDigest(t *testing.T, connPlan plan.SealedConnectionPlan) {
	t.Helper()
	nid, _ := inventory.ParseNodeID("n-prof")
	shProf, _ := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	fishProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	dNone, err := autoplan.DigestTargetPlans([]autoplan.TargetMeta{{NodeID: nid, Plan: connPlan}})
	if err != nil {
		t.Fatalf("DigestTargetPlans(none): %v", err)
	}
	dSH, err := autoplan.DigestTargetPlans([]autoplan.TargetMeta{{NodeID: nid, Plan: connPlan, DefaultProfile: algebraic.Some(shProf)}})
	if err != nil {
		t.Fatalf("DigestTargetPlans(sh): %v", err)
	}
	dFish, err := autoplan.DigestTargetPlans([]autoplan.TargetMeta{{NodeID: nid, Plan: connPlan, DefaultProfile: algebraic.Some(fishProf)}})
	if err != nil {
		t.Fatalf("DigestTargetPlans(fish): %v", err)
	}
	if dNone.Equal(dSH) || dNone.Equal(dFish) || dSH.Equal(dFish) {
		t.Fatalf("不同 TargetNode.DefaultProfile 必须产出不同 DigestTargetPlans: none=%s sh=%s fish=%s", dNone, dSH, dFish)
	}
	var zeroProf execution.LaunchProfile
	if _, err := autoplan.DigestTargetPlans([]autoplan.TargetMeta{{NodeID: nid, Plan: connPlan, DefaultProfile: algebraic.Some(zeroProf)}}); !errors.Is(err, autoplan.ErrInvalidRequest) {
		t.Fatalf("无效 DefaultProfile 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertNodePrivilegeDigestStepBoundary(t *testing.T, connPlan plan.SealedConnectionPlan, suPol inventory.PrivilegePolicy) {
	t.Helper()
	tagA, _ := inventory.ParseTag("role-a")
	tagB, _ := inventory.ParseTag("role-b")
	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	sid1, _ := playbook.ParseStepID("s1")
	sid2, _ := playbook.ParseStepID("s2")
	st1, _ := playbook.NewStep(playbook.StepSpec{ID: sid1, Name: "s1", Action: sh, WhenTags: []inventory.Tag{tagA}})
	st2, _ := playbook.NewStep(playbook.StepSpec{ID: sid2, Name: "s2", Action: sh, WhenTags: []inventory.Tag{tagB}})
	pbID, _ := playbook.ParsePlaybookID("pb-priv-bound")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "priv boundary", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st1, st2),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	n1, _ := inventory.ParseNodeID("n1")
	n2, _ := inventory.ParseNodeID("n2")
	noneP := algebraic.None[inventory.PrivilegePolicy]()
	d1, err := autoplan.DigestNodePrivilegePolicies(pb, []autoplan.TargetMeta{
		{NodeID: n1, Plan: connPlan, Tags: []inventory.Tag{tagA, tagB}, Privilege: algebraic.Some(suPol)},
		{NodeID: n2, Plan: connPlan, Privilege: algebraic.Some(suPol)},
	}, noneP, noneP, false)
	if err != nil {
		t.Fatalf("DigestNodePrivilegePolicies(2,0): %v", err)
	}
	d2, err := autoplan.DigestNodePrivilegePolicies(pb, []autoplan.TargetMeta{
		{NodeID: n1, Plan: connPlan, Tags: []inventory.Tag{tagA}, Privilege: algebraic.Some(suPol)},
		{NodeID: n2, Plan: connPlan, Tags: []inventory.Tag{tagB}, Privilege: algebraic.Some(suPol)},
	}, noneP, noneP, false)
	if err != nil {
		t.Fatalf("DigestNodePrivilegePolicies(1,1): %v", err)
	}
	if d1.Equal(d2) {
		t.Fatalf("不同节点匹配步骤分布（2+0 vs 1+1）必须产出不同摘要: %s", d1)
	}
	d3, err := autoplan.DigestNodePrivilegePolicies(pb, []autoplan.TargetMeta{
		{NodeID: n1, Plan: connPlan, Tags: []inventory.Tag{tagA, tagB}, Privilege: algebraic.Some(suPol)},
		{NodeID: n2, Plan: connPlan, Privilege: algebraic.Some(suPol)},
	}, noneP, noneP, true)
	if err != nil {
		t.Fatalf("DigestNodePrivilegePolicies(forceNI=true): %v", err)
	}
	if d1.Equal(d3) {
		t.Fatalf("forceNI=false 与 forceNI=true 必须产出不同提权绑定摘要: %s", d1)
	}
}

func TestExtractNodeIDStringsSingleTargetMetaAndMergeSelectionRequest(t *testing.T) {
	connPlan := mustBuildAutoplanTestPlan(t)
	slotID, _ := inventory.ParseNodeID("ssh-jump-2222")
	targets := []autoplan.TargetMeta{{
		NodeID:         slotID,
		PolicySubjects: []string{"ssh-jump-2222", "jump", "10.50.0.1"},
		Plan:           connPlan,
	}}
	gotIDs := autoplan.ExtractNodeIDStrings(targets)
	wantIDs := []string{"10.50.0.1", "jump", "ssh-jump-2222"}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("ExtractNodeIDStrings 期望=%v 实际=%v", wantIDs, gotIDs)
	}
	primary, epOpt := autoplan.SingleTargetMeta(targets, gotIDs)
	if primary != "ssh-jump-2222" || epOpt.IsNone() {
		t.Fatalf("SingleTargetMeta 应保留主槽位 ID ssh-jump-2222 而非字典序首元素: primary=%q ep=%v", primary, epOpt)
	}

	exOrig := make([]string, 1, 4)
	exOrig[0] = "n-a"
	backing := exOrig[:4]
	backing[1] = "untouched"
	exTopID, _ := inventory.ParseNodeID("n-b")
	tagEx, _ := inventory.ParseTag("prod")
	uOps, _ := option.ParseUsername("ops")
	merged, err := autoplan.MergeUnifiedSelectionRequest(autoplan.SelectionMergeSpec{
		Selection: resolver.SelectionRequest{
			Targets:      []string{"t1"},
			ExcludeNodes: exOrig,
			CLIOptions:   option.UnsetOptionLayer().WithPort(2222),
		},
		CLIOptions:   option.UnsetOptionLayer().WithUser(uOps),
		ExcludeNodes: []inventory.NodeID{exTopID},
		ExcludeTags:  []inventory.Tag{tagEx},
	})
	if err != nil {
		t.Fatalf("MergeUnifiedSelectionRequest: %v", err)
	}
	if backing[1] != "untouched" {
		t.Fatalf("MergeUnifiedSelectionRequest 篡改了调用方切片: %q", backing[1])
	}
	if !slices.Equal(merged.ExcludeNodes, []string{"n-a", "n-b"}) || len(merged.ExcludeTags) != 1 || merged.ExcludeTags[0].String() != "prod" {
		t.Fatalf("排除合并结果不符: nodes=%v tags=%v", merged.ExcludeNodes, merged.ExcludeTags)
	}
	if u, ok := merged.CLIOptions.User().Get(); !ok || u.String() != "ops" || merged.CLIOptions.Port().OrElse(0) != 2222 {
		t.Fatalf("CLIOptions 合并结果不符: user=(%v,%v) port=%v", u, ok, merged.CLIOptions.Port())
	}
}

func TestMergeUnifiedSelectionRequest_ClampsDNSAndAdHocUnderDisallowForwardAgent(t *testing.T) {
	cases := []struct {
		name               string
		disallowFA         bool
		selDNS, topDNS     bool
		selAdHoc, topAdHoc bool
		wantDNS, wantAdHoc bool
	}{
		{"zero_fail_closed", false, false, false, false, false, false, false},
		{"non_sandbox_top_true", false, false, true, false, true, true, true},
		{"non_sandbox_sel_true", false, true, false, true, false, true, true},
		{"sandbox_clamps_top_true", true, false, true, false, true, false, false},
		{"sandbox_clamps_sel_true", true, true, false, true, false, false, false},
		{"sandbox_clamps_both_true", true, true, true, true, true, false, false},
	}
	for _, tc := range cases {
		merged, err := autoplan.MergeUnifiedSelectionRequest(autoplan.SelectionMergeSpec{
			Selection: resolver.SelectionRequest{
				Targets:         []string{"10.20.0.5"},
				AllowDNSResolve: tc.selDNS,
				AllowAdHocRules: tc.selAdHoc,
			},
			DisallowForwardAgent: tc.disallowFA,
			AllowDNSResolve:      tc.topDNS,
			AllowAdHocRules:      tc.topAdHoc,
		})
		if err != nil {
			t.Fatalf("%s: MergeUnifiedSelectionRequest failed: %v", tc.name, err)
		}
		if merged.AllowDNSResolve != tc.wantDNS || merged.AllowAdHocRules != tc.wantAdHoc {
			t.Fatalf("%s: got (dns=%v, adhoc=%v) want (dns=%v, adhoc=%v)",
				tc.name, merged.AllowDNSResolve, merged.AllowAdHocRules, tc.wantDNS, tc.wantAdHoc)
		}
	}

	selAll, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	if err != nil {
		t.Fatalf("NewTargetSelector: %v", err)
	}
	sr := autoplan.SelectionRequestFromSelector(selAll, option.UnsetOptionLayer(), nil, nil, true, true)
	if !sr.AllowDNSResolve || !sr.AllowAdHocRules {
		t.Fatalf("SelectionRequestFromSelector 未透传开关: dns=%v adhoc=%v", sr.AllowDNSResolve, sr.AllowAdHocRules)
	}
	srZero := autoplan.SelectionRequestFromSelector(selAll, option.UnsetOptionLayer(), nil, nil, false, false)
	if srZero.AllowDNSResolve || srZero.AllowAdHocRules {
		t.Fatalf("SelectionRequestFromSelector 零值未失败关闭: dns=%v adhoc=%v", srZero.AllowDNSResolve, srZero.AllowAdHocRules)
	}
}

func TestAutoplan_ForwardX11Helpers(t *testing.T) {
	if err := autoplan.RejectExplicitForwardX11(option.UnsetOptionLayer()); err != nil {
		t.Fatalf("unset layer expected nil, got %v", err)
	}
	if err := autoplan.RejectExplicitForwardX11(option.UnsetOptionLayer().WithForwardX11(false)); err != nil {
		t.Fatalf("explicit disabled ForwardX11 expected nil, got %v", err)
	}
	if err := autoplan.RejectExplicitForwardX11(option.UnsetOptionLayer().WithForwardX11(true)); !errors.Is(err, autoplan.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("explicit ForwardX11=true expected ErrInvalidRequest+ErrUnsupported, got %v", err)
	}
	clipped := autoplan.ClipInheritedForwardX11Option(option.UnsetOptionLayer())
	if fx11, ok := clipped.ForwardX11().Get(); !ok || fx11 {
		t.Fatalf("ClipInheritedForwardX11Option expected ForwardX11=false, got (%v,%v)", fx11, ok)
	}
	if fx11Tr, ok := clipped.ForwardX11Trusted().Get(); !ok || fx11Tr {
		t.Fatalf("ClipInheritedForwardX11Option expected ForwardX11Trusted=false, got (%v,%v)", fx11Tr, ok)
	}
	if autoplan.PlanHasForwardX11(algebraic.Zero[plan.SealedConnectionPlan]()) {
		t.Fatal("zero plan must report PlanHasForwardX11=false")
	}

	var zeroTag inventory.Tag
	if autoplan.HasDirectSelectionInclusion(resolver.SelectionRequest{
		Nodes:   []string{"   ", "\t"},
		Targets: []string{"", "  "},
		Tags:    []inventory.Tag{zeroTag},
	}) {
		t.Fatal("HasDirectSelectionInclusion must ignore whitespace-only Nodes/Targets and invalid Tags")
	}
	if !autoplan.HasDirectSelectionInclusion(resolver.SelectionRequest{Nodes: []string{" web-1 "}}) {
		t.Fatal("HasDirectSelectionInclusion must return true for non-blank node expr")
	}
}
