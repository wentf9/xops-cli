package autoplan_test

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestPrivilegePromptModeValidationAndVaultPrecedence(t *testing.T) {
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	sudoNoPass, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	nodeRef, _ := secret.ParseRef("vault/node-priv")
	reqRef, _ := secret.ParseRef("vault/req-priv")
	noneRef := algebraic.None[secret.Ref]()
	nonePriv := algebraic.None[inventory.PrivilegePolicy]()
	noneUser := algebraic.None[option.Username]()

	if err := autoplan.ValidateBatchPrivilegeOptionals(algebraic.Some(sudoPol), noneUser, algebraic.Some(reqRef), ports.PrivilegePromptForce); !errors.Is(err, autoplan.ErrInvalidRequest) {
		t.Fatalf("Force+PasswordRef 期望 ErrInvalidRequest，实际=%v", err)
	}
	if err := autoplan.ValidateBatchPrivilegeOptionals(algebraic.Some(sudoNoPass), noneUser, noneRef, ports.PrivilegePromptForce); !errors.Is(err, autoplan.ErrInvalidRequest) {
		t.Fatalf("Force+NonInteractive 期望 ErrInvalidRequest，实际=%v", err)
	}
	for _, tc := range []struct {
		priv algebraic.Option[inventory.PrivilegePolicy]
		ref  algebraic.Option[secret.Ref]
	}{
		{algebraic.Some(sudoPol), algebraic.Some(reqRef)},
		{algebraic.Some(sudoNoPass), noneRef},
		{algebraic.Some(sudoNoPass), algebraic.Some(reqRef)},
	} {
		if err := autoplan.ValidateBatchPrivilegeOptionals(tc.priv, noneUser, tc.ref, ports.PrivilegePromptDeny); err != nil {
			t.Fatalf("PrivilegePromptDeny 应允许任意合法组合，实际=%v", err)
		}
	}

	connPlan := mustBuildAutoplanTestPlan(t)
	nid, _ := inventory.ParseNodeID("n-priv")
	meta := []autoplan.TargetMeta{{NodeID: nid, Plan: connPlan, Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(nodeRef)}}
	if !autoplan.BatchNeedsVault(meta, nonePriv, noneRef, ports.PrivilegePromptUnset) ||
		!autoplan.BatchNeedsVault(meta, nonePriv, noneRef, ports.PrivilegePromptDeny) ||
		autoplan.BatchNeedsVault(meta, nonePriv, noneRef, ports.PrivilegePromptForce) {
		t.Fatalf("BatchNeedsVault 优先序不符")
	}

	pb := mustBuildSimpleAutoplanPlaybook(t, "pb-pm-vault")
	if !autoplan.PlaybookNeedsVault(pb, meta, nonePriv, nonePriv, false, noneRef, ports.PrivilegePromptUnset) ||
		!autoplan.PlaybookNeedsVault(pb, meta, nonePriv, nonePriv, false, noneRef, ports.PrivilegePromptDeny) ||
		autoplan.PlaybookNeedsVault(pb, meta, nonePriv, nonePriv, false, noneRef, ports.PrivilegePromptForce) ||
		autoplan.PlaybookNeedsVault(pb, meta, nonePriv, nonePriv, true, noneRef, ports.PrivilegePromptUnset) {
		t.Fatalf("PlaybookNeedsVault 优先序不符")
	}
}

func TestPrivilegePromptModeBindingParams(t *testing.T) {
	connPlan := mustBuildAutoplanTestPlan(t)
	nid, _ := inventory.ParseNodeID("n-bind")
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	meta := []autoplan.TargetMeta{{NodeID: nid, Plan: connPlan, Privilege: algebraic.Some(sudoPol)}}
	pb := mustBuildSimpleAutoplanPlaybook(t, "pb-pm-bind")
	cmdDigest := security.DigestFromSHA256(sha256.Sum256([]byte("id")))

	modes := []ports.PrivilegePromptMode{
		ports.PrivilegePromptUnset,
		ports.PrivilegePromptOnDemand,
		ports.PrivilegePromptForce,
		ports.PrivilegePromptDeny,
	}
	for _, mode := range modes {
		bBind, err := autoplan.BuildBatchBinding(autoplan.BatchBindingInput{
			Targets: meta, Concurrency: 1, CommandDigest: cmdDigest, PromptMode: mode,
		}, nil)
		if err != nil {
			t.Fatalf("BuildBatchBinding(%v): %v", mode, err)
		}
		pBind, err := autoplan.BuildPlaybookBinding(autoplan.PlaybookBindingInput{
			Playbook: pb, Targets: meta, VarsDigest: cmdDigest, HasPrivilege: true, Concurrency: 1, PromptMode: mode,
		}, nil)
		if err != nil {
			t.Fatalf("BuildPlaybookBinding(%v): %v", mode, err)
		}
		assertBindingPromptModeParam(t, "batch", mode, bBind.Parameters())
		assertBindingPromptModeParam(t, "playbook", mode, pBind.Parameters())
	}
}

func assertBindingPromptModeParam(t *testing.T, label string, mode ports.PrivilegePromptMode, params map[string]string) {
	t.Helper()
	if got := params["privilege_prompt_mode"]; got != mode.BindingString() {
		t.Fatalf("%s(%v): privilege_prompt_mode=%q want=%q", label, mode, got, mode.BindingString())
	}
	if _, legacy := params["prompt_privilege_password"]; legacy {
		t.Fatalf("%s(%v): 不得保留旧键 prompt_privilege_password", label, mode)
	}
}

func mustBuildSimpleAutoplanPlaybook(t *testing.T, id string) playbook.Playbook {
	t.Helper()
	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	sid, _ := playbook.ParseStepID("s1")
	st, _ := playbook.NewStep(playbook.StepSpec{ID: sid, Name: "s1", Action: sh})
	pbID, _ := playbook.ParsePlaybookID(id)
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: id, OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	return pb
}

func TestClassifyBatchForcedTarget(t *testing.T) {
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	sudoNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	reqRef, _ := secret.ParseRef("vault/req-pw")
	noneRef := algebraic.None[secret.Ref]()
	nonePriv := algebraic.None[inventory.PrivilegePolicy]()

	for _, tc := range []struct {
		name   string
		node   inventory.PrivilegePolicy
		kind   autoplan.ForcedBatchTargetKind
		group  privpass.PromptGroup
		method ports.PrivilegeMethod
	}{
		{"sudo", sudoPol, autoplan.ForcedBatchTargetConcrete, privpass.PromptGroupUser, ports.PrivilegeMethodSudo},
		{"doas", doasPol, autoplan.ForcedBatchTargetConcrete, privpass.PromptGroupUser, ports.PrivilegeMethodDoas},
		{"su", suPol, autoplan.ForcedBatchTargetConcrete, privpass.PromptGroupTarget, ports.PrivilegeMethodSu},
		{"auto", autoPol, autoplan.ForcedBatchTargetAuto, privpass.PromptGroupUnknown, ports.PrivilegeMethodInvalid},
	} {
		got := autoplan.ClassifyBatchForcedTarget(nonePriv, algebraic.Some(tc.node), noneRef, ports.PrivilegePromptForce)
		if got.Kind != tc.kind || got.Group != tc.group || got.Method != tc.method {
			t.Fatalf("%s 分类不符: got=%+v", tc.name, got)
		}
	}
	for _, tc := range []struct {
		name      string
		cli, node algebraic.Option[inventory.PrivilegePolicy]
		ref       algebraic.Option[secret.Ref]
		mode      ports.PrivilegePromptMode
	}{
		{"plain", nonePriv, nonePriv, noneRef, ports.PrivilegePromptForce},
		{"node_ni", nonePriv, algebraic.Some(sudoNI), noneRef, ports.PrivilegePromptForce},
		{"cli_none_override", algebraic.Some(nonePol), algebraic.Some(sudoPol), noneRef, ports.PrivilegePromptForce},
		{"has_req_ref", nonePriv, algebraic.Some(sudoPol), algebraic.Some(reqRef), ports.PrivilegePromptForce},
		{"on_demand", nonePriv, algebraic.Some(sudoPol), noneRef, ports.PrivilegePromptOnDemand},
		{"deny", nonePriv, algebraic.Some(sudoPol), noneRef, ports.PrivilegePromptDeny},
	} {
		if got := autoplan.ClassifyBatchForcedTarget(tc.cli, tc.node, tc.ref, tc.mode); got.Kind != autoplan.ForcedBatchTargetNone {
			t.Fatalf("%s 期望 ForcedBatchTargetNone，实际=%+v", tc.name, got)
		}
	}
}

func TestBatchForcedPromptEligibilityAndGrouping(t *testing.T) {
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	sudoNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	noneRef := algebraic.None[secret.Ref]()
	nonePriv := algebraic.None[inventory.PrivilegePolicy]()

	connPlan := mustBuildAutoplanTestPlan(t)
	n1, _ := inventory.ParseNodeID("n1")
	n2, _ := inventory.ParseNodeID("n2")
	niOnly := []autoplan.TargetMeta{
		{NodeID: n1, Plan: connPlan, Privilege: algebraic.Some(sudoNI)},
		{NodeID: n2, Plan: connPlan},
	}
	mixed := []autoplan.TargetMeta{
		{NodeID: n1, Plan: connPlan, Privilege: algebraic.Some(sudoNI)},
		{NodeID: n2, Plan: connPlan, Privilege: algebraic.Some(suPol)},
	}
	if autoplan.BatchNeedsForcedPrompt(niOnly, nonePriv, noneRef, ports.PrivilegePromptForce) {
		t.Fatalf("全 NonInteractive/非提权批次不应需要强制交互提示")
	}
	if !autoplan.BatchNeedsForcedPrompt(mixed, nonePriv, noneRef, ports.PrivilegePromptForce) {
		t.Fatalf("含活跃交互提权节点时应需要强制交互提示")
	}
	if autoplan.BatchNeedsForcedPrompt(mixed, algebraic.Some(nonePol), noneRef, ports.PrivilegePromptForce) {
		t.Fatalf("CLI PrivilegePolicyNone 覆写后不应需要强制交互提示")
	}

	type item struct {
		id int
		g  privpass.PromptGroup
	}
	parts := autoplan.PartitionByPromptGroup([]item{
		{1, privpass.PromptGroupTarget},
		{2, privpass.PromptGroupUser},
		{3, privpass.PromptGroupTarget},
		{4, privpass.PromptGroupUser},
		{5, privpass.PromptGroupUnknown},
	}, func(it item) privpass.PromptGroup { return it.g })
	if len(parts[0]) != 2 || parts[0][0].id != 2 || parts[0][1].id != 4 ||
		len(parts[1]) != 2 || parts[1][0].id != 1 || parts[1][1].id != 3 ||
		len(parts[2]) != 1 || parts[2][0].id != 5 {
		t.Fatalf("PartitionByPromptGroup 分组顺序不符: %+v", parts)
	}
	if !autoplan.ShouldCancelAfterPromptErr(false, ports.ErrInteractionCanceled) ||
		!autoplan.ShouldCancelAfterPromptErr(false, ports.ErrInteractionUnavailable) ||
		!autoplan.ShouldCancelAfterPromptErr(true, ports.ErrClosed) ||
		autoplan.ShouldCancelAfterPromptErr(false, ports.ErrClosed) {
		t.Fatalf("ShouldCancelAfterPromptErr 判定不符")
	}
}

func TestPlaybookNeedsForcedPrompt(t *testing.T) {
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	sudoNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	nonePriv := algebraic.None[inventory.PrivilegePolicy]()
	noneRef := algebraic.None[secret.Ref]()
	reqRef, _ := secret.ParseRef("vault/pb-req")
	connPlan := mustBuildAutoplanTestPlan(t)
	dbTag, _ := inventory.ParseTag("db")
	webTag, _ := inventory.ParseTag("web")
	nWeb, _ := inventory.ParseNodeID("web-1")
	nDB, _ := inventory.ParseNodeID("db-1")

	shDB, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id", Privilege: algebraic.Some(sudoPol)})
	sidDB, _ := playbook.ParseStepID("s-db")
	stDB, _ := playbook.NewStep(playbook.StepSpec{ID: sidDB, Name: "db", WhenTags: []inventory.Tag{dbTag}, Action: shDB})
	shNI, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id", Privilege: algebraic.Some(sudoNI)})
	sidNI, _ := playbook.ParseStepID("s-ni")
	stNI, _ := playbook.NewStep(playbook.StepSpec{ID: sidNI, Name: "ni", WhenTags: []inventory.Tag{webTag}, Action: shNI})
	pbID, _ := playbook.ParsePlaybookID("pb-force-check")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-force-check", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(stDB, stNI),
	})

	webOnly := []autoplan.TargetMeta{{NodeID: nWeb, Plan: connPlan, Tags: []inventory.Tag{webTag}}}
	withDB := []autoplan.TargetMeta{{NodeID: nWeb, Plan: connPlan, Tags: []inventory.Tag{webTag}}, {NodeID: nDB, Plan: connPlan, Tags: []inventory.Tag{dbTag}}}
	if autoplan.PlaybookNeedsForcedPrompt(pb, webOnly, nonePriv, nonePriv, false, noneRef, ports.PrivilegePromptForce) {
		t.Fatalf("仅命中 NonInteractive 步骤时不应要求强制交互提示")
	}
	if !autoplan.PlaybookNeedsForcedPrompt(pb, withDB, nonePriv, nonePriv, false, noneRef, ports.PrivilegePromptForce) {
		t.Fatalf("命中交互提权步骤时应要求强制交互提示")
	}
	if autoplan.PlaybookNeedsForcedPrompt(pb, withDB, nonePriv, nonePriv, true, noneRef, ports.PrivilegePromptForce) {
		t.Fatalf("forceNI=true 时所有步骤叠加 NonInteractive 不应要求强制交互提示")
	}
	if autoplan.PlaybookNeedsForcedPrompt(pb, withDB, nonePriv, nonePriv, false, algebraic.Some(reqRef), ports.PrivilegePromptForce) {
		t.Fatalf("存在请求级 PasswordRef 时不应要求强制交互提示")
	}
	if autoplan.PlaybookNeedsForcedPrompt(pb, withDB, nonePriv, nonePriv, false, noneRef, ports.PrivilegePromptOnDemand) {
		t.Fatalf("非 Force 模式不应要求强制交互提示")
	}
}

func TestBuildPlaybookBinding_ScopedSourceModeThreeStates(t *testing.T) {
	connPlan := mustBuildAutoplanTestPlan(t)
	nid, _ := inventory.ParseNodeID("n1")
	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	sid, _ := playbook.ParseStepID("s1")
	st, _ := playbook.NewStep(playbook.StepSpec{ID: sid, Name: "s1", Action: sh})
	pbID, _ := playbook.ParsePlaybookID("pb-source-mode")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-source-mode", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	rootDir, err := pathalg.ParseLocalDir("/sandbox/transfer")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	varsDig := autoplan.DigestStringMap(autoplan.VarsDigestDomainTag, nil)
	targets := []autoplan.TargetMeta{{NodeID: nid, Plan: connPlan}}
	cases := []struct {
		name     string
		hasOpFS  bool
		root     algebraic.Option[pathalg.LocalDir]
		wantMode string
		wantRoot string
	}{
		{"none_when_no_opfs_and_no_root", false, algebraic.None[pathalg.LocalDir](), "none", ""},
		{"operator_when_opfs_only", true, algebraic.None[pathalg.LocalDir](), "operator", ""},
		{"scoped_without_opfs", false, algebraic.Some(rootDir), "scoped", rootDir.String()},
		{"scoped_overrides_opfs", true, algebraic.Some(rootDir), "scoped", rootDir.String()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, bErr := autoplan.BuildPlaybookBinding(autoplan.PlaybookBindingInput{
				Playbook: pb, Targets: targets, VarsDigest: varsDig, Concurrency: 1,
				HasOperatorReadFS: tc.hasOpFS, ScopedSourceRoot: tc.root,
			}, nil)
			if bErr != nil {
				t.Fatalf("BuildPlaybookBinding: %v", bErr)
			}
			params := b.Parameters()
			if params["scoped_source_mode"] != tc.wantMode {
				t.Fatalf("scoped_source_mode=%q, want %q", params["scoped_source_mode"], tc.wantMode)
			}
			if params["scoped_source_root"] != tc.wantRoot {
				t.Fatalf("scoped_source_root=%q, want %q", params["scoped_source_root"], tc.wantRoot)
			}
		})
	}
}
