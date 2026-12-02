package automation_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

func assertAuditAndErrNoCanaries(t *testing.T, label string, err error, entries []ports.AuditEntry, canaries []string) {
	t.Helper()
	if err != nil {
		for _, c := range canaries {
			if strings.Contains(err.Error(), c) {
				t.Fatalf("%s error leaked command canary %q: %q", label, c, err.Error())
			}
		}
	}
	for _, entry := range entries {
		raw, mErr := jsonv2.Marshal(entry)
		mustOK(t, mErr, "Marshal(AuditEntry)")
		for _, c := range canaries {
			if strings.Contains(string(raw), c) || strings.Contains(entry.Reason(), c) || strings.Contains(entry.ErrorCode(), c) {
				t.Fatalf("%s audit entry leaked command canary %q: %s", label, c, raw)
			}
		}
	}
}

func assertDeniedBlockedCmd(t *testing.T, label string, err error, opensBefore, opensAfter int64, entries []ports.AuditEntry, canaries []string) {
	t.Helper()
	if !errors.Is(err, gate.ErrAuthorizationDenied) || errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("%s expected ErrAuthorizationDenied (not approval), got %v", label, err)
	}
	if opensAfter != opensBefore {
		t.Fatalf("%s must not open any session when blocked: before=%d after=%d", label, opensBefore, opensAfter)
	}
	assertAuditAndErrNoCanaries(t, label, err, entries, canaries)
}

func TestCommandTextsBlockedPatternsBatchAndPlaybookZeroAuditLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	canaries := []string{
		"CANARY_BATCH_CMD_11", "CANARY_BATCH_ARGV_22", "CANARY_PB_SHELL_33",
		"CANARY_PB_SCRIPT_44", "CANARY_PB_ENS_CHK_55", "CANARY_PB_ENS_ACT_66",
	}
	for _, prof := range []gate.PolicyProfileKind{gate.PolicyProfileDirectOperator, gate.PolicyProfileStrictAgent} {
		verifyBlockedCommandVectorsForProfile(t, prof, canaries)
	}
}

func verifyBlockedCommandVectorsForProfile(t *testing.T, prof gate.PolicyProfileKind, canaries []string) {
	t.Helper()
	rig := newAutoRig(t, autoRigOpts{
		profile:         prof,
		fallback:        gate.NoElicitFallbackChallenge,
		blockedPatterns: []string{"*.sh", "curl*", "*rm -rf*"},
	})
	defer rig.close()
	node := makeTargetNode(t, "blk-1", "10.9.0.1:22")
	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	mustOK(t, err, "POSIXLaunchProfile")

	// 1. BatchExec 命令字符串命中 curl*。
	before := rig.dialer.openCount.Load()
	_, err = rig.svc.BatchExec(context.Background(), automation.BatchExecRequest{
		Targets: []automation.TargetNode{node}, Command: makeCmdPlan(t, "curl https://evil.invalid/"+canaries[0]), Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, prof.String()+"/batch_cmd", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), canaries)

	// 2. BatchExec Argv 规范串命中 *.sh。
	argvCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Argv: []string{"/tmp/deploy-" + canaries[1] + ".sh"},
	})
	mustOK(t, err, "NewCommandPlan argv")
	_, err = rig.svc.BatchExec(context.Background(), automation.BatchExecRequest{
		Targets: []automation.TargetNode{node}, Command: argvCmd, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, prof.String()+"/batch_argv", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), canaries)

	// 3. Playbook StepShell 多行命令命中 curl*。
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo prep\ncurl https://evil.invalid/" + canaries[2]})
	pbShell := mustPlaybookFromSteps(t, "pb-blk-sh", playbook.OnErrorFailFast, nil, mustStep(t, "s1", shAct))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbShell, Targets: []automation.TargetNode{node}, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, prof.String()+"/pb_shell", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), canaries)

	// 4. Playbook StepScript 读取到的脚本文本命中 *rm -rf*。
	scPath, _ := pathalg.ParseLocalSourcePath("/ops/blocked.script")
	mustOK(t, rig.opReadFS.PutFile(scPath, []byte("#!/bin/sh\necho hi\nrm -rf /tmp/"+canaries[3]+"\n")), "PutFile script")
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{Source: scPath, SymlinkPolicy: pathalg.SymlinkReject})
	mustOK(t, err, "NewStepScript")
	pbScript := mustPlaybookFromSteps(t, "pb-blk-sc", playbook.OnErrorFailFast, nil, mustStep(t, "s1", scAct))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbScript, Targets: []automation.TargetNode{node}, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, prof.String()+"/pb_script", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), canaries)

	// 5. Playbook StepEnsure Check 与 Action 命中黑名单。
	badChk, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "curl https://chk.invalid/" + canaries[4]})
	okAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	ensBadChk, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: badChk, Action: okAct})
	pbEnsChk := mustPlaybookFromSteps(t, "pb-blk-echk", playbook.OnErrorFailFast, nil, mustStep(t, "e1", ensBadChk))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbEnsChk, Targets: []automation.TargetNode{node}, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, prof.String()+"/pb_ens_chk", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), canaries)

	badAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "/opt/apply-" + canaries[5] + ".sh"})
	ensBadAct, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: okAct, Action: badAct})
	pbEnsAct := mustPlaybookFromSteps(t, "pb-blk-eact", playbook.OnErrorFailFast, nil, mustStep(t, "e1", ensBadAct))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbEnsAct, Targets: []automation.TargetNode{node}, Risk: algebraic.Some(security.RiskSafe),
	})
	assertDeniedBlockedCmd(t, prof.String()+"/pb_ens_act", err, before, rig.dialer.openCount.Load(), rig.auditClust.Entries(), canaries)

	// 6. 良性命令（如 "cur -v" 不匹配 "curl*"）正常放行。
	rep, err := rig.svc.BatchExec(context.Background(), automation.BatchExecRequest{
		Targets: []automation.TargetNode{node}, Command: makeCmdPlan(t, "cur -v"), Risk: algebraic.Some(security.RiskSafe),
	})
	mustOK(t, err, prof.String()+"/benign_batch")
	if rep.SucceededCount() != 1 {
		t.Fatalf("expected benign command to succeed")
	}
}

func makePlaybookWithSettings(t *testing.T, id string, st algebraic.Option[playbook.PlaybookSettings], steps ...playbook.Step) playbook.Playbook {
	t.Helper()
	pbID, err := playbook.ParsePlaybookID(id)
	mustOK(t, err, "ParsePlaybookID")
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	mustOK(t, err, "NewTargetSelector")
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "PB " + id,
		OnError: playbook.OnErrorFailFast, Target: sel, Settings: st,
		Steps: algebraic.NewNonEmpty(steps[0], steps[1:]...),
	})
	mustOK(t, err, "NewPlaybook")
	return pb
}

func TestPlaybookSettingsAndSixLevelExecutionInheritance(t *testing.T) {
	defer goleak.VerifyNone(t)
	pCLI, _ := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	pStep, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	pSet, _ := execution.POSIXLaunchProfile(execution.InterpreterZsh, execution.LoginModeInherit)
	pNode, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})
	pGlobal, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})

	// 1. 验证 Global 级别 + BatchExec 继承（Node > Global > server）。
	rig := newAutoRig(t, autoRigOpts{defaultExecution: algebraic.Some(pGlobal)})
	defer rig.close()
	var seenInterps []execution.Interpreter
	var seenMu sync.Mutex
	var seenDeadline time.Time
	rig.dialer.onCmd = func(ctx context.Context, _ string, cmd execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		seenMu.Lock()
		seenInterps = append(seenInterps, cmd.Profile().Interpreter())
		if dl, ok := ctx.Deadline(); ok {
			seenDeadline = dl
		}
		seenMu.Unlock()
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	plainNode := makeTargetNode(t, "plain-1", "10.10.0.1:22")
	nodeWithExec, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: plainNode.NodeID(), Plan: plainNode.Plan(), DefaultProfile: algebraic.Some(pNode),
	})
	mustOK(t, err, "NewTargetNode exec")

	// BatchExec：plainNode 继承 Global(fish)，nodeWithExec 继承 Node(csh)。
	_, err = rig.svc.BatchExec(context.Background(), automation.BatchExecRequest{Targets: []automation.TargetNode{plainNode}, Command: makeCmdPlan(t, "echo g")})
	mustOK(t, err, "BatchExec global")
	_, err = rig.svc.BatchExec(context.Background(), automation.BatchExecRequest{Targets: []automation.TargetNode{nodeWithExec}, Command: makeCmdPlan(t, "echo n")})
	mustOK(t, err, "BatchExec node")

	// Playbook 6 级继承逐层覆写验证（Global -> Node -> settings -> step -> CLI）。
	shPlain, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo plain"})
	shStep, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo step", Profile: algebraic.Some(pStep)})
	pbNoSet := makePlaybookWithSettings(t, "pb-noset", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "s1", shPlain))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pbNoSet, Targets: []automation.TargetNode{plainNode}})
	mustOK(t, err, "PB global")
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pbNoSet, Targets: []automation.TargetNode{nodeWithExec}})
	mustOK(t, err, "PB node")

	pbSettings, err := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{
		Concurrency: algebraic.Some[uint32](1),
		Timeout:     algebraic.Some(algebraic.FromStdDuration(2 * time.Minute)),
		Execution:   algebraic.Some(pSet),
	})
	mustOK(t, err, "NewPlaybookSettings")
	pbWithSet := makePlaybookWithSettings(t, "pb-set", algebraic.Some(pbSettings), mustStep(t, "s1", shPlain), mustStep(t, "s2", shStep))
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pbWithSet, Targets: []automation.TargetNode{nodeWithExec}})
	mustOK(t, err, "PB settings+step")
	if seenDeadline.IsZero() {
		t.Fatalf("expected Playbook settings.timeout applied to execution context")
	}

	// CLI 覆写胜过 step 与 settings，且 CLI Timeout 覆写 settings.timeout。
	prevDeadline := seenDeadline
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pbWithSet, Targets: []automation.TargetNode{nodeWithExec},
		DefaultProfile: algebraic.Some(pCLI),
		Timeout:        algebraic.Some(algebraic.FromStdDuration(10 * time.Second)),
	})
	mustOK(t, err, "PB CLI override")
	if !seenDeadline.Before(prevDeadline) {
		t.Fatalf("expected CLI timeout 10s tighter than settings timeout 2m")
	}

	wantInterps := []execution.Interpreter{
		execution.InterpreterFish, // BatchExec Global
		execution.InterpreterCsh,  // BatchExec Node
		execution.InterpreterFish, // Playbook Global
		execution.InterpreterCsh,  // Playbook Node
		execution.InterpreterZsh,  // Playbook settings
		execution.InterpreterBash, // Playbook step
		execution.InterpreterSH,   // Playbook CLI overrides plain
		execution.InterpreterSH,   // Playbook CLI overrides step
	}
	if len(seenInterps) != len(wantInterps) {
		t.Fatalf("interp count mismatch: got=%v want=%v", seenInterps, wantInterps)
	}
	for i := range wantInterps {
		if seenInterps[i] != wantInterps[i] {
			t.Fatalf("interp[%d] = %v, want %v (all=%v)", i, seenInterps[i], wantInterps[i], seenInterps)
		}
	}

	// 验证 settings.concurrency 生效：2 节点 + settings.concurrency=1 时峰值并发严格为 1。
	rig.dialer.peakSess.Store(0)
	nA, nB := makeTargetNode(t, "conc-1", "10.10.1.1:22"), makeTargetNode(t, "conc-2", "10.10.1.2:22")
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pbWithSet, Targets: []automation.TargetNode{nA, nB}})
	mustOK(t, err, "PB settings concurrency=1")
	if rig.dialer.peakSess.Load() != 1 {
		t.Fatalf("expected peak concurrency 1 from settings.concurrency, got %d", rig.dialer.peakSess.Load())
	}
}

type recordingEscalator struct {
	inner     *sim.SimPrivilegeEscalator
	mu        sync.Mutex
	calls     []ports.PrivilegeRequest
	callCount atomic.Int32
}

func (r *recordingEscalator) RunPrivileged(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	r.callCount.Add(1)
	r.mu.Lock()
	r.calls = append(r.calls, req)
	r.mu.Unlock()
	return r.inner.RunPrivileged(ctx, opener, req, password, streams)
}

func (r *recordingEscalator) snapshot() []ports.PrivilegeRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ports.PrivilegeRequest, len(r.calls))
	copy(out, r.calls)
	return out
}

func TestPlaybookPrivilegeInheritanceAutoProbeAndCopyNeverEscalates(t *testing.T) {
	defer goleak.VerifyNone(t)
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("s3cr3t-priv"))
	esc := &recordingEscalator{inner: simEsc}
	vault := sim.NewSimVault(sim.NewSeededRand(42))
	passRef, err := secret.NewRef("default", "priv-pass")
	mustOK(t, err, "secret.NewRef")
	mustOK(t, secret.WithBytes([]byte("s3cr3t-priv"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(context.Background(), passRef, box)
	}), "PutAndVerify")

	rig := newAutoRig(t, autoRigOpts{escalator: esc, vault: vault})
	defer rig.close()

	var autoProbes atomic.Int32
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
			autoProbes.Add(1)
			_, _ = io.WriteString(stdout, "XOPS_PRIV=doas\n")
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	copySrc, _ := pathalg.ParseLocalSourcePath("/ops/copy.txt")
	copyDst, _ := pathalg.ParseRemotePath("/srv/copy.txt")
	srvDir, _ := pathalg.ParseRemotePath("/srv")
	mustOK(t, rig.opReadFS.PutFile(copySrc, []byte("plain-copy")), "PutFile copy")
	mustOK(t, rig.dialer.rfsFor("priv-1", rig.clock).MkdirAll(context.Background(), srvDir, 0o755), "MkdirAll /srv")

	privAuto, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	mustOK(t, err, "privAuto")
	privSuPat, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(`(?i)custom-su-prompt:`),
	})
	mustOK(t, err, "privSuPat")
	privNone, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	mustOK(t, err, "privNone")

	baseNode := makeTargetNode(t, "priv-1", "10.11.0.1:22")
	privNode, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID: baseNode.NodeID(), Plan: baseNode.Plan(),
		Privilege: algebraic.Some(privAuto), PrivilegePasswordRef: algebraic.Some(passRef),
	})
	mustOK(t, err, "NewTargetNode priv")

	// Step 1: 继承节点 privAuto -> 探测解析为 doas；
	// Step 2: 再次继承节点 privAuto -> 命中同节点缓存，不重复探测；
	// Step 3: 步骤显式覆盖 su + PromptPattern -> 透传 PromptPattern；
	// Step 4: 步骤显式 none -> 不提权；
	// Step 5: StepCopy -> 绝不提权（纯 SFTP）。
	s1, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	s2, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "whoami"})
	s3, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "uname", Privilege: algebraic.Some(privSuPat)})
	s4, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo unpriv", Privilege: algebraic.Some(privNone)})
	s5, _ := playbook.NewStepCopy(playbook.StepCopySpec{Source: copySrc, Dest: copyDst, Overwrite: true, Atomic: true})
	pb := makePlaybookWithSettings(t, "pb-priv", algebraic.None[playbook.PlaybookSettings](),
		mustStep(t, "s1", s1), mustStep(t, "s2", s2), mustStep(t, "s3", s3), mustStep(t, "s4", s4), mustStep(t, "s5", s5),
	)

	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{privNode}})
	mustOK(t, err, "RunPlaybook priv")
	if res.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("expected Changed, got %v", res.Report().Status())
	}
	if autoProbes.Load() != 1 {
		t.Fatalf("expected auto privilege probe cached per node (1 probe), got %d", autoProbes.Load())
	}
	calls := esc.snapshot()
	if len(calls) != 3 {
		t.Fatalf("expected exactly 3 escalated calls (s1,s2,s3; not s4/copy), got %d", len(calls))
	}
	if calls[0].Method() != ports.PrivilegeMethodDoas || calls[1].Method() != ports.PrivilegeMethodDoas || calls[2].Method() != ports.PrivilegeMethodSu {
		t.Fatalf("unexpected resolved privilege methods: %v, %v, %v", calls[0].Method(), calls[1].Method(), calls[2].Method())
	}
	if pat, ok := simEsc.LastPromptPattern().Get(); !ok || pat != `(?i)custom-su-prompt:` {
		t.Fatalf("expected PromptPattern forwarded to Escalator, got (%q, %v)", pat, ok)
	}

	// 验证 StrictAgent 下提权 Playbook 即使传入 RiskSafe 仍强制抬升至 RiskDangerous 触发审批挑战；缺少 Escalator 时 Fail-Closed。
	strictRig := newAutoRig(t, autoRigOpts{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous,
		fallback: gate.NoElicitFallbackChallenge, escalator: esc, vault: vault,
	})
	defer strictRig.close()
	if _, err := strictRig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{privNode}, Risk: algebraic.Some(security.RiskSafe),
	}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("expected privileged playbook under StrictAgent to require approval, got %v", err)
	}

	noEscRig := newAutoRig(t, autoRigOpts{})
	defer noEscRig.close()
	if _, err := noEscRig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{privNode},
	}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported when Escalator missing, got %v", err)
	}

	verifyPlaybookScriptSettingsAndCLIPrivilege(t, rig, esc, privNode)
}

func verifyPlaybookScriptSettingsAndCLIPrivilege(t *testing.T, rig *autoRig, esc *recordingEscalator, node automation.TargetNode) {
	t.Helper()
	scPath, _ := pathalg.ParseLocalSourcePath("/ops/priv-script.sh")
	mustOK(t, rig.opReadFS.PutFile(scPath, []byte("#!/bin/sh\nid\n")), "PutFile priv script")
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{Source: scPath, SymlinkPolicy: pathalg.SymlinkReject})
	mustOK(t, err, "NewStepScript priv")

	privSudo, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	mustOK(t, err, "privSudo")
	privDoas, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	mustOK(t, err, "privDoas")
	pbSet, err := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{Privilege: algebraic.Some(privSudo)})
	mustOK(t, err, "NewPlaybookSettings priv")
	pb := makePlaybookWithSettings(t, "pb-script-priv", algebraic.Some(pbSet), mustStep(t, "sc", scAct))

	// Playbook settings.privilege(sudo) 胜过 Node(auto->doas)；CLI 覆写(doas) 胜过 settings(sudo)。
	before := len(esc.snapshot())
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{node}})
	mustOK(t, err, "RunPlaybook script settings priv")
	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{node}, Privilege: algebraic.Some(privDoas),
	})
	mustOK(t, err, "RunPlaybook script CLI priv")
	after := esc.snapshot()[before:]
	if len(after) != 2 || after[0].Method() != ports.PrivilegeMethodSudo || after[1].Method() != ports.PrivilegeMethodDoas ||
		after[0].Command().Kind() != execution.PlanKindScript {
		t.Fatalf("unexpected script settings/CLI privilege resolution: %+v", after)
	}
}

func TestPlaybookSafeRetriesOutcomeUnknownCtxCancelAndEnsureIdempotency(t *testing.T) {
	defer goleak.VerifyNone(t)
	testPlaybookDeterministicRetrySuccess(t)
	testPlaybookRetryOutcomeUnknownForbidden(t)
	testPlaybookRetryCtxCancelInterruptsBackoff(t)
	testPlaybookEnsureActionIdempotencyBoundary(t)
}

func testPlaybookDeterministicRetrySuccess(t *testing.T) {
	t.Helper()
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()
	node := makeTargetNode(t, "retry-ok", "10.12.0.1:22")
	var attempts atomic.Int32
	rig.dialer.onCmd = func(_ context.Context, _ string, _ execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		if attempts.Add(1) < 3 {
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "check-ready"})
	sid, _ := playbook.ParseStepID("s-retry")
	st, err := playbook.NewStep(playbook.StepSpec{
		ID: sid, Name: "retry", Action: shAct, Retries: 2,
		RetryDelay: algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
	})
	mustOK(t, err, "NewStep retry")
	pb := makePlaybookWithSettings(t, "pb-retry-ok", algebraic.None[playbook.PlaybookSettings](), st)

	var res automation.PlaybookRunResult
	var runErr error
	mustOK(t, conc.RunWait(context.Background(), func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			res, runErr = rig.svc.RunPlaybook(c, automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{node}})
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(c context.Context) error {
			for range 2 {
				if err := rig.clock.WaitPending(c, 1); err != nil {
					return err
				}
				rig.clock.Advance(5 * time.Second)
			}
			return nil
		})
	}), "RunWait virtual clock retry")
	mustOK(t, runErr, "RunPlaybook retry success")
	if attempts.Load() != 3 || res.Report().Status() != playbook.NodeStatusChanged || res.Duration().Std() != 10*time.Second {
		t.Fatalf("unexpected deterministic retry result: attempts=%d status=%v dur=%v", attempts.Load(), res.Report().Status(), res.Duration())
	}
}

func testPlaybookRetryOutcomeUnknownForbidden(t *testing.T) {
	t.Helper()
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()
	node := makeTargetNode(t, "retry-unk", "10.12.0.2:22")
	var attempts atomic.Int32
	rig.dialer.onCmd = func(_ context.Context, _ string, _ execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		attempts.Add(1)
		return nil, errors.New("tcp reset mid-exec")
	}
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "deploy"})
	sid, _ := playbook.ParseStepID("s-unk")
	st, err := playbook.NewStep(playbook.StepSpec{
		ID: sid, Name: "unk", Action: shAct, Retries: 3,
		RetryDelay: algebraic.Some(algebraic.FromStdDuration(2 * time.Second)),
	})
	mustOK(t, err, "NewStep unk")
	pb := makePlaybookWithSettings(t, "pb-retry-unk", algebraic.None[playbook.PlaybookSettings](), st)

	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{node}})
	if !errors.Is(err, automation.ErrUncertainOutcome) || attempts.Load() != 1 || !res.HasUnknownOutcome() {
		t.Fatalf("OutcomeUnknown must never retry: err=%v attempts=%d unk=%v", err, attempts.Load(), res.HasUnknownOutcome())
	}
	if rig.clock.PendingTimers() != 0 || !hasAuditOutcome(rig.auditClust.Entries(), ports.AuditOutcomeUnknown) {
		t.Fatalf("expected 0 pending timers and AuditOutcomeUnknown")
	}
}

func testPlaybookRetryCtxCancelInterruptsBackoff(t *testing.T) {
	t.Helper()
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()
	node := makeTargetNode(t, "retry-cancel", "10.12.0.3:22")
	var attempts atomic.Int32
	rig.dialer.onCmd = func(_ context.Context, _ string, _ execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		attempts.Add(1)
		return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	}
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "slow-retry"})
	sid, _ := playbook.ParseStepID("s-cancel")
	st, err := playbook.NewStep(playbook.StepSpec{
		ID: sid, Name: "cancel", Action: shAct, Retries: 3,
		RetryDelay: algebraic.Some(algebraic.FromStdDuration(time.Hour)),
	})
	mustOK(t, err, "NewStep cancel")
	pb := makePlaybookWithSettings(t, "pb-retry-cancel", algebraic.None[playbook.PlaybookSettings](), st)

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var runErr error
	mustOK(t, conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, runErr = rig.svc.RunPlaybook(runCtx, automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{node}})
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(c context.Context) error {
			if err := rig.clock.WaitPending(c, 1); err != nil {
				return err
			}
			cancel()
			return nil
		})
	}), "RunWait cancel backoff")
	if !errors.Is(runErr, automation.ErrPlaybookFailed) || attempts.Load() != 1 {
		t.Fatalf("ctx cancel must abort backoff after 1 attempt: err=%v attempts=%d", runErr, attempts.Load())
	}
}

func testPlaybookEnsureActionIdempotencyBoundary(t *testing.T) {
	t.Helper()
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()
	node := makeTargetNode(t, "ens-idem", "10.12.0.4:22")

	// Check 退出 1 -> Action 执行并退出 0 -> PostCheck 首次 NotStarted 重试后退出 1 -> Action 绝不重跑（applyCalls==1）。
	var checkCalls, applyCalls atomic.Int32
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, _, _ io.Writer) (execution.ExecutionOutcome, error) {
		if cmd.Command() == "chk" {
			n := checkCalls.Add(1)
			if n == 2 {
				out, _ := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "tmp", "transient")
				return out, errors.New("transient")
			}
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		}
		applyCalls.Add(1)
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	chk, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "chk"})
	app, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "app"})
	ens, err := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chk, Action: app, MaxRetries: 3})
	mustOK(t, err, "NewStepEnsure")
	// 领域构造层已禁止 StepEnsure 叠加外层 Step.Retries；仅允许内部 EnsureFSM 受控重试 Check/PostCheck。
	eid, _ := playbook.ParseStepID("e1")
	if _, rErr := playbook.NewStep(playbook.StepSpec{
		ID: eid, Name: "ensure-bad-retries", Action: ens, Retries: 3,
		RetryDelay: algebraic.Some(algebraic.FromStdDuration(time.Second)),
	}); rErr == nil {
		t.Fatalf("expected StepEnsure + Step.Retries to be rejected")
	}
	pb := makePlaybookWithSettings(t, "pb-ens-idem", algebraic.None[playbook.PlaybookSettings](), mustStep(t, "e1", ens))

	_, err = rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{node}})
	if !errors.Is(err, automation.ErrPlaybookFailed) || applyCalls.Load() != 1 || checkCalls.Load() != 3 || rig.clock.PendingTimers() != 0 {
		t.Fatalf("Ensure must never re-run Action once triggered: err=%v checks=%d applies=%d timers=%d", err, checkCalls.Load(), applyCalls.Load(), rig.clock.PendingTimers())
	}
}

func TestPlaybookInventoryNodePrivilegePropagation(t *testing.T) {
	defer goleak.VerifyNone(t)
	simEsc := sim.NewSimPrivilegeEscalator()
	esc := &recordingEscalator{inner: simEsc}
	rig := newAutoRig(t, autoRigOpts{withInventory: true, escalator: esc})
	defer rig.close()

	// 向资产存储写入携带 Node.Privilege(doas) 的托管节点，验证通过 TargetSelector 自动继承提权策略。
	hid, _ := inventory.ParseHostID("h-priv")
	ch, _ := netaddr.ParseCanonicalHost("10.13.0.1")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-priv")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	nid, _ := inventory.ParseNodeID("inv-priv-1")
	tag, _ := inventory.ParseTag("privileged")
	doasPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicyDoas, NonInteractive: true,
	})
	mustOK(t, err, "doasPol")
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Tags: []inventory.Tag{tag},
		Privilege: algebraic.Some(doasPol), Origin: inventory.NewOriginManaged(),
	})
	mustOK(t, err, "NewNode priv")
	snap, err := rig.store.Load(context.Background())
	mustOK(t, err, "store.Load")
	g := snap.Graph()
	nextG, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           append(g.Hosts(), host),
		Identities:      append(g.Identities(), ident),
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           append(g.Nodes(), node),
	})
	mustOK(t, err, "NewGraph")
	_, err = rig.store.CommitCAS(context.Background(), snap.Revision(), nextG)
	mustOK(t, err, "CommitCAS")

	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tag}})
	mustOK(t, err, "NewTargetSelector")
	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	pbID, _ := playbook.ParsePlaybookID("pb-inv-priv")
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "inv priv",
		OnError: playbook.OnErrorFailFast, Target: sel,
		Steps: algebraic.NewNonEmpty(mustStep(t, "s1", sh)),
	})
	mustOK(t, err, "NewPlaybook")

	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{Playbook: pb})
	mustOK(t, err, "RunPlaybook inventory privilege")
	if res.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("expected Changed, got %v", res.Report().Status())
	}
	calls := esc.snapshot()
	if len(calls) != 1 || calls[0].Method() != ports.PrivilegeMethodDoas || !calls[0].NonInteractive() {
		t.Fatalf("expected single doas non-interactive call from inventory node, got %+v", calls)
	}
}
