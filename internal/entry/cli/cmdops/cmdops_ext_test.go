package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
)

type opsStub struct {
	lastPlaybookReq engine.PlaybookRequest
	runPlaybookErr  error
}

var _ clikit.OperationStreamClient = (*opsStub)(nil)

func (s *opsStub) NewOperationStream(_ context.Context, _ int) (*events.OperationStream, error) {
	return nil, nil
}
func (s *opsStub) RunPlaybook(_ context.Context, req engine.PlaybookRequest) (res engine.PlaybookRunResult, err error) {
	s.lastPlaybookReq = req
	return res, s.runPlaybookErr
}
func (s *opsStub) ListNodes(_ context.Context, _ engine.InventoryQueryRequest) (out []inventory.Node, rev engine.Revision, err error) {
	return out, rev, nil
}
func (s *opsStub) InventoryDoctor(_ context.Context, _ engine.InventoryDoctorRequest) (engine.InventoryDoctorRep, error) {
	return engine.InventoryDoctorRep{Healthy: true}, nil
}
func (s *opsStub) VaultDoctor(_ context.Context, _ engine.VaultDoctorRequest) (engine.CredentialDoctorRep, error) {
	return engine.CredentialDoctorRep{Healthy: true}, nil
}
func (s *opsStub) DoctorFix(_ context.Context, _ engine.DoctorFixRequest) (rep engine.DoctorFixReport, err error) {
	return rep, nil
}
func (s *opsStub) ReconcileCrashedAudits(_ context.Context) (rep engine.ReconcileReport, err error) {
	return rep, nil
}

func opsHandle(stub any) clikit.EngineHandle {
	var h clikit.EngineHandle
	clikit.BindAll(&h, stub)
	return h
}

func newOpsRuntime(stub *opsStub, stdin string) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(stdin),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return opsHandle(stub), nil
		},
	}
	return rt, &stdout, &stderr
}

func TestDecodePlaybookDocument_YAMLTimestampAndSafety(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlDoc := `version: 2
id: release-check
name: Release 2026-11-27
on_error: fail_fast
vars:
  release_date: 2026-11-27
target:
  all: true
steps:
  - id: s1
    name: 2026-11-27
    action:
      kind: shell
      command: echo ok
`
	pb, err := cmdops.DecodePlaybookDocument([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("DecodePlaybookDocument(YAML timestamp) 失败: %v", err)
	}
	firstStep, ok := pb.Steps().Head()
	if !ok || firstStep.Name() != "2026-11-27" {
		t.Fatalf("YAML !!timestamp 必须保留原始值 2026-11-27，实际=%q ok=%v", firstStep.Name(), ok)
	}

	for _, bad := range []string{
		"",
		`[{"version":2}]`,
		"a: &x 1\nb: *x\n",
		"version: 2\nversion: 2\n",
	} {
		if _, err := cmdops.DecodePlaybookDocument([]byte(bad)); err == nil {
			t.Fatalf("非法文档 %q 应解码失败", bad)
		}
	}
}

func TestRunPlaybook_NonPOSIXProfileAndJSONErrors(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlDoc := "version: 2\nid: pb1\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: Get-Date\n"
	stub := &opsStub{runPlaybookErr: engine.ErrEngineHalted}
	rt, out, _ := newOpsRuntime(stub, yamlDoc)
	code := cmdops.RunPlaybook(context.Background(), rt, []string{"run", "--stdin", "--dialect", "powershell", "--json"})
	if code != clikit.ExitGeneral {
		t.Fatalf("RunPlaybook 返回错误时必须返回 ExitGeneral，实际=%d", code)
	}
	if lp, ok := stub.lastPlaybookReq.DefaultProfile.Get(); !ok || lp.Dialect() != execution.DialectPowerShell {
		t.Fatalf("--dialect powershell 未构造 DefaultProfile: ok=%v lp=%v", ok, lp)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(out.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "engine_halted" {
		t.Fatalf("RunPlaybook 失败 JSON 信封异常: err=%v env=%+v", err, env)
	}
}

func TestRunAuditDoctorTUIAndMCP_StrictValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	rtAud, _, _ := newOpsRuntime(&opsStub{}, "")
	rtAud.Hooks.ReadAuditLog = func(_ context.Context, _ clikit.AuditQueryRequest) (clikit.AuditQueryResult, error) {
		return clikit.AuditQueryResult{}, nil
	}
	if code := cmdops.RunAudit(context.Background(), rtAud, []string{"list", "--phase", "finalized", "--outcome", "outcome_unknown", "--json"}); code != 0 {
		t.Fatalf("合法 audit 过滤参数不应失败: code=%d", code)
	}
	for _, bad := range [][]string{
		{"list", "--phase", "post", "--json"},
		{"list", "--outcome", "bogus", "--json"},
		{"list", "limit", "5", "--json"},
		{"reconcile", "extra", "--json"},
		{"unknown", "--json"},
	} {
		rtBad, outBad, _ := newOpsRuntime(&opsStub{}, "")
		if code := cmdops.RunAudit(context.Background(), rtBad, bad); code != clikit.ExitUsage {
			t.Fatalf("非法 audit %v 应返回 ExitUsage，实际=%d", bad, code)
		}
		assertOpsUsageJSON(t, outBad.Bytes(), bad)
	}

	var gotTUI clikit.TUIStartRequest
	var gotMCP clikit.MCPStartRequest
	rtSub, _, errSub := newOpsRuntime(&opsStub{}, "")
	rtSub.Hooks.RunTUI = func(_ context.Context, req clikit.TUIStartRequest) error { gotTUI = req; return nil }
	rtSub.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { gotMCP = req; return nil }
	if code := cmdops.RunTUI(context.Background(), rtSub, []string{"--policy", "strict_operator", "--node", "web-1"}); code != 0 ||
		gotTUI.InitOptions.PolicyProfile != engine.PolicyProfileStrictOperator || gotTUI.InitialNode != "web-1" {
		t.Fatalf("tui --policy/--node 失败: code=%d got=%+v stderr=%q", code, gotTUI, errSub.String())
	}
	if code := cmdops.RunMCP(context.Background(), rtSub, []string{"serve", "--policy", "strict_agent", "--transport", "stdio"}); code != 0 ||
		gotMCP.InitOptions.PolicyProfile != engine.PolicyProfileStrictAgent {
		t.Fatalf("mcp --policy/--transport 失败: code=%d got=%+v stderr=%q", code, gotMCP, errSub.String())
	}
	if code := cmdops.RunTUI(context.Background(), rtSub, []string{"-F", "/tmp/tui.cfg", "--node", "web-1"}); code != clikit.ExitUsage {
		t.Fatalf("tui -F 必须返回 ExitUsage，实际=%d", code)
	}
	if code := cmdops.RunMCP(context.Background(), rtSub, []string{"serve", "-F", "/tmp/mcp.cfg"}); code != clikit.ExitUsage {
		t.Fatalf("mcp -F 必须返回 ExitUsage，实际=%d", code)
	}

	for _, fn := range []struct {
		name string
		run  func(*clikit.Runtime) int
	}{
		{"tui_json", func(rt *clikit.Runtime) int { return cmdops.RunTUI(context.Background(), rt, []string{"--json"}) }},
		{"tui_bare", func(rt *clikit.Runtime) int {
			return cmdops.RunTUI(context.Background(), rt, []string{"node", "web", "--json"})
		}},
		{"mcp_bare", func(rt *clikit.Runtime) int {
			return cmdops.RunMCP(context.Background(), rt, []string{"transport", "http", "--json"})
		}},
		{"mcp_short", func(rt *clikit.Runtime) int { return cmdops.RunMCP(context.Background(), rt, []string{"-x", "--json"}) }},
		{"doctor_bare", func(rt *clikit.Runtime) int {
			return cmdops.RunDoctor(context.Background(), rt, []string{"scope", "vault", "--json"})
		}},
	} {
		rtBad, outBad, _ := newOpsRuntime(&opsStub{}, "")
		if code := fn.run(rtBad); code != clikit.ExitUsage {
			t.Fatalf("%s 应返回 ExitUsage，实际=%d", fn.name, code)
		}
		assertOpsUsageJSON(t, outBad.Bytes(), []string{fn.name})
	}
}

func assertOpsUsageJSON(t *testing.T, raw []byte, args []string) {
	t.Helper()
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(raw, &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
		t.Fatalf("命令 %v 应输出合法 JSON usage_error 信封: err=%v env=%+v raw=%q", args, err, env, string(raw))
	}
}

func TestRunPlaybook_RejectsEmptyOrCommaOnlyTargets(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlDoc := "version: 2\nid: pb1\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: echo hi\n"
	for _, flagArgs := range [][]string{
		{"run", "--stdin", "--target", ""},
		{"run", "--stdin", "--target", "   "},
		{"run", "--stdin", "--targets", ","},
		{"run", "--stdin", "--targets", " , , "},
		{"run", "--stdin", "--targets", "web1,,web2"},
		{"run", "--stdin", "--target", ",web1"},
		{"run", "--stdin", "--target", "web1,"},
	} {
		stub := &opsStub{}
		rt, _, _ := newOpsRuntime(stub, yamlDoc)
		if code := cmdops.RunPlaybook(context.Background(), rt, flagArgs); code != clikit.ExitUsage {
			t.Fatalf("playbook %v 应返回 ExitUsage（不得回退至 all:true），实际=%d", flagArgs, code)
		}
		if stub.lastPlaybookReq.Playbook.IsValid() {
			t.Fatalf("playbook %v 解析失败时严禁调用 RunPlaybook", flagArgs)
		}
	}
}

func TestRunPlaybook_InvalidResultExitCodeMapping(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlDoc := "version: 2\nid: pb-err\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: echo hi\n"

	stubNoTargets := &opsStub{runPlaybookErr: domi18n.WrapSentinel(engine.ErrInvalidRequest, engine.ErrNoTargets)}
	rtUsage, outUsage, _ := newOpsRuntime(stubNoTargets, yamlDoc)
	code := cmdops.RunPlaybook(context.Background(), rtUsage, []string{"run", "--stdin", "--json"})
	if code != clikit.ExitUsage {
		t.Fatalf("Playbook ErrNoTargets 期望 ExitUsage(2)，实际=%d out=%q", code, outUsage.String())
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outUsage.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "no_targets" {
		t.Fatalf("Playbook ErrNoTargets JSON 信封失配: err=%v env=%+v raw=%q", err, env, outUsage.String())
	}

	stubGen := &opsStub{runPlaybookErr: engine.ErrDialFailed}
	rtGen, outGen, _ := newOpsRuntime(stubGen, yamlDoc)
	if code := cmdops.RunPlaybook(context.Background(), rtGen, []string{"run", "--stdin", "--json"}); code != clikit.ExitGeneral {
		t.Fatalf("Playbook 通用运行错误期望 ExitGeneral(1)，实际=%d out=%q", code, outGen.String())
	}
}
