package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const minimalPlaybookYAML = "version: 2\nid: pb-arg\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: echo ok\n"

func newArgparserOpsRuntime(
	stub *opsStub,
	cat *i18n.Catalog,
	globalJSON bool,
	stdin string,
) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer, *int) {
	var stdout, stderr bytes.Buffer
	factoryCalls := 0
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(stdin),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(domi18n.LocaleEn),
		Global:          clikit.CommonFlags{JSON: globalJSON},
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			factoryCalls++
			return opsHandle(stub), nil
		},
	}
	return rt, &stdout, &stderr, &factoryCalls
}

func assertOpsEarlyUsageJSONMode(
	t *testing.T,
	cat *i18n.Catalog,
	globalJSON bool,
	args []string,
	wantJSON bool,
	run func(context.Context, *clikit.Runtime, []string) int,
) {
	t.Helper()
	rt, out, errBuf, calls := newArgparserOpsRuntime(&opsStub{}, cat, globalJSON, "")
	if code := run(context.Background(), rt, args); code != clikit.ExitUsage || *calls != 0 {
		t.Fatalf("args=%v 期望 ExitUsage 且 0 触盘: code=%d calls=%d out=%q err=%q", args, code, *calls, out.String(), errBuf.String())
	}
	if wantJSON {
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(out.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
			t.Fatalf("args=%v 期望 JSON usage_error: err=%v out=%q errBuf=%q", args, err, out.String(), errBuf.String())
		}
		return
	}
	if out.Len() != 0 || errBuf.Len() == 0 {
		t.Fatalf("args=%v 期望纯文本错误（stdout 空、stderr 非空）: out=%q err=%q", args, out.String(), errBuf.String())
	}
}

func assertOpsHelpCases(
	t *testing.T,
	cat *i18n.Catalog,
	run func(context.Context, *clikit.Runtime, []string) int,
	cases []struct {
		args   []string
		substr string
	},
) {
	t.Helper()
	for _, tc := range cases {
		rt, out, errBuf, calls := newArgparserOpsRuntime(&opsStub{}, cat, false, "")
		if code := run(context.Background(), rt, tc.args); code != clikit.ExitOK || *calls != 0 || !strings.Contains(out.String(), tc.substr) {
			t.Fatalf("args=%v 帮助收口异常: code=%d calls=%d out=%q err=%q", tc.args, code, *calls, out.String(), errBuf.String())
		}
	}
}

func TestRunPlaybook_CliflagOpenSSHLongAliasesDashAndBoundaries(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertPlaybookLongAliasesAndFirstWins(t, cat)
	assertPlaybookDashAndRejects(t, cat)
	assertPlaybookInputStateMatrix(t, cat)
	assertPlaybookEffectiveJSONAndHelp(t, cat)
}

func assertPlaybookLongAliasesAndFirstWins(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	stub := &opsStub{}
	rt, _, errBuf, _ := newArgparserOpsRuntime(stub, cat, false, minimalPlaybookYAML)
	args := []string{
		"run", "--stdin",
		"--port", "2222", "-p", "2200",
		"--user", "ops", "-l", "ignored",
		"--identity", "/keys/a", "--identity-file", "/keys/b",
		"--jump", "bastion1:2201", "--proxy-jump", "ignored",
		"--option", "BatchMode=yes",
		"--cipher", "aes256-gcm@openssh.com", "-c", "ignored",
		"--ipv4", "--ipv6",
	}
	if code := cmdops.RunPlaybook(context.Background(), rt, args); code == clikit.ExitUsage {
		t.Fatalf("playbook 8 项 OpenSSH 长别名解析失败: code=%d err=%q", code, errBuf.String())
	}
	layer := stub.lastPlaybookReq.CLIOptions
	if port, ok := layer.Port().Get(); !ok || port != 2222 {
		t.Fatalf("First-Wins --port 2222 失配: (%d,%v)", port, ok)
	}
	if user, ok := layer.User().Get(); !ok || user.String() != "ops" {
		t.Fatalf("First-Wins --user ops 失配: (%q,%v)", user, ok)
	}
	if keys := layer.IdentityFiles().RawItems(); !slices.Equal(keys, []string{"/keys/a", "/keys/b"}) {
		t.Fatalf("--identity/--identity-file 累加失配: %v", keys)
	}
	jump, ok := layer.Proxy().(*option.ProxyJumpChain)
	if !ok || !jump.IsValid() || len(jump.Hops().Slice()) != 1 || jump.Hops().Slice()[0].String() != "bastion1:2201" {
		t.Fatalf("First-Wins --jump/--proxy-jump 失配: %#v", layer.Proxy())
	}
	if ciphers := layer.Ciphers().Tokens(); !slices.Equal(ciphers, []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("First-Wins --cipher 失配: %v", ciphers)
	}
	if fam, ok := layer.AddressFamily().Get(); !ok || fam != option.AddressFamilyInet6 {
		t.Fatalf("--ipv4 后 --ipv6 应末次生效 inet6: (%v,%v)", fam, ok)
	}
	if bm, ok := layer.BatchMode().Get(); !ok || !bm {
		t.Fatalf("--option BatchMode=yes 未生效: (%v,%v)", bm, ok)
	}
}

func assertPlaybookDashAndRejects(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	var gotPath string
	rtDash, outDash, errDash, calls := newArgparserOpsRuntime(&opsStub{}, cat, false, "")
	rtDash.Hooks.ReadOperatorFile = func(_ context.Context, p pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, _ int64) ([]byte, error) {
		gotPath = p.String()
		return []byte(minimalPlaybookYAML), nil
	}
	if code := cmdops.RunPlaybook(context.Background(), rtDash, []string{"validate", "--", "-dash.yaml"}); code != clikit.ExitOK || *calls != 0 || gotPath != "-dash.yaml" {
		t.Fatalf("playbook validate -- -dash.yaml 失败: code=%d calls=%d path=%q out=%q err=%q", code, *calls, gotPath, outDash.String(), errDash.String())
	}
	for _, bad := range [][]string{
		{"run", "--stdin", "--sudo"},
		{"run", "--stdin", "--su"},
		{"run", "--stdin", "--sftp-server", "/bin/sftp"},
		{"run", "--stdin", "--ipv4=false"},
		{"run", "-4h", "--stdin"},
		{"validate", "--stdin", "extra.yaml"},
		{"validate", "a.yaml", "b.yaml"},
	} {
		assertOpsEarlyUsageJSONMode(t, cat, false, bad, false, cmdops.RunPlaybook)
	}
}

func assertPlaybookInputStateMatrix(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	for _, bad := range [][]string{
		{"validate", "--file", ""},
		{"validate", "--file", "   "},
		{"validate", "--file", "", "a.yaml"},
		{"validate", ""},
		{"validate", "   "},
		{"validate", "--", ""},
		{"validate", "", "a.yaml"},
		{"validate", "--", "", "a.yaml"},
		{"validate", "--file", "a.yaml", "--stdin=false", "b.yaml"},
	} {
		readCalls := 0
		rt, out, errBuf, engCalls := newArgparserOpsRuntime(&opsStub{}, cat, false, minimalPlaybookYAML)
		rt.Hooks.ReadOperatorFile = func(context.Context, pathalg.LocalSourcePath, pathalg.SymlinkPolicy, int64) ([]byte, error) {
			readCalls++
			return []byte(minimalPlaybookYAML), nil
		}
		if code := cmdops.RunPlaybook(context.Background(), rt, bad); code != clikit.ExitUsage || readCalls != 0 || *engCalls != 0 {
			t.Fatalf("playbook %v 期望 ExitUsage 且 0 触盘: code=%d readCalls=%d engCalls=%d out=%q err=%q",
				bad, code, readCalls, *engCalls, out.String(), errBuf.String())
		}
	}

	assertOpsHelpCases(t, cat, cmdops.RunPlaybook, []struct {
		args   []string
		substr string
	}{
		{[]string{"validate", "--file", "", "-h"}, "playbook"},
	})

	for _, tc := range []struct {
		args     []string
		wantPath string
	}{
		{[]string{"validate", "--stdin", "--stdin=false", "a.yaml"}, "a.yaml"},
		{[]string{"validate", "--file", "a.yaml", "--stdin=false"}, "a.yaml"},
		{[]string{"validate", "--stdin", "--stdin=false"}, ""},
		{[]string{"validate", "--file", "a.yaml", "--stdin"}, ""},
	} {
		var gotPath string
		readCalls := 0
		rt, out, errBuf, engCalls := newArgparserOpsRuntime(&opsStub{}, cat, false, minimalPlaybookYAML)
		rt.Hooks.ReadOperatorFile = func(_ context.Context, p pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, _ int64) ([]byte, error) {
			readCalls++
			gotPath = p.String()
			return []byte(minimalPlaybookYAML), nil
		}
		if code := cmdops.RunPlaybook(context.Background(), rt, tc.args); code != clikit.ExitOK || *engCalls != 0 {
			t.Fatalf("playbook %v 失败: code=%d engCalls=%d out=%q err=%q", tc.args, code, *engCalls, out.String(), errBuf.String())
		}
		if tc.wantPath == "" && readCalls != 0 {
			t.Fatalf("playbook %v 应走 Stdin 而非 ReadOperatorFile: readCalls=%d path=%q", tc.args, readCalls, gotPath)
		}
		if tc.wantPath != "" && (readCalls != 1 || gotPath != tc.wantPath) {
			t.Fatalf("playbook %v 期望读取文件 %q，实际 readCalls=%d path=%q", tc.args, tc.wantPath, readCalls, gotPath)
		}
	}
}

func assertPlaybookEffectiveJSONAndHelp(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"run", "--json=false", "--badflag"}, false, cmdops.RunPlaybook)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"--json=false", "run", "--badflag"}, false, cmdops.RunPlaybook)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"run", "--badflag"}, true, cmdops.RunPlaybook)

	rtVal, outVal, errVal, _ := newArgparserOpsRuntime(&opsStub{}, cat, true, minimalPlaybookYAML)
	if code := cmdops.RunPlaybook(context.Background(), rtVal, []string{"validate", "--stdin", "--json=false"}); code != clikit.ExitOK || strings.HasPrefix(strings.TrimSpace(outVal.String()), "{") {
		t.Fatalf("Global.JSON=true 下 validate --json=false 应输出纯文本: code=%d out=%q err=%q", code, outVal.String(), errVal.String())
	}

	assertOpsHelpCases(t, cat, cmdops.RunPlaybook, []struct {
		args   []string
		substr string
	}{
		{[]string{"run", "--port", "abc", "-h"}, "playbook"},
		{[]string{"run", "-h", "--lang", "zh"}, "用法："},
		{[]string{"-h", "--lang", "zh"}, "用法："},
	})
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"run", "-h", "--lang", "fr"}, false, cmdops.RunPlaybook)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"run", "--lang", "fr", "-h"}, false, cmdops.RunPlaybook)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"-h", "--lang", "fr", "--json=false"}, false, cmdops.RunPlaybook)
}

func TestRunDoctorAndAudit_CliflagEffectiveJSONAndHelpBoundaries(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertDoctorBoundaries(t, cat)
	assertAuditBoundaries(t, cat)
}

func assertDoctorBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdops.RunDoctor)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"--badflag"}, true, cmdops.RunDoctor)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"-yh"}, false, cmdops.RunDoctor)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"--", "extra"}, false, cmdops.RunDoctor)

	rtText, outText, errText, _ := newArgparserOpsRuntime(&opsStub{}, cat, true, "")
	if code := cmdops.RunDoctor(context.Background(), rtText, []string{"--json=false", "--"}); code != clikit.ExitOK || strings.HasPrefix(strings.TrimSpace(outText.String()), "{") {
		t.Fatalf("doctor --json=false -- 应覆写 Global.JSON=true 输出纯文本: code=%d out=%q err=%q", code, outText.String(), errText.String())
	}

	assertOpsHelpCases(t, cat, cmdops.RunDoctor, []struct {
		args   []string
		substr string
	}{
		{[]string{"--scope", "bogus", "-h"}, "doctor"},
		{[]string{"-h", "--lang", "zh"}, "用法："},
	})
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdops.RunDoctor)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"--lang", "fr", "-h"}, false, cmdops.RunDoctor)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"-h", "--lang", "fr", "--json=false"}, false, cmdops.RunDoctor)
}

func assertAuditBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	var gotInspect clikit.AuditQueryRequest
	rtIns, _, errIns, _ := newArgparserOpsRuntime(&opsStub{}, cat, false, "")
	wantOp, _ := security.ParseOperationID("fedcba9876543210")
	wantTrace, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	rtIns.Hooks.ReadAuditLog = func(_ context.Context, req clikit.AuditQueryRequest) (clikit.AuditQueryResult, error) {
		gotInspect = req
		return clikit.AuditQueryResult{
			TotalMatched: 1,
			Entries: []clikit.AuditRecordView{{
				ProcessID:   "proc-1",
				TraceID:     wantTrace,
				OperationID: wantOp,
				Phase:       "finalized",
				Outcome:     "succeeded",
				Risk:        security.RiskSafe,
				Decision:    security.DecisionKindAllow,
				Capability:  security.CapabilityExecute,
				Tool:        "exec",
				Action:      "run",
			}},
		}, nil
	}
	code := cmdops.RunAudit(context.Background(), rtIns, []string{"inspect", "--", "fedcba9876543210"})
	gotOp, hasOp := gotInspect.OperationID.Get()
	if code != clikit.ExitOK || !hasOp || gotOp != wantOp {
		t.Fatalf("audit inspect -- <op_id> 失败: code=%d req=%+v err=%q", code, gotInspect, errIns.String())
	}

	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"list", "--json=false", "--badflag"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"tail", "--json=false", "--badflag"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"reconcile", "--json=false", "--badflag"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"inspect", "--json=false", "--badflag"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"list", "--badflag"}, true, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"--", "--json"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"reconcile", "--", "extra"}, false, cmdops.RunAudit)

	assertOpsHelpCases(t, cat, cmdops.RunAudit, []struct {
		args   []string
		substr string
	}{
		{[]string{"list", "--limit", "abc", "-h"}, "audit"},
		{[]string{"reconcile", "-h", "--lang", "zh"}, "用法："},
		{[]string{"inspect", "-h", "--lang", "zh"}, "用法："},
		{[]string{"-h", "--lang", "zh"}, "用法："},
	})
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"list", "-h", "--lang", "fr"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"reconcile", "--lang", "fr", "-h"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"inspect", "-h", "--lang", "fr"}, false, cmdops.RunAudit)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"help", "--lang", "fr", "--json=false"}, false, cmdops.RunAudit)
}

func TestRunMCPAndTUI_OptionalSubcommandEffectiveJSONAndHelp(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertMCPBoundaries(t, cat)
	assertTUIBoundaries(t, cat)
}

func assertMCPBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	var gotMCP clikit.MCPStartRequest
	rt, _, errBuf, _ := newArgparserOpsRuntime(&opsStub{}, cat, false, "")
	rt.Hooks.RunMCP = func(_ context.Context, req clikit.MCPStartRequest) error { gotMCP = req; return nil }
	if code := cmdops.RunMCP(context.Background(), rt, []string{"--transport", "stdio", "--lang", "zh", "serve"}); code != clikit.ExitOK || gotMCP.Locale != domi18n.LocaleZh {
		t.Fatalf("mcp 前置标志 + serve 失败: code=%d req=%+v err=%q", code, gotMCP, errBuf.String())
	}
	if tr, ok := gotMCP.Overrides.Transport.Get(); !ok || tr.String() != "stdio" {
		t.Fatalf("mcp Overrides.Transport 失配: ok=%v tr=%v", ok, tr)
	}
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"serve", "serve"}, false, cmdops.RunMCP)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"--", "serve"}, false, cmdops.RunMCP)

	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"serve", "--json=false", "--badflag"}, false, cmdops.RunMCP)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdops.RunMCP)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"serve", "--badflag"}, true, cmdops.RunMCP)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"serve", "--unlock-passphrase-stdin", "--unlock-passphrase-env", "XOPS_PASS"}, true, cmdops.RunMCP)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"--transport", "stdio", "--unlock-passphrase-stdin"}, true, cmdops.RunMCP)

	assertOpsHelpCases(t, cat, cmdops.RunMCP, []struct {
		args   []string
		substr string
	}{
		{[]string{"--transport", "bad", "serve", "-h"}, "mcp"},
		{[]string{"--max-sessions", "abc", "-h"}, "mcp"},
		{[]string{"--unlock-passphrase-stdin", "--unlock-passphrase-env", "XOPS_PASS", "-h"}, "--unlock-passphrase-stdin"},
		{[]string{"-h", "--lang", "zh"}, "用法："},
		{[]string{"serve", "-h", "--lang", "zh"}, "用法："},
		{[]string{"--lang", "en", "serve", "--lang", "zh", "--help"}, "--unlock-vault"},
	})
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdops.RunMCP)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"serve", "--lang", "fr", "-h"}, false, cmdops.RunMCP)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"serve", "-h", "--lang", "fr", "--json=false"}, false, cmdops.RunMCP)
}

func assertTUIBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	var gotTUI clikit.TUIStartRequest
	rt, _, errBuf, _ := newArgparserOpsRuntime(&opsStub{}, cat, true, "")
	rt.Hooks.RunTUI = func(_ context.Context, req clikit.TUIStartRequest) error { gotTUI = req; return nil }
	if code := cmdops.RunTUI(context.Background(), rt, []string{"--json=false", "--lang", "zh", "--node", "web-2", "--"}); code != clikit.ExitOK ||
		gotTUI.InitialNode != "web-2" || gotTUI.Locale != domi18n.LocaleZh {
		t.Fatalf("tui --json=false --lang zh 失败: code=%d req=%+v err=%q", code, gotTUI, errBuf.String())
	}

	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdops.RunTUI)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"--badflag"}, true, cmdops.RunTUI)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"--", "extra"}, false, cmdops.RunTUI)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"-hh"}, false, cmdops.RunTUI)

	assertOpsHelpCases(t, cat, cmdops.RunTUI, []struct {
		args   []string
		substr string
	}{
		{[]string{"--refresh", "bad", "-h"}, "tui"},
		{[]string{"-h", "--lang", "zh"}, "用法："},
	})
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdops.RunTUI)
	assertOpsEarlyUsageJSONMode(t, cat, false, []string{"--lang", "fr", "-h"}, false, cmdops.RunTUI)
	assertOpsEarlyUsageJSONMode(t, cat, true, []string{"-h", "--lang", "fr", "--json=false"}, false, cmdops.RunTUI)
}
