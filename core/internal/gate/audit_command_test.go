package gate

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestAuditCommandModesRedactedFullAndOff(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	if _, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		AuditCommandMode:  algebraic.Some(security.AuditCommandModeInvalid),
	}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("Some(AuditCommandModeInvalid) 期望 ErrInvalidPolicy，实际=%v", err)
	}

	rawCmd := "curl -H 'Authorization: Bearer secTok123' https://u:urlPass456@api.invalid/run\nwhoami\u202e"
	bindCmd := mustBinding(t, security.CapabilityExecute, "ssh", "exec", "web-01")
	bindFile := mustBinding(t, security.CapabilityMutate, "sftp", "write", "web-01")

	t.Run("DefaultRedactedAndLongTruncation", func(t *testing.T) {
		pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
			ApprovalThreshold: security.RiskDangerous,
			BlockedPatterns:   []string{"*rm -rf*"},
		})
		requireNoErr(t, err, "default policy")
		requireTrue(t, pol.AuditCommandMode() == security.AuditCommandModeRedacted, "默认模式应为 redacted")
		sink := newFakeAuditSink(t, "gate-cmd-redacted")
		g := mustGate(t, GateConfig{
			Profile: PolicyProfileDirectOperator, Policy: pol, AuditSink: sink,
			Clock: newFakeClock(baseTestTime()), Entropy: newFakeEntropy(11),
		})
		req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding:      bindCmd,
			Risk:         security.RiskModerate,
			ScopeSummary: "[command:posix/sh] " + rawCmd,
			AuditCommand: rawCmd,
		})
		requireNoErr(t, WithAuthorized(context.Background(), g, req, noopRun[security.CapExecute]), "exec ok")

		longCmd := "echo " + strings.Repeat("a", 5000)
		longReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding: bindCmd, Risk: security.RiskModerate, ScopeSummary: "long cmd", AuditCommand: longCmd,
		})
		requireNoErr(t, WithAuthorized(context.Background(), g, longReq, noopRun[security.CapExecute]), "long exec ok")

		denyReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding:      bindCmd,
			Risk:         security.RiskModerate,
			ScopeSummary: "rm -rf /tmp --token blkSec789",
			AuditCommand: "rm -rf /tmp --token blkSec789",
			CommandTexts: []string{"rm -rf /tmp --token blkSec789"},
		})
		denyErr := WithAuthorized(context.Background(), g, denyReq, noopRun[security.CapExecute])
		requireErrIs(t, denyErr, ErrAuthorizationDenied, "blocked deny")
		requireTrue(t, !strings.Contains(denyErr.Error(), "rm -rf") && !strings.Contains(denyErr.Error(), "blkSec789"), "错误文本不得回显命令或密钥")

		entries := sink.snapshotEntries()
		requireTrue(t, len(entries) == 5, "2 次授权(4条) + 1 次拒绝(1条)")
		for _, e := range entries[:2] {
			requireTrue(t, strings.Contains(e.Command(), "Bearer [REDACTED]") && strings.Contains(e.Command(), "https://u:[REDACTED]@api.invalid/run"), "应记录脱敏后命令: "+e.Command())
			requireTrue(t, !strings.Contains(e.Command(), "secTok123") && !strings.Contains(e.Command(), "urlPass456"), "严禁泄露内联凭据: "+e.Command())
			requireTrue(t, strings.Contains(e.Command(), `\nwhoami\u202e`), "控制与 Bidi 字符须转义: "+e.Command())
			requireTrue(t, e.Summary() != "" && !strings.Contains(e.Summary(), "secTok123"), "摘要应脱敏落盘")
		}
		longEntry := entries[2]
		requireTrue(t, len(longEntry.Command()) <= maxAuditCommandBytes && strings.HasSuffix(longEntry.Command(), "..."), "超长命令须截断至 <=4KiB 并附 ...")
		deniedEntry := entries[4]
		requireTrue(
			t,
			deniedEntry.Phase() == ports.AuditPhaseDenied && strings.Contains(deniedEntry.Command(), "rm -rf /tmp --token [REDACTED]") && !strings.Contains(deniedEntry.Command(), "blkSec789"),
			"被拒记录应保留脱敏命令: "+deniedEntry.Command(),
		)
	})

	t.Run("FullMode", func(t *testing.T) {
		pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
			ApprovalThreshold: security.RiskDangerous,
			AuditCommandMode:  algebraic.Some(security.AuditCommandModeFull),
		})
		requireNoErr(t, err, "full policy")
		sink := newFakeAuditSink(t, "gate-cmd-full")
		g := mustGate(t, GateConfig{
			Profile: PolicyProfileDirectOperator, Policy: pol, AuditSink: sink,
			Clock: newFakeClock(baseTestTime()), Entropy: newFakeEntropy(13),
		})
		req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding: bindCmd, Risk: security.RiskModerate, ScopeSummary: "exec full", AuditCommand: rawCmd,
		})
		requireNoErr(t, WithAuthorized(context.Background(), g, req, noopRun[security.CapExecute]), "full exec")
		entries := sink.snapshotEntries()
		requireTrue(t, len(entries) == 2, "2 entries")
		requireTrue(t, strings.Contains(entries[0].Command(), "secTok123") && strings.Contains(entries[0].Command(), "urlPass456"), "full 模式应保留完整命令文本")
		requireTrue(t, strings.Contains(entries[0].Command(), `\u202e`), "full 模式仍须清洗控制与 Bidi 字符")
	})

	t.Run("OffModeHidesCommandsKeepsNonCommandSummary", func(t *testing.T) {
		pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
			ApprovalThreshold: security.RiskDangerous,
			AuditCommandMode:  algebraic.Some(security.AuditCommandModeOff),
		})
		requireNoErr(t, err, "off policy")
		sink := newFakeAuditSink(t, "gate-cmd-off")
		g := mustGate(t, GateConfig{
			Profile: PolicyProfileDirectOperator, Policy: pol, AuditSink: sink,
			Clock: newFakeClock(baseTestTime()), Entropy: newFakeEntropy(17),
		})
		cmdReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding: bindCmd, Risk: security.RiskModerate, ScopeSummary: "[command:posix/sh] echo SECRET_OFF_CMD", AuditCommand: "echo SECRET_OFF_CMD",
		})
		requireNoErr(t, WithAuthorized(context.Background(), g, cmdReq, noopRun[security.CapExecute]), "off cmd exec")
		fileReq := mustNewRequest(t, GateRequestSpec[security.CapMutate]{
			Binding: bindFile, Risk: security.RiskModerate, ScopeSummary: "sftp write /etc/nginx/nginx.conf",
		})
		requireNoErr(t, WithAuthorized(context.Background(), g, fileReq, noopRun[security.CapMutate]), "off file op")

		entries := sink.snapshotEntries()
		requireTrue(t, len(entries) == 4, "4 entries")
		for _, e := range entries[:2] {
			rawJSON, mErr := jsonv2.Marshal(e)
			requireNoErr(t, mErr, "marshal")
			requireTrue(t, e.Command() == "" && e.Summary() == "" && !strings.Contains(string(rawJSON), "SECRET_OFF_CMD"), "off 模式命令操作严禁落盘命令或含命令摘要")
		}
		requireTrue(t, entries[2].Summary() == "sftp write /etc/nginx/nginx.conf" && entries[2].Command() == "", "off 模式非命令工具仍保留操作摘要")
	})
}

func TestWithBaselineSubAuditSecurityAndLifecycle(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedPatterns:   []string{"rm -rf /*"},
	})
	requireNoErr(t, err, "policy")
	sink := newFakeAuditSink(t, "gate-baseline-sub")
	g := mustGate(t, GateConfig{
		Profile: PolicyProfileDirectOperator, Policy: pol, AuditSink: sink,
		Clock: newFakeClock(baseTestTime()), Entropy: newFakeEntropy(23),
	})

	openBind := mustBinding(t, security.CapabilityExecute, "ssh", "pty_open", "web-01")
	openReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: openBind, Risk: security.RiskModerate, ScopeSummary: "open PTY on web-01",
	})
	var base AuthorizedBaseline
	var openTrace security.TraceID
	requireNoErr(t, WithAuthorized(context.Background(), g, openReq, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		base = auth.Baseline()
		openTrace = auth.TraceID()
		return nil
	}), "open PTY")
	requireTrue(t, base.IsValid() && base.TraceID().Equal(openTrace), "AuthorizedBaseline 必须携带有效 TraceID")

	writeBind := mustBinding(t, security.CapabilityExecute, "ssh", "pty_write", "web-01")
	ran := false
	requireNoErr(t, WithBaselineSubAudit(context.Background(), g, base, SubAuditSpec{
		Binding:      writeBind,
		Summary:      "pty write on web-01 (28 bytes)",
		AuditCommand: "export API_TOKEN=topSecret9\n",
		CommandTexts: []string{"export API_TOKEN=topSecret9"},
		Reason:       "pty_write",
	}, func(subCtx context.Context) error {
		ran = true
		requireTrue(t, subCtx != nil, "subCtx")
		return nil
	}), "pty_write ok")
	requireTrue(t, ran, "合法 pty_write 应执行")

	otherNodeBind := mustBinding(t, security.CapabilityExecute, "ssh", "pty_write", "web-02")
	requireErrIs(t, WithBaselineSubAudit(context.Background(), g, base, SubAuditSpec{Binding: otherNodeBind}, func(context.Context) error { return nil }), ErrAuthorizationDenied, "跨节点越权必须拒绝")
	wrongCapBind := mustBinding(t, security.CapabilityMutate, "sftp", "write", "web-01")
	requireErrIs(t, WithBaselineSubAudit(context.Background(), g, base, SubAuditSpec{Binding: wrongCapBind}, func(context.Context) error { return nil }), ErrCapabilityMismatch, "能力错配必须拒绝")

	blockedRan := false
	blkErr := WithBaselineSubAudit(context.Background(), g, base, SubAuditSpec{
		Binding:      writeBind,
		Summary:      "pty write on web-01",
		AuditCommand: "rm -rf /\n",
		CommandTexts: []string{"rm -rf /"},
		Reason:       "pty_write",
	}, func(context.Context) error {
		blockedRan = true
		return nil
	})
	requireErrIs(t, blkErr, ErrAuthorizationDenied, "黑名单拦截")
	requireTrue(t, !blockedRan, "黑名单拦截不得执行写入")

	entries := sink.snapshotEntries()
	requireTrue(t, len(entries) == 5, "期望 5 条审计记录")
	for _, e := range entries {
		requireTrue(t, e.TraceID().Equal(openTrace), "所有 pty_write 子审计须与 pty_open 共享 TraceID")
	}
	requireTrue(t, strings.Contains(entries[2].Command(), "API_TOKEN=[REDACTED]") && !strings.Contains(entries[2].Command(), "topSecret9"), "pty_write 命令须脱敏: "+entries[2].Command())
	requireTrue(t, entries[4].Phase() == ports.AuditPhaseDenied && strings.Contains(entries[4].Command(), "rm -rf /"), "被拒 pty_write 须留痕命令: "+entries[4].Command())
	assertNoOrphanAudit(t, g, sink)
}
