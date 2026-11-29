package gate

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestMatchesBlockedCommandsFailClosed 验证 GuardrailPolicy.MatchesBlockedCommands 与 Gate.MatchesBlockedCommands：
//  1. 零值策略、nil/未初始化 Gate 以及已 Halted 熔断 Gate 均严格失败关闭返回 true；
//  2. 正常 Gate 在 DirectOperator / StrictOperator 下准确识别命中与未命中文本。
func TestMatchesBlockedCommandsFailClosed(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	var zeroPol GuardrailPolicy
	requireTrue(t, zeroPol.MatchesBlockedCommands([]string{"echo ok"}), "零值策略须失败关闭")

	var nilGate *Gate
	var zeroGate Gate
	requireTrue(t, nilGate.MatchesBlockedCommands([]string{"echo ok"}), "nil Gate 须失败关闭")
	requireTrue(t, zeroGate.MatchesBlockedCommands([]string{"echo ok"}), "零值 Gate 须失败关闭")

	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		NoElicitFallback:  NoElicitFallbackDeny,
		BlockedPatterns:   []string{"*rm -rf /*", "*/evil-bin *"},
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	requireTrue(t, !pol.MatchesBlockedCommands([]string{"/usr/bin/notify tun0"}), "安全命令不应误报")
	requireTrue(t, pol.MatchesBlockedCommands([]string{"/usr/bin/evil-bin --now"}), "命中黑名单应返回 true")

	sink := newFakeAuditSink(t, "proc-blocked-match")
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileDirectOperator,
		Policy:    pol,
		AuditSink: sink,
		Clock:     newFakeClock(baseTestTime()),
		Entropy:   newFakeEntropy(7),
	})
	requireTrue(t, !g.MatchesBlockedCommands([]string{"/usr/bin/notify tun0"}), "活跃 Gate 安全命令应放行")
	requireTrue(t, g.MatchesBlockedCommands([]string{"rm -rf /"}), "活跃 Gate 黑名单命令应阻断")

	g.Halt("manual_halt", errors.New("boom"))
	requireTrue(t, g.MatchesBlockedCommands([]string{"/usr/bin/notify tun0"}), "已熔断 Gate 须失败关闭")
}

// TestAuthorizedWithSubAuditLifecycle 验证批量 -O forward/cancel 所依赖的 Authorized[C].WithSubAudit（ADR-019 D2）：
//  1. 在 StrictOperator 下外层仅触发 1 次人工审批，内层逐条子审计零重复弹窗且共享同一 TraceID；
//  2. 每条子项产出成对的 Authorized + Finalized 审计记录，.lock 零孤儿残留；
//  3. 能力不匹配、空上下文、退场后句柄与异常 panic 均严格失败关闭并完成终态落盘。
func TestAuthorizedWithSubAuditLifecycle(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	sink := newFakeAuditSink(t, "proc-subaudit-ok")
	var prompts atomic.Int32
	inter := &fakeInteraction{
		canInteract: true,
		promptFn: func(_ context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
			prompts.Add(1)
			dig, dErr := env.Digest()
			if dErr != nil {
				return zeroVal[ports.ApprovalDecisionResponse](), dErr
			}
			return ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "approved batch")
		},
	}
	g := mustGate(t, GateConfig{
		Profile:     PolicyProfileStrictOperator,
		Policy:      mustPolicy(t, security.RiskModerate, NoElicitFallbackDeny),
		AuditSink:   sink,
		Interaction: inter,
		Clock:       newFakeClock(baseTestTime()),
		Entropy:     newFakeEntropy(11),
	})

	parentBind := mustBinding(t, security.CapabilityTunnel, "session", "mux_forward", "node-a")
	req := mustNewRequest(t, GateRequestSpec[security.CapTunnel]{
		Binding:      parentBind,
		ScopeSummary: "batch mux forward (2 items)",
		Risk:         security.RiskModerate,
	})

	var parentTrace security.TraceID
	err := WithAuthorized(context.Background(), g, req, func(authCtx context.Context, auth Authorized[security.CapTunnel]) error {
		parentTrace = auth.TraceID()
		wrongCapBind := mustBinding(t, security.CapabilityExecute, "session", "bad_item", "node-a")
		requireErrIs(t, auth.WithSubAudit(authCtx, wrongCapBind, "wrong_cap", func(context.Context) error {
			return nil
		}), ErrCapabilityMismatch, "能力不匹配子审计")
		var nilCtx context.Context
		requireErrIs(t, auth.WithSubAudit(nilCtx, mustBinding(t, security.CapabilityTunnel, "session", "nil_ctx", "node-a"), "nil_ctx", func(context.Context) error {
			return nil
		}), ErrNilContext, "nil ctx 子审计")

		for _, act := range []string{"mux_forward_item_0", "mux_forward_item_1"} {
			subBind := mustBinding(t, security.CapabilityTunnel, "session", act, "node-a")
			if sErr := auth.WithSubAudit(authCtx, subBind, act, func(subCtx context.Context) error {
				requireTrue(t, subCtx != nil, "subCtx 非空")
				return nil
			}); sErr != nil {
				return sErr
			}
		}
		return nil
	})
	requireNoErr(t, err, "WithAuthorized + WithSubAudit")
	requireTrue(t, prompts.Load() == 1, "StrictOperator 批量子审计必须零二次审批弹窗")
	requireTrue(t, sink.stagedCount() == 0 && len(sink.orphanOpIDs()) == 0, "所有父/子操作应全部闭合且零孤儿")

	entries := sink.snapshotEntries()
	// 1 父操作 + 2 子操作，各产出 Authorized + Finalized 共 6 条审计记录且共享同一 TraceID。
	requireTrue(t, len(entries) == 6, "期望 6 条成对审计记录")
	for _, e := range entries {
		requireTrue(t, e.TraceID().Equal(parentTrace), "子审计条目必须与父操作共享同一 TraceID")
	}
}

// TestAuthorizedWithSubAuditPanicAndStrictAgentHalt 验证子审计内 panic 安全终态落盘以及
// StrictAgent 下子审计后置写失败触发不可逆 Halted 熔断并吊销活跃句柄。
func TestAuthorizedWithSubAuditPanicAndStrictAgentHalt(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	t.Run("PanicFinalizesSubAudit", func(t *testing.T) {
		sink := newFakeAuditSink(t, "proc-subaudit-panic")
		g := mustGate(t, GateConfig{
			Profile:   PolicyProfileDirectOperator,
			Policy:    mustPolicy(t, security.RiskModerate, NoElicitFallbackDeny),
			AuditSink: sink,
			Clock:     newFakeClock(baseTestTime()),
			Entropy:   newFakeEntropy(19),
		})
		req := mustNewRequest(t, GateRequestSpec[security.CapTunnel]{
			Binding:      mustBinding(t, security.CapabilityTunnel, "session", "mux_forward", "node-p"),
			ScopeSummary: "batch panic",
			Risk:         security.RiskModerate,
		})
		var caught any
		func() {
			defer func() { caught = recover() }()
			_ = WithAuthorized(context.Background(), g, req, func(authCtx context.Context, auth Authorized[security.CapTunnel]) error {
				subBind := mustBinding(t, security.CapabilityTunnel, "session", "mux_forward_item_0", "node-p")
				return auth.WithSubAudit(authCtx, subBind, "mux_forward_item", func(context.Context) error {
					panic("boom-subaudit")
				})
			})
		}()
		requireTrue(t, caught == "boom-subaudit", "panic 应原样传播")
		requireTrue(t, sink.stagedCount() == 0 && len(sink.orphanOpIDs()) == 0, "panic 路径子审计与父审计均须无孤儿闭合")
	})

	t.Run("StrictAgentPostWriteErrorHaltsGate", func(t *testing.T) {
		sink := newFakeAuditSink(t, "proc-subaudit-halt")
		sink.finalWriteErr = errSimulatedENOSPC
		sink.finalFailOnCall = 1 // 首次 Finalized 即子审计终态落盘触发 ENOSPC
		var haltCalls atomic.Int32
		g := mustGate(t, GateConfig{
			Profile:   PolicyProfileStrictAgent,
			Policy:    mustPolicy(t, security.RiskDangerous, NoElicitFallbackDeny),
			AuditSink: sink,
			Clock:     newFakeClock(baseTestTime()),
			Entropy:   newFakeEntropy(23),
			OnHalt:    func(HaltInfo) { haltCalls.Add(1) },
		})
		req := mustNewRequest(t, GateRequestSpec[security.CapTunnel]{
			Binding:      mustBinding(t, security.CapabilityTunnel, "session", "mux_forward", "node-h"),
			ScopeSummary: "batch halt",
			Risk:         security.RiskSafe,
		})
		err := WithAuthorized(context.Background(), g, req, func(authCtx context.Context, auth Authorized[security.CapTunnel]) error {
			subBind := mustBinding(t, security.CapabilityTunnel, "session", "mux_forward_item_0", "node-h")
			sErr := auth.WithSubAudit(authCtx, subBind, "mux_forward_item", func(context.Context) error {
				return nil
			})
			requireErrIs(t, sErr, ports.ErrAuditPostWrite, "子审计终态写失败应返回 AuditPostWriteError")
			requireTrue(t, !auth.IsValid(), "StrictAgent 熔断后父句柄应立即被吊销")
			return sErr
		})
		requireErrIs(t, err, ports.ErrAuditPostWrite, "外层应传播 AuditPostWriteError")
		requireTrue(t, g.IsHalted() && haltCalls.Load() == 1, "StrictAgent 子审计后置失败必须触发永久 Halted 熔断")
		var zeroAuth Authorized[security.CapTunnel]
		requireErrIs(t, zeroAuth.WithSubAudit(context.Background(), mustBinding(t, security.CapabilityTunnel, "session", "z", "n"), "z", func(context.Context) error {
			return nil
		}), ErrInvalidPermit, "零值 Authorized.WithSubAudit 须失败关闭")
		_ = algebraic.None[security.Digest]()
	})
}
