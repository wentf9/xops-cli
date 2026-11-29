package autoplan

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

// PlanHasForwardAgent 报告已密封连接计划的任意一跳是否启用了 ForwardAgent（供预解析与动态解析对称裁剪复用）。
func PlanHasForwardAgent(connPlan plan.SealedConnectionPlan) bool {
	if !connPlan.IsValid() {
		return false
	}
	for _, hop := range connPlan.Hops().Slice() {
		if hop.Transport().ForwardAgent() {
			return true
		}
	}
	return false
}

// RejectExplicitForwardAgent 在 Playbook 或受限自动化路径下硬拒绝显式启用的 ForwardAgent（ADR-019 A2）。
func RejectExplicitForwardAgent(cliOpts option.OptionLayer) error {
	if fa, ok := cliOpts.ForwardAgentSpec().Get(); ok && fa.IsEnabled() {
		return domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCAutoForwardAgentDisallowed)
	}
	return nil
}

// ClipInheritedForwardAgentOption 返回将 ForwardAgent 显式钳位为 Disabled 的新 OptionLayer，
// 用于在检测到来自配置继承的 ForwardAgent 时将其裁剪并重封连接计划。
func ClipInheritedForwardAgentOption(cliOpts option.OptionLayer) option.OptionLayer {
	return cliOpts.Compose(option.UnsetOptionLayer().WithForwardAgentSpec(option.DisabledForwardAgent()))
}

// EmitForwardAgentClippedDiag 在无锁状态下向可选 DiagnosticSink 发送配置继承 ForwardAgent 被裁剪的脱敏告警。
func EmitForwardAgentClippedDiag(ctx context.Context, sink ports.DiagnosticSink, hostLabel, scopeAction string) {
	if sink == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var tid algebraic.Option[security.TraceID]
	if id, ok := trace.TraceIDFromContext(ctx); ok && id.IsValid() {
		tid = algebraic.Some(id)
	}
	msg := "inherited ForwardAgent clipped to disabled"
	if scopeAction != "" {
		msg = "inherited ForwardAgent clipped to disabled for " + scopeAction
	}
	if rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     1,
		Scope:     "automation",
		TraceID:   tid,
		HostLabel: hostLabel,
		Message:   msg,
	}); err == nil {
		sink.Emit(ctx, rec)
	}
}
