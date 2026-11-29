package ports

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// InteractionPort 定义人工确认、审批挑战、非敏感文本与全作用域闭包机密输入出站端口。
// CanInteract() 严格仅代表存在真实控制 TTY（供 gate 审批、PromptApproval、Vault 解锁与 ControlMaster 确认使用）。
type InteractionPort interface {
	CanInteract() bool
	Confirm(ctx context.Context, req ConfirmRequest) (security.Verdict, error)
	PromptApproval(ctx context.Context, envelope security.ApprovalEnvelope) (ApprovalDecisionResponse, error)
	PromptText(ctx context.Context, req TextPromptRequest) (string, error)
	// PromptSecret 以无回显方式采集用户机密输入并在同步闭包内借出 *secret.SecretBox。
	//xops:syncclosure
	//xops:borrowed
	PromptSecret(ctx context.Context, req SecretPromptRequest, fn func(box *secret.SecretBox) error) error
}

// SecretPromptCapable 是 InteractionPort 的具名可选扩展接口（ADR-019 B3），
// 用于将「具备真实控制 TTY（CanInteract）」与「支持通过 TTY 或合规 SSH_ASKPASS 采集 SSH 认证机密/确认（CanPromptSecret）」解耦；
// 严禁用于 gate 审批、PromptApproval、离线凭据库解锁或 ControlMaster 确认。
type SecretPromptCapable interface {
	CanPromptSecret() bool
}

// CanPromptSecret 报告交互端口是否可用于 SSH 认证机密采集或主机密钥确认（ADR-019 B3）：
// nil 端口严格失败关闭返回 false；若实现 SecretPromptCapable 则委托其 CanPromptSecret()，否则回退至 CanInteract()。
func CanPromptSecret(ui InteractionPort) bool {
	if ui == nil {
		return false
	}
	if capUI, ok := ui.(SecretPromptCapable); ok {
		return capUI.CanPromptSecret()
	}
	return ui.CanInteract()
}
