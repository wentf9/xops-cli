package gate

import (
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/reasonmsg"
)

// OutcomeCarrier 允许领域或用例层错误携带强类型 execution.ExecutionOutcome，
// 供 WithAuthorized 通过 errors.AsType[OutcomeCarrier] 无损保留 OutcomeUnknown 语义。
type OutcomeCarrier interface {
	error
	ExecutionOutcome() execution.ExecutionOutcome
}

// OutcomeError 将强类型 execution.ExecutionOutcome 与根因错误封装为标准错误链（INV-C6 / ADR-016）；
// 零值与 typed-nil 均安全失败关闭。
//
//xops:opaque
//xops:failclosed
type OutcomeError struct {
	outcome execution.ExecutionOutcome
	cause   error
	valid   bool
}

// WrapOutcomeError 校验 outcome 有效后构造不可变 *OutcomeError；若 cause 为 nil 则以 outcome 类别兜底。
func WrapOutcomeError(outcome execution.ExecutionOutcome, cause error) (*OutcomeError, error) {
	if outcome == nil || !outcome.IsValid() {
		return nil, ErrInvalidOutcome
	}
	return &OutcomeError{outcome: outcome, cause: cause, valid: true}, nil
}

// OutcomeError 只读访问器与标准错误接口实现（nil 与无效零值安全失败关闭）。
func (e *OutcomeError) IsValid() bool {
	return e != nil && e.valid && e.outcome != nil && e.outcome.IsValid()
}
func (e *OutcomeError) ExecutionOutcome() execution.ExecutionOutcome {
	if !e.IsValid() {
		return nil
	}
	return e.outcome
}
func (e *OutcomeError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return e.cause
}

// LocalizableView 返回 *OutcomeError 的只读结构化错误视图（零值与 typed-nil 失败关闭）。
func (e *OutcomeError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyGateInvalidOutcome)}
	}
	return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyGateExecutionOutcome, domi18n.Str("outcome", e.outcome.Kind().String())), Cause: e.cause}
}
func (e *OutcomeError) Error() string { return domi18n.CanonicalError(e) }

// OperationPanicError 记录受权回调发生 panic 时的原始值与堆栈，用于终态审计归因。
//
//xops:opaque
//xops:failclosed
type OperationPanicError struct {
	value any
	stack []byte
	valid bool
}

func newOperationPanicError(val any, stack []byte) *OperationPanicError {
	cp := make([]byte, len(stack))
	copy(cp, stack)
	return &OperationPanicError{value: val, stack: cp, valid: true}
}

func (e *OperationPanicError) IsValid() bool { return e != nil && e.valid }
func (e *OperationPanicError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return ErrOperationPanicked
}

// LocalizableView 返回 *OperationPanicError 的只读结构化错误视图（以 BoundStr 净化 panic 负载）。
func (e *OperationPanicError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyGateOperationPanicked)}
	}
	return domi18n.ErrorNode{Sentinel: ErrOperationPanicked, Message: domi18n.NewMessage(domi18n.KeyGateOpPanickedDetail, domi18n.BoundStr("panic", fmt.Sprint(e.value)))}
}
func (e *OperationPanicError) Error() string { return domi18n.CanonicalError(e) }

// ApprovalChallengeError 承载两步审批回退模式（NoElicitFallbackChallenge）签发的不可变 ApprovalEnvelope，
// 实现 Unwrap() -> ErrApprovalRequired，使外部宿主（如 MCP）可直接展示并回传审批回执。
//
//xops:opaque
//xops:failclosed
type ApprovalChallengeError struct {
	envelope  security.ApprovalEnvelope
	digest    security.Digest
	escalated bool
	reason    string
	valid     bool
}

func newApprovalChallengeError(env security.ApprovalEnvelope, dig security.Digest, escalated bool, reason string) *ApprovalChallengeError {
	return &ApprovalChallengeError{
		envelope: env, digest: dig, escalated: escalated,
		reason: policyeval.SanitizeReason(reason, "approval required"), valid: env.IsValid() && dig.IsValid(),
	}
}

// ApprovalChallengeError 只读访问器与标准错误接口（Unwrap 返回 ErrApprovalRequired，nil 安全）。
func (e *ApprovalChallengeError) IsValid() bool {
	return e != nil && e.valid && e.envelope.IsValid() && e.digest.IsValid()
}
func (e *ApprovalChallengeError) Envelope() security.ApprovalEnvelope {
	if !e.IsValid() {
		return policyeval.Zero[security.ApprovalEnvelope]()
	}
	return e.envelope
}
func (e *ApprovalChallengeError) EnvelopeDigest() security.Digest {
	if !e.IsValid() {
		return policyeval.Zero[security.Digest]()
	}
	return e.digest
}
func (e *ApprovalChallengeError) Escalated() bool { return e.IsValid() && e.escalated }
func (e *ApprovalChallengeError) Reason() string {
	if !e.IsValid() {
		return ""
	}
	return e.reason
}
func (e *ApprovalChallengeError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return ErrApprovalRequired
}

// ReasonMessage 将封闭规范英文原因投影为结构化消息；无效态或未登记自由文本返回 None。
func (e *ApprovalChallengeError) ReasonMessage() algebraic.Option[domi18n.Message] {
	if !e.IsValid() {
		return algebraic.None[domi18n.Message]()
	}
	if msg, ok := reasonmsg.ProjectMessage(e.reason); ok {
		return algebraic.Some(msg)
	}
	if e.reason == "" {
		return algebraic.Some(domi18n.NewMessage(domi18n.KeyGateReasonApprovalRequired))
	}
	return algebraic.None[domi18n.Message]()
}

// ReasonParam 构造审批挑战原因参数（封闭原因投影为嵌套消息，无效态失败关闭至默认审批原因）。
func (e *ApprovalChallengeError) ReasonParam(key string) domi18n.Param {
	if !e.IsValid() {
		return domi18n.Msg(key, domi18n.NewMessage(domi18n.KeyGateReasonApprovalRequired))
	}
	return reasonmsg.Param(key, e.reason, domi18n.KeyGateReasonApprovalRequired)
}

// LocalizableView 返回 *ApprovalChallengeError 的只读结构化错误视图（保留 ErrApprovalRequired 哨兵语义）。
func (e *ApprovalChallengeError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyGateApprovalRequired)}
	}
	return domi18n.ErrorNode{Sentinel: ErrApprovalRequired, Message: domi18n.NewMessage(domi18n.KeyGateApprovalChallenge, domi18n.Str("op", e.envelope.OperationID().String()), domi18n.Bool("escalated", e.escalated), e.ReasonParam("reason"))}
}
func (e *ApprovalChallengeError) Error() string { return domi18n.CanonicalError(e) }
