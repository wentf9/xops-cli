package tck

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const approvalMaxCommentBytes = 256

type ApprovalPortFactory struct {
	NewApprove            func(t *testing.T) ports.ApprovalPort
	NewApproveWithComment func(t *testing.T, comment string) ports.ApprovalPort
	NewDeny               func(t *testing.T) ports.ApprovalPort
	NewCancel             func(t *testing.T) ports.ApprovalPort
	NewUnavailable        func(t *testing.T) ports.ApprovalPort
	ExpectedChannel       ports.ApprovalChannel
}

func MustApprovalPromptRequest(t *testing.T, entropy io.Reader) ports.ApprovalPromptRequest {
	t.Helper()
	return buildApprovalPromptReq(t, entropy, false, nil)
}

func buildApprovalPromptReq(t *testing.T, entropy io.Reader, escalated bool, reasons []security.EscalationReason) ports.ApprovalPromptRequest {
	t.Helper()
	env := MustApprovalEnvelope(t, entropy)
	dig, err := env.Digest()
	requireNoErr(t, err, "ApprovalEnvelope.Digest")
	req, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope:          env,
		EnvelopeDigest:    dig,
		Escalated:         escalated,
		EscalationReasons: reasons,
		PolicyProfile:     "strict_agent",
		ApprovalThreshold: security.RiskModerate,
		Reason:            "tck approval required",
	})
	requireNoErr(t, err, "NewApprovalPromptRequest")
	return req
}

func RunApprovalPortTCK(t *testing.T, factory ApprovalPortFactory) {
	t.Helper()
	requireTrue(t, factory.NewApprove != nil || factory.NewUnavailable != nil, "ApprovalPortFactory 至少须提供 NewApprove 或 NewUnavailable")
	if factory.NewUnavailable != nil {
		t.Run("UnavailableFailClosed", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyApprovalUnavailable(t, factory.NewUnavailable(t))
		})
	}
	if factory.NewApprove != nil {
		t.Run("ValidationCancelAndDeadline", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyApprovalValidationAndCancel(t, factory.NewApprove(t), factory.ExpectedChannel)
		})
		t.Run("ApprovedAndEscalatedDigestBinding", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyApprovalApproved(t, factory)
		})
	}
	if factory.NewApproveWithComment != nil {
		t.Run("CommentEchoAndSanitization", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyApprovalCommentSanitization(t, factory)
		})
	}
	if factory.NewDeny != nil {
		t.Run("DeniedDecision", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyApprovalOutcome(t, factory.NewDeny(t), factory.ExpectedChannel, ports.ApprovalDecisionDenied)
		})
	}
	if factory.NewCancel != nil {
		t.Run("CanceledDecision", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyApprovalOutcome(t, factory.NewCancel(t), factory.ExpectedChannel, ports.ApprovalDecisionCanceled)
		})
	}
}

func assertApprovalFailClosedResp(t *testing.T, resp ports.ApprovalDecisionResponse, label string) {
	t.Helper()
	requireTrue(t, !resp.IsValid() && !resp.Approved() && resp.Denied(), label+" 返回回执必须无效且失败关闭拒绝")
}

func verifyApprovalUnavailable(t *testing.T, p ports.ApprovalPort) {
	t.Helper()
	requireTrue(t, p != nil && !p.CanApprove(), "不可用审批端口必须非 nil 且 CanApprove()==false")
	ctx := context.Background()
	req := MustApprovalPromptRequest(t, NewDeterministicEntropy(101))
	resp, err := p.PromptApproval(ctx, req)
	requireErrIs(t, err, ports.ErrApprovalChannelUnavailable, "PromptApproval(unavailable)")
	assertApprovalFailClosedResp(t, resp, "PromptApproval(unavailable)")

	var nilCtx context.Context
	var zeroReq ports.ApprovalPromptRequest
	respNil, errNil := p.PromptApproval(nilCtx, req)
	requireTrue(t, errors.Is(errNil, ports.ErrNilContext) || errors.Is(errNil, ports.ErrApprovalChannelUnavailable), "不可用端口收到 nil ctx 必须失败关闭")
	assertApprovalFailClosedResp(t, respNil, "PromptApproval(unavailable, nil ctx)")

	respZero, errZero := p.PromptApproval(ctx, zeroReq)
	requireTrue(t, errors.Is(errZero, ports.ErrInvalidArgument) || errors.Is(errZero, ports.ErrApprovalChannelUnavailable), "不可用端口收到零值请求必须失败关闭")
	assertApprovalFailClosedResp(t, respZero, "PromptApproval(unavailable, zero req)")

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	respCan, errCan := p.PromptApproval(canceledCtx, req)
	requireTrue(t, errors.Is(errCan, context.Canceled) || errors.Is(errCan, ports.ErrApprovalChannelUnavailable), "不可用端口收到已取消 ctx 必须失败关闭")
	assertApprovalFailClosedResp(t, respCan, "PromptApproval(unavailable, canceled ctx)")

	expiredCtx, expCancel := context.WithDeadline(ctx, time.Unix(0, 0))
	defer expCancel()
	respExp, errExp := p.PromptApproval(expiredCtx, req)
	requireTrue(t, errors.Is(errExp, context.DeadlineExceeded) || errors.Is(errExp, ports.ErrApprovalChannelUnavailable), "不可用端口收到已超时 ctx 必须失败关闭")
	assertApprovalFailClosedResp(t, respExp, "PromptApproval(unavailable, expired ctx)")
}

func verifyApprovalValidationAndCancel(t *testing.T, p ports.ApprovalPort, wantCh ports.ApprovalChannel) {
	t.Helper()
	requireTrue(t, p != nil && p.CanApprove(), "可用审批端口必须非 nil 且 CanApprove()==true")
	requireTrue(t, p.Channel().IsValid(), "可用审批端口 Channel() 必须有效")
	if wantCh.IsValid() {
		requireTrue(t, p.Channel() == wantCh, "可用审批端口 Channel() 与 ExpectedChannel 不一致")
	}
	ctx := context.Background()
	req := MustApprovalPromptRequest(t, NewDeterministicEntropy(102))

	var nilCtx context.Context
	respNil, errNil := p.PromptApproval(nilCtx, req)
	requireErrIs(t, errNil, ports.ErrNilContext, "PromptApproval(nil ctx)")
	assertApprovalFailClosedResp(t, respNil, "PromptApproval(nil ctx)")

	var zeroReq ports.ApprovalPromptRequest
	respZero, errZero := p.PromptApproval(ctx, zeroReq)
	requireErrIs(t, errZero, ports.ErrInvalidArgument, "PromptApproval(zero req)")
	assertApprovalFailClosedResp(t, respZero, "PromptApproval(zero req)")

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	respCan, errCan := p.PromptApproval(canceledCtx, req)
	requireErrIs(t, errCan, context.Canceled, "PromptApproval(canceled ctx)")
	assertApprovalFailClosedResp(t, respCan, "PromptApproval(canceled ctx)")

	expiredCtx, expCancel := context.WithDeadline(ctx, time.Unix(0, 0))
	defer expCancel()
	respExp, errExp := p.PromptApproval(expiredCtx, req)
	requireErrIs(t, errExp, context.DeadlineExceeded, "PromptApproval(expired ctx)")
	assertApprovalFailClosedResp(t, respExp, "PromptApproval(expired ctx)")
}

func verifyApprovalApproved(t *testing.T, factory ApprovalPortFactory) {
	t.Helper()
	ctx := context.Background()
	p := factory.NewApprove(t)
	req := MustApprovalPromptRequest(t, NewDeterministicEntropy(103))
	resp, err := p.PromptApproval(ctx, req)
	requireNoErr(t, err, "PromptApproval(approved)")
	assertApprovalRespMatches(t, resp, req, p.Channel(), factory.ExpectedChannel, ports.ApprovalDecisionApproved)

	pEsc := factory.NewApprove(t)
	escReq := buildApprovalPromptReq(t, NewDeterministicEntropy(104), true, []security.EscalationReason{security.EscalationProtectedTransition})
	respEsc, err := pEsc.PromptApproval(ctx, escReq)
	requireNoErr(t, err, "PromptApproval(escalated)")
	assertApprovalRespMatches(t, respEsc, escReq, pEsc.Channel(), factory.ExpectedChannel, ports.ApprovalDecisionApproved)
}

func verifyApprovalCommentSanitization(t *testing.T, factory ApprovalPortFactory) {
	t.Helper()
	ctx := context.Background()
	pClean := factory.NewApproveWithComment(t, "approved by tck")
	req := MustApprovalPromptRequest(t, NewDeterministicEntropy(106))
	resp, err := pClean.PromptApproval(ctx, req)
	requireNoErr(t, err, "PromptApproval(clean comment)")
	assertApprovalRespMatches(t, resp, req, pClean.Channel(), factory.ExpectedChannel, ports.ApprovalDecisionApproved)
	requireTrue(t, resp.Comment() == "approved by tck", "合法评论文本应保持一致")

	dirty := "ok\x1b[31m\u202ebad\nline"
	pDirty := factory.NewApproveWithComment(t, dirty)
	escReq := buildApprovalPromptReq(t, NewDeterministicEntropy(107), true, []security.EscalationReason{security.EscalationProtectedTransition})
	respDirty, err := pDirty.PromptApproval(ctx, escReq)
	requireNoErr(t, err, "PromptApproval(dirty comment)")
	assertApprovalRespMatches(t, respDirty, escReq, pDirty.Channel(), factory.ExpectedChannel, ports.ApprovalDecisionApproved)
	requireTrue(t, respDirty.Comment() == security.SanitizePromptText(dirty), "脏评论必须与 security.SanitizePromptText 输出逐字一致")
}

func verifyApprovalOutcome(t *testing.T, p ports.ApprovalPort, wantCh ports.ApprovalChannel, wantDec ports.ApprovalDecisionKind) {
	t.Helper()
	requireTrue(t, p != nil && p.CanApprove(), "预设拒绝/取消端口 CanApprove() 必须为 true")
	req := MustApprovalPromptRequest(t, NewDeterministicEntropy(105))
	resp, err := p.PromptApproval(context.Background(), req)
	requireNoErr(t, err, "PromptApproval("+wantDec.String()+")")
	assertApprovalRespMatches(t, resp, req, p.Channel(), wantCh, wantDec)
}

func assertApprovalRespMatches(
	t *testing.T,
	resp ports.ApprovalDecisionResponse,
	req ports.ApprovalPromptRequest,
	portCh, wantCh ports.ApprovalChannel,
	wantDec ports.ApprovalDecisionKind,
) {
	t.Helper()
	requireTrue(t, resp.IsValid(), "审批回执必须有效")
	requireTrue(t, resp.Decision() == wantDec, "审批回执 Decision 与预期不一致")
	requireTrue(t, resp.EnvelopeDigest().Equal(req.EnvelopeDigest()), "审批回执必须精确绑定请求中的 EnvelopeDigest")
	requireTrue(t, resp.Channel() == portCh && resp.Channel().IsValid(), "审批回执通道须与端口 Channel 一致且有效")
	if wantCh.IsValid() {
		requireTrue(t, resp.Channel() == wantCh, "审批回执通道与 ExpectedChannel 不一致")
	}
	requireTrue(t, resp.Approved() == (wantDec == ports.ApprovalDecisionApproved), "Approved() 状态与决策不一致")
	requireTrue(t, resp.Denied() == (wantDec == ports.ApprovalDecisionDenied), "Denied() 状态与决策不一致")
	requireTrue(t, resp.Canceled() == (wantDec == ports.ApprovalDecisionCanceled), "Canceled() 状态与决策不一致")
	requireTrue(t, resp.Verdict().Allowed() == resp.Approved(), "Verdict() 与 Approved() 语义必须一致")
	requireTrue(t, len(resp.Comment()) <= approvalMaxCommentBytes, "评论长度不得超过 256 字节")
	requireTrue(t, !hasForbiddenApprovalControl(resp.Comment()), "评论不得残留未净化控制字符或 Bidi 格式字符")
}

func hasForbiddenApprovalControl(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	})
}
