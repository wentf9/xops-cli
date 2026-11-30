package tckinteract

// 本文件承载操作员交互（InteractionPort / InteractionFixture）出站端口的 TCK 契约测试套件，含结构化消息与 askpass 隔离契约。

import (
	"context"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

// InteractionFixture 描述 InteractionPort 契约测试夹具。
type InteractionFixture struct {
	// NewInteraction 返回预设确定性回答的 InteractionPort 实例。
	NewInteraction func(t *testing.T) ports.InteractionPort
	// NewHeadlessAskpassInteraction 可选返回无真实控制 TTY 但支持 SSH_ASKPASS（CanInteract()==false 且 CanPromptSecret()==true）
	// 的 InteractionPort 实例，用于验证 ADR-019 B3 AllowAskpass 隔离契约。
	NewHeadlessAskpassInteraction func(t *testing.T) ports.InteractionPort
	// ExpectedSecret 指定 PromptSecret 预期送入回调的测试机密串（默认 tckutil.TestSecretTokenA）。
	ExpectedSecret string
	// ExpectedText 指定 PromptText 预期返回的非空文本（留空则仅断言返回非空或无错）。
	ExpectedText string
}

// RunInteractionSuite 验证 InteractionPort 的确认、审批摘要绑定、文本输入与受管 SecretBox 机密采集契约。
// 严格遵循 ADR-011 / Plan §4.6：PromptSecret 的 secret.WithBytes 内嵌于 t.Run，零 box.Use 明文消费。
func RunInteractionSuite(t *testing.T, fx InteractionFixture) {
	t.Helper()
	tckutil.RequireTrue(t, fx.NewInteraction != nil, "InteractionFixture.NewInteraction 不能为 nil")
	expectedSecret := fx.ExpectedSecret
	if expectedSecret == "" {
		expectedSecret = tckutil.TestSecretTokenA
	}
	t.Run("ConfirmApprovalAndText", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		tckutil.RequireTrue(t, ui.CanInteract(), "可交互夹具 CanInteract() 必须为 true")
		var nilCtx context.Context
		var zeroConfirm ports.ConfirmRequest
		var zeroEnv security.ApprovalEnvelope
		var zeroText ports.TextPromptRequest
		_, err := ui.Confirm(nilCtx, zeroConfirm)
		tckutil.RequireErrIs(t, err, ports.ErrNilContext, "Confirm(nil ctx)")
		_, err = ui.Confirm(ctx, zeroConfirm)
		tckutil.RequireErr(t, err, "Confirm(zero req)")
		cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Proceed?", Risk: security.RiskModerate})
		tckutil.RequireNoErr(t, err, "NewConfirmRequest")
		verdict, err := ui.Confirm(ctx, cReq)
		tckutil.RequireNoErr(t, err, "Confirm")
		tckutil.RequireTrue(t, verdict.IsValid(), "Confirm 必须返回有效 Verdict")
		_, err = ui.PromptApproval(ctx, zeroEnv)
		tckutil.RequireErr(t, err, "PromptApproval(zero env)")
		env := tckutil.MustApprovalEnvelope(t, tckutil.NewDeterministicEntropy(77))
		wantDig, err := env.Digest()
		tckutil.RequireNoErr(t, err, "ApprovalEnvelope.Digest")
		resp, err := ui.PromptApproval(ctx, env)
		tckutil.RequireNoErr(t, err, "PromptApproval")
		tckutil.RequireTrue(t, resp.IsValid() && resp.EnvelopeDigest().Equal(wantDig), "审批响应必须回传匹配的 ApprovalEnvelope 规范摘要")
		_, err = ui.PromptText(ctx, zeroText)
		tckutil.RequireErr(t, err, "PromptText(zero req)")
		tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "Enter tag"})
		tckutil.RequireNoErr(t, err, "NewTextPromptRequest")
		txt, err := ui.PromptText(ctx, tReq)
		tckutil.RequireNoErr(t, err, "PromptText")
		if fx.ExpectedText != "" {
			tckutil.RequireTrue(t, txt == fx.ExpectedText, "PromptText 返回内容不匹配")
		}
	})
	t.Run("PromptSecretScopedZeroPlaintext", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		var nilCtx context.Context
		var zeroSec ports.SecretPromptRequest
		sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Password:"})
		tckutil.RequireNoErr(t, err, "NewSecretPromptRequest")
		tckutil.RequireErrIs(t, ui.PromptSecret(nilCtx, sReq, func(*secret.SecretBox) error { return nil }), ports.ErrNilContext, "PromptSecret(nil ctx)")
		tckutil.RequireErrIs(t, ui.PromptSecret(ctx, sReq, nil), ports.ErrNilCallback, "PromptSecret(nil fn)")
		tckutil.RequireErr(t, ui.PromptSecret(ctx, zeroSec, func(*secret.SecretBox) error { return nil }), "PromptSecret(zero req)")
		var matched bool
		err = secret.WithBytes([]byte(expectedSecret), func(expected *secret.SecretBox) error {
			return ui.PromptSecret(ctx, sReq, func(got *secret.SecretBox) error {
				matched = got.IsValid() && got.Len() == expected.Len() && got.Equal(expected)
				return nil
			})
		})
		tckutil.RequireNoErr(t, err, "PromptSecret")
		tckutil.RequireTrue(t, matched, "PromptSecret 借出的 SecretBox 须与预期常量时间相等")
	})
	runInteractionStructuredSuite(t, fx, expectedSecret)
	verifyInteractionAskpassContract(t, fx, expectedSecret)
}

// runInteractionStructuredSuite 验证携带结构化 TitleMessage/BodyMessage 的 Confirm、PromptText 与 PromptSecret 契约。
func runInteractionStructuredSuite(t *testing.T, fx InteractionFixture, expectedSecret string) {
	t.Helper()
	t.Run("StructuredMessagesConfirmAndText", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		cTitle := domi18n.NewMessage(domi18n.KeyInteractMuxConfirmTitle)
		cBody := domi18n.NewMessage(domi18n.KeyInteractMuxStartBody)
		cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
			Title: cTitle.Canonical(), Message: cBody.Canonical(), Subject: "tck-node",
			Risk: security.RiskModerate, TitleMessage: algebraic.Some(cTitle), BodyMessage: algebraic.Some(cBody),
		})
		tckutil.RequireNoErr(t, err, "NewConfirmRequest(structured)")
		verdict, err := ui.Confirm(ctx, cReq)
		tckutil.RequireNoErr(t, err, "Confirm(structured)")
		tckutil.RequireTrue(t, verdict.IsValid(), "结构化 Confirm 必须返回有效 Verdict")
		env := tckutil.MustApprovalEnvelope(t, tckutil.NewDeterministicEntropy(78))
		wantDig, err := env.Digest()
		tckutil.RequireNoErr(t, err, "ApprovalEnvelope.Digest(structured)")
		resp, err := ui.PromptApproval(ctx, env)
		tckutil.RequireNoErr(t, err, "PromptApproval(structured)")
		tckutil.RequireTrue(t, resp.IsValid() && resp.EnvelopeDigest().Equal(wantDig), "结构化子测试审批响应摘要不匹配")
		tTitle := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle)
		tBody := domi18n.NewMessage(domi18n.KeyInteractChallengeResponse)
		tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
			Title: tTitle.Canonical(), Prompt: tBody.Canonical(), Subject: "tck-node",
			TitleMessage: algebraic.Some(tTitle), BodyMessage: algebraic.Some(tBody),
		})
		tckutil.RequireNoErr(t, err, "NewTextPromptRequest(structured)")
		txt, err := ui.PromptText(ctx, tReq)
		tckutil.RequireNoErr(t, err, "PromptText(structured)")
		if fx.ExpectedText != "" {
			tckutil.RequireTrue(t, txt == fx.ExpectedText, "结构化 PromptText 返回内容不匹配")
		}
	})
	t.Run("StructuredMessagesPromptSecret", func(t *testing.T) {
		ctx := context.Background()
		ui := fx.NewInteraction(t)
		sTitle := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
		sBody := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", "sudo"), domi18n.BoundStr("node", "tck-node"))
		sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
			Title: sTitle.Canonical(), Prompt: sBody.Canonical(), Subject: "tck-node",
			TitleMessage: algebraic.Some(sTitle), BodyMessage: algebraic.Some(sBody),
		})
		tckutil.RequireNoErr(t, err, "NewSecretPromptRequest(structured)")
		var matched bool
		err = secret.WithBytes([]byte(expectedSecret), func(expected *secret.SecretBox) error {
			return ui.PromptSecret(ctx, sReq, func(got *secret.SecretBox) error {
				matched = got.IsValid() && got.Len() == expected.Len() && got.Equal(expected)
				return nil
			})
		})
		tckutil.RequireNoErr(t, err, "PromptSecret(structured)")
		tckutil.RequireTrue(t, matched, "结构化 PromptSecret 借出的 SecretBox 须与预期常量时间相等")
	})
}

// verifyInteractionAskpassContract 验证 CanPromptSecret 判定与 AllowAskpass 请求构造、Confirm 契约及可选无 TTY askpass 隔离。
func verifyInteractionAskpassContract(t *testing.T, fx InteractionFixture, expectedSecret string) {
	t.Helper()
	t.Run("SecretPromptCapableAndAllowAskpass", func(t *testing.T) {
		ctx := context.Background()
		tckutil.RequireTrue(t, !ports.CanPromptSecret(nil), "CanPromptSecret(nil) 必须失败关闭返回 false")
		ui := fx.NewInteraction(t)
		tckutil.RequireTrue(t, ports.CanPromptSecret(ui), "可交互夹具 CanPromptSecret 必须为 true")
		sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "SSH passphrase:", AllowAskpass: true})
		tckutil.RequireNoErr(t, err, "NewSecretPromptRequest(allow_askpass)")
		tckutil.RequireTrue(t, sReq.AllowAskpass(), "AllowAskpass 访问器应为 true")
		cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Trust host key?", Risk: security.RiskModerate, AllowAskpass: true})
		tckutil.RequireNoErr(t, err, "NewConfirmRequest(allow_askpass)")
		tckutil.RequireTrue(t, cReq.AllowAskpass(), "Confirm AllowAskpass 访问器应为 true")
		v, err := ui.Confirm(ctx, cReq)
		tckutil.RequireNoErr(t, err, "Confirm(allow_askpass)")
		tckutil.RequireTrue(t, v.IsValid(), "Confirm(allow_askpass) 须返回有效 Verdict")
		if fx.NewHeadlessAskpassInteraction != nil {
			verifyHeadlessAskpassIsolation(t, fx.NewHeadlessAskpassInteraction(t), expectedSecret)
		}
	})
}

// verifyHeadlessAskpassIsolation 验证无 TTY askpass 夹具仅对 AllowAskpass=true 的请求放行且审批绝不走 askpass（ADR-019 B3）。
func verifyHeadlessAskpassIsolation(t *testing.T, ui ports.InteractionPort, expectedSecret string) {
	t.Helper()
	ctx := context.Background()
	tckutil.RequireTrue(t, !ui.CanInteract(), "无 TTY askpass 夹具 CanInteract() 必须严格为 false")
	tckutil.RequireTrue(t, ports.CanPromptSecret(ui), "无 TTY askpass 夹具 CanPromptSecret() 必须为 true")
	sNoAsk, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Vault passphrase:"})
	tckutil.RequireNoErr(t, err, "NewSecretPromptRequest(default)")
	tckutil.RequireTrue(t, !sNoAsk.AllowAskpass(), "默认 AllowAskpass 必须失败关闭为 false")
	tckutil.RequireErrIs(t, ui.PromptSecret(ctx, sNoAsk, func(*secret.SecretBox) error { return nil }), ports.ErrInteractionUnavailable, "Vault 解锁(AllowAskpass=false) 绝不可走 askpass")
	cNoAsk, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Start ControlMaster?", Risk: security.RiskModerate})
	tckutil.RequireNoErr(t, err, "NewConfirmRequest(default)")
	_, err = ui.Confirm(ctx, cNoAsk)
	tckutil.RequireErrIs(t, err, ports.ErrInteractionUnavailable, "默认 Confirm(AllowAskpass=false) 绝不可走 askpass")
	env := tckutil.MustApprovalEnvelope(t, tckutil.NewDeterministicEntropy(79))
	_, err = ui.PromptApproval(ctx, env)
	tckutil.RequireErrIs(t, err, ports.ErrInteractionUnavailable, "PromptApproval 绝不可走 askpass")
	sAsk, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "SSH password:", AllowAskpass: true})
	tckutil.RequireNoErr(t, err, "NewSecretPromptRequest(allow_askpass)")
	var matched bool
	err = secret.WithBytes([]byte(expectedSecret), func(expected *secret.SecretBox) error {
		return ui.PromptSecret(ctx, sAsk, func(got *secret.SecretBox) error {
			matched = got.IsValid() && got.Equal(expected)
			return nil
		})
	})
	tckutil.RequireNoErr(t, err, "PromptSecret(allow_askpass)")
	tckutil.RequireTrue(t, matched, "askpass PromptSecret 借出 SecretBox 须匹配预期值")
	cAsk, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Trust host?", Risk: security.RiskModerate, AllowAskpass: true})
	tckutil.RequireNoErr(t, err, "NewConfirmRequest(allow_askpass)")
	v, err := ui.Confirm(ctx, cAsk)
	tckutil.RequireNoErr(t, err, "Confirm(allow_askpass)")
	tckutil.RequireTrue(t, v.IsValid(), "askpass Confirm 须返回有效 Verdict")
}
