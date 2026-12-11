package interact

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"go.uber.org/goleak"
)

func mustLoadColorTestLocalizers(t *testing.T) (*i18n.Localizer, *i18n.Localizer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	return cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
}

func stripColorSGR(s string) string {
	return security.StripTerminalEscapes(s, security.TerminalStripOptions{})
}

func TestRiskLevelRoleExhaustive(t *testing.T) {
	cases := []struct {
		name string
		risk security.RiskLevel
		want termstyle.Role
	}{
		{"safe", security.RiskSafe, termstyle.RoleSuccess},
		{"moderate", security.RiskModerate, termstyle.RoleWarn},
		{"dangerous", security.RiskDangerous, termstyle.RoleErrorStrong},
		{"unknown", security.RiskUnknown, termstyle.RoleWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := riskLevelRole(tc.risk); got != tc.want {
				t.Fatalf("riskLevelRole(%v) = %v, want %v", tc.risk, got, tc.want)
			}
		})
	}
}

func TestFormatConfirmPromptStyled_RiskMatrixAndStripParity(t *testing.T) {
	enLoc, zhLoc := mustLoadColorTestLocalizers(t)
	enabled := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()

	cases := []struct {
		name      string
		loc       *i18n.Localizer
		req       ports.ConfirmRequest
		wantBadge string
	}{
		{
			name:      "en_safe_green",
			loc:       enLoc,
			req:       mustConfirmReq(t, security.RiskSafe, "Read Check", "web-01", "Inspect status?"),
			wantBadge: enabled.Success("[safe]"),
		},
		{
			name:      "en_moderate_yellow",
			loc:       enLoc,
			req:       mustConfirmReq(t, security.RiskModerate, "Deploy", "web-01", "Restart service?"),
			wantBadge: enabled.Warn("[moderate]"),
		},
		{
			name:      "en_dangerous_bold_red",
			loc:       enLoc,
			req:       mustConfirmReq(t, security.RiskDangerous, "Danger", "db-01", "Drop table?"),
			wantBadge: enabled.ErrorStrong("[dangerous]"),
		},
		{
			name:      "zh_dangerous_bold_red",
			loc:       zhLoc,
			req:       mustConfirmReq(t, security.RiskDangerous, "高危操作", "db-01", "确认删除？"),
			wantBadge: enabled.ErrorStrong("[高风险]"),
		},
		{
			name:      "unknown_zero_req_yellow",
			loc:       enLoc,
			req:       algebraic.Zero[ports.ConfirmRequest](),
			wantBadge: enabled.Warn("[unknown]"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertConfirmStyledCase(t, tc.loc, enabled, disabled, tc.req, tc.wantBadge)
		})
	}
}

func assertConfirmStyledCase(
	t *testing.T,
	loc *i18n.Localizer,
	enabled, disabled termstyle.Styler,
	req ports.ConfirmRequest,
	wantBadge string,
) {
	t.Helper()
	plain := formatConfirmPrompt(loc, req)
	gotDisabled := formatConfirmPromptStyled(loc, disabled, req)
	if gotDisabled != plain || strings.Contains(gotDisabled, "\x1b") {
		t.Fatalf("禁用 Styler 输出与纯文本不一致或含 ESC:\n got: %q\nwant: %q", gotDisabled, plain)
	}
	styled := formatConfirmPromptStyled(loc, enabled, req)
	if !strings.HasPrefix(styled, wantBadge+" ") {
		t.Fatalf("风险徽章着色不符:\n got: %q\nwant prefix: %q", styled, wantBadge+" ")
	}
	if !strings.HasSuffix(styled, " "+enabled.Muted("[y/N]: ")) {
		t.Fatalf("确认后缀着色不符: %q", styled)
	}
	if req.Title() != "" && !strings.Contains(styled, enabled.Heading(req.Title())+": ") {
		t.Fatalf("标题未使用 Heading 着色: %q", styled)
	}
	if req.Subject() != "" && !strings.Contains(styled, "("+enabled.Accent(req.Subject())+") ") {
		t.Fatalf("Subject 未使用 Accent 着色: %q", styled)
	}
	if stripped := stripColorSGR(styled); stripped != plain {
		t.Fatalf("剥离 SGR 后与纯文本不一致:\n got: %q\nwant: %q", stripped, plain)
	}
}

func mustConfirmReq(t *testing.T, risk security.RiskLevel, title, subject, msg string) ports.ConfirmRequest {
	t.Helper()
	req, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:   title,
		Subject: subject,
		Message: msg,
		Risk:    risk,
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	return req
}

func TestApprovalPrompt_ColorPolicyMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	enLoc, _ := mustLoadColorTestLocalizers(t)
	ctx := context.Background()
	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	regularReq := tck.MustApprovalPromptRequest(t, tck.NewDeterministicEntropy(211))
	escReq := mustEscalatedApprovalReq(t, regularReq)

	cases := []struct {
		name      string
		req       ports.ApprovalPromptRequest
		policy    termstyle.Policy
		wantColor bool
	}{
		{
			name:      "regular_default_zero_policy_disabled",
			req:       regularReq,
			policy:    termstyle.Policy{},
			wantColor: false,
		},
		{
			name:      "regular_auto_interactive_enabled",
			req:       regularReq,
			policy:    termstyle.Policy{Mode: termstyle.ModeAuto},
			wantColor: true,
		},
		{
			name:      "escalated_auto_interactive_enabled",
			req:       escReq,
			policy:    termstyle.Policy{Mode: termstyle.ModeAuto},
			wantColor: true,
		},
		{
			name: "no_color_env_disables",
			req:  escReq,
			policy: termstyle.Policy{
				Mode: termstyle.ModeAuto,
				Host: termstyle.HostCaps{Env: termstyle.EnvSnapshot{NoColor: "1"}},
			},
			wantColor: false,
		},
		{
			name: "json_out_overrides_always",
			req:  escReq,
			policy: termstyle.Policy{
				Mode:    termstyle.ModeAlways,
				JSONOut: true,
			},
			wantColor: false,
		},
		{
			name:      "color_never_disables",
			req:       escReq,
			policy:    termstyle.Policy{Mode: termstyle.ModeNever},
			wantColor: false,
		},
		{
			name: "color_always_overrides_no_color",
			req:  escReq,
			policy: termstyle.Policy{
				Mode: termstyle.ModeAlways,
				Host: termstyle.HostCaps{Env: termstyle.EnvSnapshot{NoColor: "1"}},
			},
			wantColor: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertApprovalColorPolicyCase(t, ctx, enLoc, st, tc.req, tc.policy, tc.wantColor)
		})
	}
}

func assertApprovalColorPolicyCase(
	t *testing.T,
	ctx context.Context,
	loc *i18n.Localizer,
	st termstyle.Styler,
	req ports.ApprovalPromptRequest,
	policy termstyle.Policy,
	wantColor bool,
) {
	t.Helper()
	var out bytes.Buffer
	ui, err := NewStreamInteraction(StreamSpec{
		In:          strings.NewReader("approve\n"),
		Out:         &out,
		Interactive: true,
		Localizer:   loc,
		ColorPolicy: policy,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	resp, err := ui.PromptApproval(ctx, req)
	if err != nil || !resp.Approved() {
		t.Fatalf("PromptApproval = (%v, %v), want Approved", resp.Decision(), err)
	}
	got := out.String()
	plain := formatApprovalPrompt(loc, req)
	if !wantColor {
		if got != plain || strings.Contains(got, "\x1b") {
			t.Fatalf("禁用着色时输出不符:\n got: %q\nwant: %q", got, plain)
		}
		return
	}
	if !strings.Contains(got, "\x1b[") {
		t.Fatalf("启用着色时缺少 ANSI 序列: %q", got)
	}
	if stripped := stripColorSGR(got); stripped != plain {
		t.Fatalf("剥离 SGR 后审批提示不一致:\n got: %q\nwant: %q", stripped, plain)
	}
	assertApprovalStyledSegments(t, got, st, req)
}

func assertApprovalStyledSegments(t *testing.T, got string, st termstyle.Styler, req ports.ApprovalPromptRequest) {
	t.Helper()
	if req.Escalated() && !strings.Contains(got, st.ErrorStrong("[ESCALATED: "+formatEscalationReasons(req.EscalationReasons())+"]")) {
		t.Fatalf("升级告警未使用 ErrorStrong 着色: %q", got)
	}
	wantBanner := st.Paint(riskLevelRole(req.Envelope().Risk()), "[APPROVAL "+req.Envelope().Risk().String()+"]")
	if !strings.Contains(got, wantBanner) {
		t.Fatalf("审批横幅着色不符:\n got: %q\nwant substr: %q", got, wantBanner)
	}
	wantDigest := st.Muted("(digest=" + req.EnvelopeDigest().String() + ")")
	if !strings.Contains(got, wantDigest) {
		t.Fatalf("摘要段未使用 Muted 着色: %q", got)
	}
	if !strings.HasSuffix(got, " "+st.Muted("[approve/N]: ")) {
		t.Fatalf("审批后缀未使用 Muted 着色: %q", got)
	}
}

func mustEscalatedApprovalReq(t *testing.T, base ports.ApprovalPromptRequest) ports.ApprovalPromptRequest {
	t.Helper()
	reasons := []security.EscalationReason{security.EscalationProtectedTransition, security.EscalationRiskIncreased}
	req, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope:          base.Envelope(),
		EnvelopeDigest:    base.EnvelopeDigest(),
		Escalated:         true,
		EscalationReasons: reasons,
		PolicyProfile:     "strict_agent",
		ApprovalThreshold: security.RiskModerate,
		Reason:            "canonical scope escalated",
	})
	if err != nil {
		t.Fatalf("NewApprovalPromptRequest(escalated) 失败: %v", err)
	}
	return req
}

func TestFormatTextAndPrivilegePromptStyled_StripParity(t *testing.T) {
	defer goleak.VerifyNone(t)
	enLoc, zhLoc := mustLoadColorTestLocalizers(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	ctx := context.Background()

	privTitle := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
	privBody := domi18n.NewMessage(
		domi18n.KeyInteractPrivilegeBody,
		domi18n.BoundStr("method", "sudo"),
		domi18n.BoundStr("node", "deploy@10.0.0.50:22"),
	)
	privReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        privTitle.Canonical(),
		Prompt:       privBody.Canonical(),
		Subject:      "deploy@10.0.0.50:22",
		TitleMessage: algebraic.Some(privTitle),
		BodyMessage:  algebraic.Some(privBody),
	})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}

	for _, tc := range []struct {
		name string
		loc  *i18n.Localizer
	}{
		{"en_privilege", enLoc},
		{"zh_privilege", zhLoc},
		{"nil_loc_privilege", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertPrivilegePromptStyled(t, tc.loc, st, privReq)
		})
	}

	assertStreamSecretAndTextStyled(t, ctx, enLoc, st, privReq)
}

func assertPrivilegePromptStyled(t *testing.T, loc *i18n.Localizer, st termstyle.Styler, req ports.SecretPromptRequest) {
	t.Helper()
	plain := formatTextPrompt(loc, req.TitleMessage(), req.Title(), req.Subject(), req.BodyMessage(), req.Prompt())
	styled := formatTextPromptStyled(loc, st, req.TitleMessage(), req.Title(), req.Subject(), req.BodyMessage(), req.Prompt())
	if !strings.HasPrefix(styled, st.Accent("[sudo]")) {
		t.Fatalf("提权方法徽章未使用 Accent 着色: %q", styled)
	}
	if !strings.Contains(styled, st.Accent("deploy@10.0.0.50:22")) {
		t.Fatalf("提权目标节点未使用 Accent 着色: %q", styled)
	}
	if stripped := stripColorSGR(styled); stripped != plain {
		t.Fatalf("剥离 SGR 后提权提示不一致:\n got: %q\nwant: %q", stripped, plain)
	}
}

func TestFormatPrivilegePromptStyled_NoProseFalseHighlight(t *testing.T) {
	enLoc, zhLoc := mustLoadColorTestLocalizers(t)
	enabled := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()

	cases := []struct {
		name       string
		loc        *i18n.Localizer
		method     string
		node       string
		wantPlain  string
		wantStyled string
	}{
		{
			name:       "en_node_a_does_not_highlight_password",
			loc:        enLoc,
			method:     "sudo",
			node:       "a",
			wantPlain:  "[sudo] password for a: ",
			wantStyled: "\x1b[36m[sudo]\x1b[0m password for \x1b[36ma\x1b[0m: ",
		},
		{
			name:       "en_node_for_does_not_highlight_preposition",
			loc:        enLoc,
			method:     "sudo",
			node:       "for",
			wantPlain:  "[sudo] password for for: ",
			wantStyled: "\x1b[36m[sudo]\x1b[0m password for \x1b[36mfor\x1b[0m: ",
		},
		{
			name:       "zh_node_shuru_does_not_highlight_prose",
			loc:        zhLoc,
			method:     "sudo",
			node:       "输入",
			wantPlain:  "[sudo] 请输入 输入 的提权密码：",
			wantStyled: "\x1b[36m[sudo]\x1b[0m 请输入 \x1b[36m输入\x1b[0m 的提权密码：",
		},
		{
			name:       "nil_loc_fallback_node_a",
			loc:        nil,
			method:     "sudo",
			node:       "a",
			wantPlain:  "[sudo] password for a: ",
			wantStyled: "\x1b[36m[sudo]\x1b[0m password for \x1b[36ma\x1b[0m: ",
		},
		{
			name:       "slot_collision_in_method_falls_back_to_tag_only",
			loc:        enLoc,
			method:     privilegeNodeSlot,
			node:       "a",
			wantPlain:  "[" + privilegeNodeSlot + "] password for a: ",
			wantStyled: "\x1b[36m[" + privilegeNodeSlot + "]\x1b[0m password for a: ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			privBody := domi18n.NewMessage(
				domi18n.KeyInteractPrivilegeBody,
				domi18n.BoundStr("method", tc.method),
				domi18n.BoundStr("node", tc.node),
			)
			plain := formatTextPrompt(tc.loc, algebraic.None[domi18n.Message](), "", tc.node, algebraic.Some(privBody), "")
			if plain != tc.wantPlain || strings.Contains(plain, "\x1b") {
				t.Fatalf("纯文本基线不符:\n got: %q\nwant: %q", plain, tc.wantPlain)
			}
			gotDisabled := formatTextPromptStyled(tc.loc, disabled, algebraic.None[domi18n.Message](), "", tc.node, algebraic.Some(privBody), "")
			if gotDisabled != plain {
				t.Fatalf("禁用 Styler 输出与纯文本不一致:\n got: %q\nwant: %q", gotDisabled, plain)
			}
			styled := formatTextPromptStyled(tc.loc, enabled, algebraic.None[domi18n.Message](), "", tc.node, algebraic.Some(privBody), "")
			if styled != tc.wantStyled {
				t.Fatalf("提权提示着色结果不符:\n got: %q\nwant: %q", styled, tc.wantStyled)
			}
			if stripped := stripColorSGR(styled); stripped != plain {
				t.Fatalf("剥离 SGR 后与纯文本基线不一致:\n got: %q\nwant: %q", stripped, plain)
			}
		})
	}
}

func assertStreamSecretAndTextStyled(t *testing.T, ctx context.Context, loc *i18n.Localizer, st termstyle.Styler, privReq ports.SecretPromptRequest) {
	t.Helper()
	var secOut bytes.Buffer
	secUI, err := NewStreamInteraction(StreamSpec{
		In:          strings.NewReader(tck.TestSecretTokenA + "\n"),
		Out:         &secOut,
		Interactive: true,
		Localizer:   loc,
		ColorPolicy: termstyle.Policy{Mode: termstyle.ModeAuto},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	if err := secUI.PromptSecret(ctx, privReq, func(*secret.SecretBox) error { return nil }); err != nil {
		t.Fatalf("PromptSecret 失败: %v", err)
	}
	if !strings.HasPrefix(secOut.String(), st.Accent("[sudo]")) {
		t.Fatalf("PromptSecret TTY 输出未应用提权着色: %q", secOut.String())
	}

	tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title:   "SSH Challenge",
		Subject: "bastion-01",
		Prompt:  "OTP code:",
	})
	if err != nil {
		t.Fatalf("NewTextPromptRequest 失败: %v", err)
	}
	var txtOut bytes.Buffer
	txtUI, err := NewStreamInteraction(StreamSpec{
		In:          strings.NewReader("123456\n"),
		Out:         &txtOut,
		Interactive: true,
		Localizer:   loc,
		ColorPolicy: termstyle.Policy{Mode: termstyle.ModeAuto},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	if _, err := txtUI.PromptText(ctx, tReq); err != nil {
		t.Fatalf("PromptText 失败: %v", err)
	}
	wantStyledText := st.Heading("SSH Challenge") + " (" + st.Accent("bastion-01") + ") — OTP code: "
	if txtOut.String() != wantStyledText {
		t.Fatalf("PromptText 着色不符:\n got: %q\nwant: %q", txtOut.String(), wantStyledText)
	}
}

func TestSetColorPolicy_ConcurrencyAndZeroSafety(t *testing.T) {
	defer goleak.VerifyNone(t)

	var nilUI *Interaction
	nilUI.SetColorPolicy(termstyle.Policy{Mode: termstyle.ModeAlways})
	var zeroUI Interaction
	zeroUI.SetColorPolicy(termstyle.Policy{Mode: termstyle.ModeAlways})
	if zeroUI.resolvePromptStyler(termstyle.StreamCaps{IsTTY: true, VTEnabled: true}).Enabled() {
		t.Fatal("零值 Interaction 调用 SetColorPolicy 后仍必须保持禁用")
	}

	const iterations = 60
	var out bytes.Buffer
	ui, err := NewStreamInteraction(StreamSpec{
		In:          strings.NewReader(strings.Repeat("n\n", iterations)),
		Out:         &out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	req := mustConfirmReq(t, security.RiskDangerous, "Cleanup", "node-1", "Delete?")

	err = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			toggleColorPolicyLoop(ui, iterations)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			return runConfirmIterations(c, ui, req, iterations)
		})
	})
	if err != nil {
		t.Fatalf("并发 SetColorPolicy + Confirm 失败: %v", err)
	}
}

func toggleColorPolicyLoop(ui *Interaction, count int) {
	for idx := range count {
		if idx%2 == 0 {
			ui.SetColorPolicy(termstyle.Policy{Mode: termstyle.ModeAlways})
			continue
		}
		ui.SetColorPolicy(termstyle.Policy{Mode: termstyle.ModeNever})
	}
}

func runConfirmIterations(ctx context.Context, ui *Interaction, req ports.ConfirmRequest, count int) error {
	for range count {
		if _, err := ui.Confirm(ctx, req); err != nil {
			return err
		}
	}
	return nil
}

func TestSanitizeBeforeStyle_AdversarialEscapesNeutralized(t *testing.T) {
	advLoc := buildAdversarialColorLocalizer(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	cTitle := domi18n.NewMessage(domi18n.KeyInteractHostKeyTitle)
	cBody := domi18n.NewMessage(
		domi18n.KeyInteractHostKeyBody,
		domi18n.BoundStr("algorithm", "ssh-ed25519"),
		domi18n.BoundStr("fingerprint", "SHA256:ok"),
		domi18n.BoundStr("endpoint", "10.0.0.1:22"),
	)
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:        cTitle.Canonical(),
		Message:      cBody.Canonical(),
		Subject:      "10.0.0.1:22",
		Risk:         security.RiskDangerous,
		TitleMessage: algebraic.Some(cTitle),
		BodyMessage:  algebraic.Some(cBody),
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	assertStyledSanitizedNeutral(t, "Confirm",
		formatConfirmPrompt(advLoc, cReq),
		formatConfirmPromptStyled(advLoc, st, cReq),
	)

	baseAppr := tck.MustApprovalPromptRequest(t, tck.NewDeterministicEntropy(212))
	escAppr := mustEscalatedApprovalReq(t, baseAppr)
	assertStyledSanitizedNeutral(t, "Approval",
		formatApprovalPrompt(advLoc, escAppr),
		formatApprovalPromptStyled(advLoc, st, escAppr),
	)

	dirtyTitle := "\x1b]52;c;YQ==\x07\u202e\x9b31mEvilTitle"
	dirtySubj := "\x1b[2J\u202eweb-01"
	dirtyBody := "\x1b[31mPrompt\x07\r\nFake"
	assertStyledSanitizedNeutral(t, "TextFallback",
		formatTextPrompt(advLoc, algebraic.None[domi18n.Message](), dirtyTitle, dirtySubj, algebraic.None[domi18n.Message](), dirtyBody),
		formatTextPromptStyled(advLoc, st, algebraic.None[domi18n.Message](), dirtyTitle, dirtySubj, algebraic.None[domi18n.Message](), dirtyBody),
	)

	privBody := domi18n.NewMessage(
		domi18n.KeyInteractPrivilegeBody,
		domi18n.BoundStr("method", "sudo"),
		domi18n.BoundStr("node", "node-9"),
	)
	assertStyledSanitizedNeutral(t, "PrivilegeAdversarialTemplate",
		formatTextPrompt(advLoc, algebraic.None[domi18n.Message](), "", "node-9", algebraic.Some(privBody), ""),
		formatTextPromptStyled(advLoc, st, algebraic.None[domi18n.Message](), "", "node-9", algebraic.Some(privBody), ""),
	)
}

func assertStyledSanitizedNeutral(t *testing.T, name, plain, styled string) {
	t.Helper()
	if !utf8.ValidString(styled) {
		t.Fatalf("%s 着色输出含非法 UTF-8: %q", name, styled)
	}
	for _, bad := range []string{"\x1b]", "\x1b[2J", "\x07", "\r", "\n", "\u202e", "\x9b"} {
		if strings.Contains(styled, bad) {
			t.Fatalf("%s 着色输出残留未净化对抗载荷 %q: %q", name, bad, styled)
		}
	}
	if stripped := stripColorSGR(styled); stripped != plain {
		t.Fatalf("%s 剥离 SGR 后与纯文本不一致:\n got: %q\nwant: %q", name, stripped, plain)
	}
	if strings.ContainsAny(plain, "\x1b\r\n\x07\u202e\u009b") || strings.Contains(plain, "\x9b") {
		t.Fatalf("%s 纯文本基线仍含控制或 Bidi 字符: %q", name, plain)
	}
}

func buildAdversarialColorLocalizer(t *testing.T) *i18n.Localizer {
	t.Helper()
	en := map[string]i18n.Entry{
		"interact.hostkey.title":         {Other: "Host Key"},
		"interact.hostkey.body":          {Other: "Trust {algorithm} {fingerprint} {endpoint}"},
		"interact.privilege.prompt":      {Other: "[{method}] password for {node}: "},
		"interact.approval.banner":       {Other: "APPROVAL"},
		"interact.approval.escalated":    {Other: "ESCALATED"},
		"interact.approval.digest_label": {Other: "digest"},
		"interact.risk.dangerous":        {Other: "dangerous"},
	}
	zh := map[string]i18n.Entry{
		"interact.hostkey.title":         {Other: "\x1b]52;c;YQ==\x07\u202e高危标题"},
		"interact.hostkey.body":          {Other: "\x1b[31m\r\n信任 {algorithm} {fingerprint} {endpoint}"},
		"interact.privilege.prompt":      {Other: "\x1b]52;c;YQ==\x07\u202e[{method}] 请输入 {node} 的密码："},
		"interact.approval.banner":       {Other: "\x1b[31m\u202e审批"},
		"interact.approval.escalated":    {Other: "\x1b]52;c;YQ==\x07升级"},
		"interact.approval.digest_label": {Other: "\u202e摘要"},
		"interact.risk.dangerous":        {Other: "\x1b[2J高危"},
	}
	cat, err := i18n.NewCatalogFromEntries(en, zh)
	if err != nil {
		t.Fatalf("NewCatalogFromEntries 失败: %v", err)
	}
	return cat.For(domi18n.LocaleZh)
}
