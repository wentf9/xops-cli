package interact

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func riskLevelRole(risk security.RiskLevel) termstyle.Role {
	switch risk {
	case security.RiskSafe:
		return termstyle.RoleSuccess
	case security.RiskModerate:
		return termstyle.RoleWarn
	case security.RiskDangerous:
		return termstyle.RoleErrorStrong
	case security.RiskUnknown:
		return termstyle.RoleWarn
	default:
		return termstyle.RoleWarn
	}
}

func formatConfirmPrompt(loc *i18n.Localizer, req ports.ConfirmRequest) string {
	return formatConfirmPromptStyled(loc, termstyle.Disabled(), req)
}

func formatConfirmPromptStyled(loc *i18n.Localizer, st termstyle.Styler, req ports.ConfirmRequest) string {
	var b strings.Builder
	riskLabel := boundPromptSegment(localizeRiskLevel(loc, req.Risk()), maxInteractTitleBytes)
	b.WriteString(st.Paint(riskLevelRole(req.Risk()), "["+riskLabel+"]"))
	b.WriteByte(' ')
	if title := renderOptionalMessage(loc, req.TitleMessage(), req.Title(), maxInteractTitleBytes); title != "" {
		b.WriteString(st.Heading(title))
		b.WriteString(": ")
	}
	body := renderOptionalMessage(loc, req.BodyMessage(), req.Message(), maxInteractBodyBytes)
	if subject := boundPromptSegment(req.Subject(), maxInteractTitleBytes); subject != "" && !strings.Contains(body, subject) {
		b.WriteByte('(')
		b.WriteString(st.Accent(subject))
		b.WriteString(") ")
	}
	b.WriteString(body)
	b.WriteByte(' ')
	b.WriteString(st.Muted("[y/N]: "))
	return b.String()
}

func formatApprovalPrompt(loc *i18n.Localizer, req ports.ApprovalPromptRequest) string {
	return formatApprovalPromptStyled(loc, termstyle.Disabled(), req)
}

func formatApprovalPromptStyled(loc *i18n.Localizer, st termstyle.Styler, req ports.ApprovalPromptRequest) string {
	env := req.Envelope()
	dig := req.EnvelopeDigest()
	var b strings.Builder
	if req.Escalated() {
		escText := "[" + boundPromptSegment(localizeLabel(loc, i18n.KeyInteractApprovalEscalated, "ESCALATED"), maxInteractTitleBytes)
		if reasons := formatEscalationReasons(req.EscalationReasons()); reasons != "" {
			escText += ": " + reasons
		}
		escText += "]"
		b.WriteString(st.ErrorStrong(escText))
		b.WriteByte(' ')
	}
	banner := boundPromptSegment(localizeLabel(loc, i18n.KeyInteractApprovalBanner, "APPROVAL"), maxInteractTitleBytes)
	riskLabel := boundPromptSegment(localizeRiskLevel(loc, env.Risk()), maxInteractTitleBytes)
	b.WriteString(st.Paint(riskLevelRole(env.Risk()), "["+banner+" "+riskLabel+"]"))
	b.WriteByte(' ')
	b.WriteString(security.SanitizePromptText(env.ScopeSummary()))
	b.WriteByte(' ')
	digestLabel := boundPromptSegment(localizeLabel(loc, i18n.KeyInteractApprovalDigestLabel, "digest"), maxInteractTitleBytes)
	digestVal := security.SanitizePromptText(dig.String())
	b.WriteString(st.Muted("(" + digestLabel + "=" + digestVal + ")"))
	b.WriteByte(' ')
	b.WriteString(st.Muted("[approve/N]: "))
	return b.String()
}

func formatEscalationReasons(reasons []security.EscalationReason) string {
	if len(reasons) == 0 {
		return ""
	}
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		if s := strings.TrimSpace(r.String()); s != "" {
			parts = append(parts, s)
		}
	}
	return boundPromptSegment(strings.Join(parts, ", "), maxInteractTitleBytes)
}

func formatTextPrompt(
	loc *i18n.Localizer,
	titleMsg algebraic.Option[domi18n.Message],
	fallbackTitle string,
	subject string,
	bodyMsg algebraic.Option[domi18n.Message],
	fallbackBody string,
) string {
	return formatTextPromptStyled(loc, termstyle.Disabled(), titleMsg, fallbackTitle, subject, bodyMsg, fallbackBody)
}

func formatTextPromptStyled(
	loc *i18n.Localizer,
	st termstyle.Styler,
	titleMsg algebraic.Option[domi18n.Message],
	fallbackTitle string,
	subject string,
	bodyMsg algebraic.Option[domi18n.Message],
	fallbackBody string,
) string {
	if msg, ok := bodyMsg.Get(); ok && msg.IsValid() {
		switch msg.ID() {
		case domi18n.KeyInteractPrivilegeBody:
			if rendered, handled := formatPrivilegePromptStyled(loc, st, msg, subject); handled {
				return rendered
			}
		case domi18n.KeyUCTransferOverwriteSinglePrompt, domi18n.KeyUCTransferOverwriteMultiPrompt:
			sanitized := renderOptionalMessage(loc, bodyMsg, fallbackBody, maxInteractBodyBytes)
			return ensurePromptSuffix(sanitized, loc)
		}
	}
	sanitized := renderOptionalMessage(loc, bodyMsg, fallbackBody, maxInteractBodyBytes)
	title := renderOptionalMessage(loc, titleMsg, fallbackTitle, maxInteractTitleBytes)
	cleanSubj := boundPromptSegment(subject, maxInteractTitleBytes)
	includeSubj := cleanSubj != "" && !strings.Contains(sanitized, cleanSubj)

	var b strings.Builder
	switch {
	case title != "" && includeSubj:
		b.WriteString(st.Heading(title))
		b.WriteString(" (")
		b.WriteString(st.Accent(cleanSubj))
		b.WriteString(") — ")
	case title != "":
		b.WriteString(st.Heading(title))
		b.WriteString(" — ")
	case includeSubj:
		b.WriteByte('(')
		b.WriteString(st.Accent(cleanSubj))
		b.WriteString(") ")
	}
	b.WriteString(ensurePromptSuffix(sanitized, loc))
	return b.String()
}

const privilegeNodeSlot = "__XOPS_PRIV_NODE_SLOT__"

func formatPrivilegePromptStyled(loc *i18n.Localizer, st termstyle.Styler, msg domi18n.Message, subject string) (string, bool) {
	method := extractBoundedMsgParam(msg, "method", maxInteractTitleBytes)
	node := extractBoundedMsgParam(msg, "node", maxInteractTitleBytes)
	if node == "" {
		node = boundPromptSegment(subject, maxInteractTitleBytes)
	}
	if method == "" || node == "" {
		return "", false
	}
	if loc != nil && loc.IsValid() {
		raw := loc.T(i18n.KeyInteractPrivilegePrompt, i18n.BoundStr("method", method), i18n.BoundStr("node", node))
		if raw != "" && raw != string(i18n.KeyInteractPrivilegePrompt) {
			return renderLocalizedPrivilegePrompt(loc, st, raw, method, node), true
		}
	}
	return st.Accent("["+method+"]") + " password for " + st.Accent(node) + ": ", true
}

func renderLocalizedPrivilegePrompt(loc *i18n.Localizer, st termstyle.Styler, raw, method, node string) string {
	sanitizedRaw := security.SanitizePromptText(raw)
	plain := ensurePromptSuffix(domi18n.BoundDisplayText(sanitizedRaw, maxInteractBodyBytes), loc)
	if !st.Enabled() {
		return plain
	}
	if !strings.Contains(sanitizedRaw, privilegeNodeSlot) {
		rawWithSlot := loc.T(i18n.KeyInteractPrivilegePrompt, i18n.BoundStr("method", method), i18n.BoundStr("node", privilegeNodeSlot))
		sanitizedWithSlot := security.SanitizePromptText(rawWithSlot)
		if before, after, ok := strings.Cut(sanitizedWithSlot, privilegeNodeSlot); ok &&
			!strings.Contains(after, privilegeNodeSlot) &&
			strings.HasPrefix(plain, before+node) {
			tail := plain[len(before)+len(node):]
			return stylePrivilegeTagPrefix(st, before, method) + st.Accent(node) + tail
		}
	}
	return stylePrivilegeTagPrefix(st, plain, method)
}

func stylePrivilegeTagPrefix(st termstyle.Styler, text, method string) string {
	tag := "[" + method + "]"
	if rest, ok := strings.CutPrefix(text, tag); ok {
		return st.Accent(tag) + rest
	}
	return text
}

func extractBoundedMsgParam(msg domi18n.Message, key string, maxBytes int) string {
	p, ok := msg.ParamByKey(key)
	if !ok {
		return ""
	}
	val, ok := p.StringVal()
	if !ok {
		return ""
	}
	return boundPromptSegment(val, maxBytes)
}

const (
	fullwidthColonRune    rune = 0xFF1A
	fullwidthQuestionRune rune = 0xFF1F
)

func ensurePromptSuffix(raw string, loc *i18n.Localizer) string {
	trimmed := strings.TrimRight(raw, " ")
	if trimmed == "" {
		return raw
	}
	lastRune, _ := utf8.DecodeLastRuneInString(trimmed)
	switch lastRune {
	case ':':
		return trimmed + " "
	case fullwidthColonRune:
		return trimmed
	case '?', fullwidthQuestionRune:
		return trimmed + " "
	default:
		return trimmed + localizeLabel(loc, i18n.KeyInteractPromptColon, ": ")
	}
}

func renderOptionalMessage(loc *i18n.Localizer, opt algebraic.Option[domi18n.Message], fallback string, maxBytes int) string {
	if msg, ok := opt.Get(); ok && msg.IsValid() {
		if rendered := boundPromptSegment(loc.Render(msg), maxBytes); strings.TrimSpace(rendered) != "" {
			return rendered
		}
	}
	return boundPromptSegment(fallback, maxBytes)
}

func boundPromptSegment(raw string, maxBytes int) string {
	return domi18n.BoundDisplayText(security.SanitizePromptText(raw), maxBytes)
}

func localizeRiskLevel(loc *i18n.Localizer, risk security.RiskLevel) string {
	if loc == nil || !loc.IsValid() {
		return risk.String()
	}
	switch risk {
	case security.RiskSafe:
		return localizeLabel(loc, i18n.KeyInteractRiskSafe, risk.String())
	case security.RiskModerate:
		return localizeLabel(loc, i18n.KeyInteractRiskModerate, risk.String())
	case security.RiskDangerous:
		return localizeLabel(loc, i18n.KeyInteractRiskDangerous, risk.String())
	case security.RiskUnknown:
		return localizeLabel(loc, i18n.KeyInteractRiskUnknown, risk.String())
	default:
		return localizeLabel(loc, i18n.KeyInteractRiskUnknown, risk.String())
	}
}

func localizeLabel(loc *i18n.Localizer, id domi18n.MessageID, enFallback string) string {
	if loc == nil || !loc.IsValid() {
		return enFallback
	}
	if text := loc.T(id); text != "" && text != string(id) {
		return text
	}
	return enFallback
}
