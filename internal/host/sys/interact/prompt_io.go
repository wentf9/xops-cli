package interact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// promptLine 在互斥锁保护下按当前模式分派至自定义流或本机 TTY 执行单行交互采集。
func (i *Interaction) promptLine(ctx context.Context, prompt string, noEcho bool) ([]byte, error) {
	if !i.CanInteract() {
		return nil, ports.ErrInteractionUnavailable
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.streamMode {
		return i.promptStreamLine(ctx, prompt)
	}
	return promptTTYLineOS(ctx, i.inFile, i.outFile, i.allowDevTTY, prompt, noEcho)
}

func (i *Interaction) promptStreamLine(ctx context.Context, prompt string) ([]byte, error) {
	if _, err := io.WriteString(i.streamOut, prompt); err != nil {
		return nil, err
	}
	return readBoundedStreamLine(ctx, i.streamIn)
}

func readBoundedStreamLine(ctx context.Context, r io.Reader) ([]byte, error) {
	var out []byte
	var one [1]byte
	for {
		if err := ctx.Err(); err != nil {
			clear(out)
			return nil, err
		}
		n, err := r.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				return out, nil
			}
			if len(out) >= maxPromptLineBytes {
				clear(out)
				drainStreamToNewline(ctx, r)
				return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyInteractLineTooLong, i18n.Int("max", maxPromptLineBytes))
			}
			out = append(out, one[0])
		}
		if err != nil {
			return finishStreamLineOnErr(out, err)
		}
	}
}

func drainStreamToNewline(ctx context.Context, r io.Reader) {
	var one [1]byte
	for ctx.Err() == nil {
		n, err := r.Read(one[:])
		if (n > 0 && one[0] == '\n') || err != nil {
			return
		}
	}
}

func finishStreamLineOnErr(out []byte, err error) ([]byte, error) {
	if errors.Is(err, io.EOF) {
		if len(out) > 0 {
			return out, nil
		}
		return nil, ports.ErrInteractionCanceled
	}
	clear(out)
	return nil, err
}

func formatConfirmPrompt(loc *i18n.Localizer, req ports.ConfirmRequest) string {
	var b strings.Builder
	b.WriteString("[")
	b.WriteString(boundPromptSegment(localizeRiskLevel(loc, req.Risk()), maxInteractTitleBytes))
	b.WriteString("] ")
	if title := renderOptionalMessage(loc, req.TitleMessage(), req.Title(), maxInteractTitleBytes); title != "" {
		b.WriteString(title)
		b.WriteString(": ")
	}
	if subject := boundPromptSegment(req.Subject(), maxInteractTitleBytes); subject != "" {
		b.WriteString("(")
		b.WriteString(subject)
		b.WriteString(") ")
	}
	b.WriteString(renderOptionalMessage(loc, req.BodyMessage(), req.Message(), maxInteractBodyBytes))
	b.WriteString(" [y/N]: ")
	return b.String()
}

func formatApprovalPrompt(loc *i18n.Localizer, env security.ApprovalEnvelope, dig security.Digest) string {
	var b strings.Builder
	b.WriteString("[")
	b.WriteString(boundPromptSegment(localizeLabel(loc, i18n.KeyInteractApprovalBanner, "APPROVAL"), maxInteractTitleBytes))
	b.WriteString(" ")
	b.WriteString(boundPromptSegment(localizeRiskLevel(loc, env.Risk()), maxInteractTitleBytes))
	b.WriteString("] ")
	b.WriteString(security.SanitizePromptText(env.ScopeSummary()))
	b.WriteString(" (")
	b.WriteString(boundPromptSegment(localizeLabel(loc, i18n.KeyInteractApprovalDigestLabel, "digest"), maxInteractTitleBytes))
	b.WriteString("=")
	b.WriteString(security.SanitizePromptText(dig.String()))
	b.WriteString(") [approve/N]: ")
	return b.String()
}

func formatTextPrompt(
	loc *i18n.Localizer,
	titleMsg algebraic.Option[domi18n.Message],
	fallbackTitle string,
	subject string,
	bodyMsg algebraic.Option[domi18n.Message],
	fallbackBody string,
) string {
	var b strings.Builder
	if title := renderOptionalMessage(loc, titleMsg, fallbackTitle, maxInteractTitleBytes); title != "" {
		b.WriteString(title)
		b.WriteString(": ")
	}
	if cleanSubj := boundPromptSegment(subject, maxInteractTitleBytes); cleanSubj != "" {
		b.WriteString("(")
		b.WriteString(cleanSubj)
		b.WriteString(") ")
	}
	sanitized := renderOptionalMessage(loc, bodyMsg, fallbackBody, maxInteractBodyBytes)
	b.WriteString(sanitized)
	if !strings.HasSuffix(sanitized, " ") {
		b.WriteString(" ")
	}
	return b.String()
}

// renderOptionalMessage 渲染可选结构化提示消息并在渲染端执行脱敏与 UTF-8 安全字节截断；
// 渲染结果为空白时回退至受同上界约束的规范英文 fallback。
func renderOptionalMessage(loc *i18n.Localizer, opt algebraic.Option[domi18n.Message], fallback string, maxBytes int) string {
	if msg, ok := opt.Get(); ok && msg.IsValid() {
		if rendered := boundPromptSegment(loc.Render(msg), maxBytes); strings.TrimSpace(rendered) != "" {
			return rendered
		}
	}
	return boundPromptSegment(fallback, maxBytes)
}

// boundPromptSegment 对单段提示文本执行控制/Bidi 字符脱敏与按完整 UTF-8 rune 边界的字节封顶，
// 作为渲染端纵深防御（确保任意词库模板展开结果均安全、有效 UTF-8 且不超过 maxBytes）。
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

func trimLineEnding(raw []byte) []byte {
	return bytes.TrimRight(raw, "\r\n")
}
