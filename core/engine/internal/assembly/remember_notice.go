package assembly

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxRememberSubjectBytes = 128

func (o *RememberOrchestrator) confirmRemember(ctx context.Context, subject string, bodyMsg domi18n.Message) (bool, error) {
	if o.interaction == nil || !o.interaction.CanInteract() {
		return false, ports.ErrInteractionUnavailable
	}
	titleMsg := domi18n.NewMessage(domi18n.KeyUCEngineRememberTitle)
	req, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title: titleMsg.Canonical(), Prompt: bodyMsg.Canonical(), Subject: subject, AllowEmpty: true,
		TitleMessage: algebraic.Some(titleMsg), BodyMessage: algebraic.Some(bodyMsg),
	})
	if err != nil {
		return false, err
	}
	ans, err := o.interaction.PromptText(ctx, req)
	if err != nil {
		return false, err
	}
	norm := strings.ToLower(strings.TrimSpace(ans))
	return norm == "y" || norm == "yes", nil
}

func (o *RememberOrchestrator) handleConfirmFailure(ctx context.Context, subject string, err error) {
	if err == nil || errors.Is(err, ports.ErrInteractionCanceled) || errors.Is(err, context.Canceled) {
		return
	}
	o.emitWarnFailed(ctx, subject, err)
}

func (o *RememberOrchestrator) emitSavedNotice(ctx context.Context, nodeID, summary string) {
	msg := domi18n.NewMessage(domi18n.KeyUCEngineRememberSavedNotice, domi18n.BoundStr("node", nodeID), domi18n.BoundStr("summary", summary))
	o.deliverNotice(ctx, events.SeverityInfo, "auto_remember_saved", nodeID, msg)
}

func (o *RememberOrchestrator) emitWarnFailed(ctx context.Context, subject string, err error) {
	if err == nil {
		return
	}
	msg := domi18n.NewMessage(domi18n.KeyUCEngineRememberWarnFailed, domi18n.BoundStr("err", err.Error()))
	o.deliverNotice(ctx, events.SeverityWarn, "auto_remember_failed", subject, msg)
}

func (o *RememberOrchestrator) deliverNotice(ctx context.Context, sev events.Severity, code, subject string, msg domi18n.Message) {
	if o.onNotice != nil {
		o.onNotice(msg)
	}
	canonical := msg.Canonical()
	if o.diagSink != nil {
		if rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
			Level: ports.DiagnosticLevelMin, Scope: "engine.remember", HostLabel: subject, Message: canonical,
		}); err == nil {
			o.diagSink.Emit(ctx, rec)
		}
	}
	bus, _, _ := o.runtimeServices()
	if bus == nil || bus.IsClosed() || o.clock == nil {
		return
	}
	tid, err := security.ParseTraceID("engine-remember")
	if err != nil {
		return
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{TraceID: tid, OccurredAt: o.clock.Now().UTC().Round(0)})
	if err != nil {
		return
	}
	if ev, err := events.NewDiagnosticEvent(events.DiagnosticSpec{
		Meta: meta, Scope: events.DiagnosticScopeRuntime, Severity: sev,
		Code: code, Message: canonical, Attrs: map[string]string{"subject": subject},
	}); err == nil {
		_ = bus.Publish(ev)
	}
}

func buildCredPromptMessage(kind ports.VerifiedAuthKind, nodeID string) domi18n.Message {
	if kind == ports.VerifiedAuthKeyPassphrase {
		return domi18n.NewMessage(domi18n.KeyUCEngineRememberCredPrompt, domi18n.Str("kind", "key_passphrase"), domi18n.BoundStr("node", nodeID))
	}
	return domi18n.NewMessage(domi18n.KeyUCEngineRememberCredPrompt, domi18n.Str("kind", "password"), domi18n.BoundStr("node", nodeID))
}

func buildPrivPromptMessage(method ports.PrivilegeMethod, nodeID string) domi18n.Message {
	switch method {
	case ports.PrivilegeMethodSudo:
		return domi18n.NewMessage(domi18n.KeyUCEngineRememberPrivPrompt, domi18n.Str("method", "sudo"), domi18n.BoundStr("node", nodeID))
	case ports.PrivilegeMethodSu:
		return domi18n.NewMessage(domi18n.KeyUCEngineRememberPrivPrompt, domi18n.Str("method", "su"), domi18n.BoundStr("node", nodeID))
	case ports.PrivilegeMethodDoas:
		return domi18n.NewMessage(domi18n.KeyUCEngineRememberPrivPrompt, domi18n.Str("method", "doas"), domi18n.BoundStr("node", nodeID))
	default:
		return domi18n.NewMessage(domi18n.KeyUCEngineRememberPrivPrompt, domi18n.Str("method", "privilege"), domi18n.BoundStr("node", nodeID))
	}
}

func rememberAuthSummary(kind ports.VerifiedAuthKind) string {
	if kind == ports.VerifiedAuthKeyPassphrase {
		return "key_passphrase"
	}
	return "password"
}

func formatRememberTargetLabel(user option.Username, ep netaddr.Endpoint, fallback string) string {
	u, e := strings.TrimSpace(user.String()), strings.TrimSpace(ep.String())
	if u != "" && e != "" {
		return boundUserEndpointLabel(u, e, maxRememberSubjectBytes)
	}
	if e != "" {
		return domi18n.BoundDisplayText(e, maxRememberSubjectBytes)
	}
	if u != "" {
		return domi18n.BoundDisplayText(u, maxRememberSubjectBytes)
	}
	return domi18n.BoundDisplayText(strings.TrimSpace(fallback), maxRememberSubjectBytes)
}

func boundUserEndpointLabel(user, ep string, maxBytes int) string {
	raw := user + "@" + ep
	if len(raw) <= maxBytes {
		return raw
	}
	prefix := user + "@..."
	if rem := maxBytes - len(prefix); rem > 0 {
		start := len(ep) - rem
		for start < len(ep) && !utf8.RuneStart(ep[start]) {
			start++
		}
		if start < len(ep) {
			return prefix + ep[start:]
		}
	}
	return domi18n.BoundDisplayText(raw, maxBytes)
}

func resolvePrivilegeTargetLabel(entry *rememberOpEntry, fallback string) string {
	if entry != nil && entry.resolved.IsValid() {
		if leaf, ok := entry.resolved.Plan().Target(); ok && leaf.IsValid() {
			return formatRememberTargetLabel(leaf.Username(), leaf.Endpoint(), fallback)
		}
	}
	return domi18n.BoundDisplayText(strings.TrimSpace(fallback), maxRememberSubjectBytes)
}
