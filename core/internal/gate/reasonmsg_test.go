package gate

import (
	"errors"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func TestBlockedCommandReasonProjectionAndCanonicalVerbatim(t *testing.T) {
	const raw = "command matched blocked pattern"

	if got := domi18n.CanonicalFallback(domi18n.KeyGateReasonBlockedCommand); got != raw {
		t.Fatalf("CanonicalFallback(KeyGateReasonBlockedCommand) = %q，期望逐字节等于 %q", got, raw)
	}
	msg, ok := projectReasonMessage(raw)
	if !ok || !msg.IsValid() || msg.ID() != domi18n.KeyGateReasonBlockedCommand || msg.Canonical() != raw {
		t.Fatalf("projectReasonMessage(%q) = (%v, %v)，期望 id=%s canonical=%q", raw, msg, ok, domi18n.KeyGateReasonBlockedCommand, raw)
	}
	trimmed, okTrim := projectReasonMessage(" \t" + raw + "\n")
	if !okTrim || trimmed.ID() != domi18n.KeyGateReasonBlockedCommand || trimmed.Canonical() != raw {
		t.Fatalf("projectReasonMessage(trimmed) 未精确命中 KeyGateReasonBlockedCommand: (%v, %v)", trimmed, okTrim)
	}
	param := reasonParam("reason", raw, domi18n.KeyGateReasonGuardrailDenied)
	nested, okMsg := param.MessageVal()
	if param.Kind() != domi18n.ParamKindMessage || !okMsg || nested.ID() != domi18n.KeyGateReasonBlockedCommand || nested.Canonical() != raw {
		t.Fatalf("reasonParam(%q) 期望嵌套 KeyGateReasonBlockedCommand，实际 kind=%v nested=%v", raw, param.Kind(), nested)
	}

	sentinel := domi18n.Sentinel(domi18n.KeyGateAuthorizationDenied)
	err := reasonErrorForSentinel(sentinel, raw, domi18n.KeyGateReasonGuardrailDenied)
	if !errors.Is(err, sentinel) {
		t.Fatalf("reasonErrorForSentinel 未保留哨兵: %v", err)
	}
	view, okView := domi18n.InspectNode(err)
	if !okView || view.Cause == nil {
		t.Fatalf("reasonErrorForSentinel 缺少结构化原因节点: %v", err)
	}
	inner, okInner := domi18n.InspectNode(view.Cause)
	if !okInner || inner.Message.ID() != domi18n.KeyGateReasonBlockedCommand {
		t.Fatalf("内层原因消息 ID = %v，期望 %s", inner.Message.ID(), domi18n.KeyGateReasonBlockedCommand)
	}
	wantText := sentinel.Error() + ": " + raw
	if err.Error() != wantText || domi18n.CanonicalError(err) != wantText {
		t.Fatalf("规范英文渲染不匹配: err=%q canonical=%q want=%q", err.Error(), domi18n.CanonicalError(err), wantText)
	}
}
