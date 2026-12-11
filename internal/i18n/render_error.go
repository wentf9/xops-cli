package i18n

import (
	"context"
	"errors"
	"fmt"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func (l *Localizer) RenderError(err error) string {
	if err == nil {
		return ""
	}
	if !l.IsValid() {
		return err.Error()
	}
	return domi18n.RenderErrorChain(err, domi18n.ErrorRenderHooks{
		RenderMessage:      l.Render,
		JoinCausal:         l.joinCausalSegments,
		RenderUnstructured: l.renderUnstructuredNode,
	})
}

func (l *Localizer) joinCausalSegments(head, tail string) string {
	tmpl, ok := l.lookupTemplate(domi18n.KeyCommonErrorJoin, false, 0)
	if !ok || tmpl == "" {
		tmpl = domi18n.CanonicalFallback(domi18n.KeyCommonErrorJoin)
	}
	return domi18n.FormatTemplate(tmpl, func(key string) (string, bool) {
		switch key {
		case "head":
			return head, true
		case "tail":
			return tail, true
		default:
			return "", false
		}
	})
}

func (l *Localizer) renderUnstructuredNode(err error, children []error) (string, error, bool) {
	if text, bareTarget, ok := l.renderDirectPanicError(err); ok {
		return text, bareTarget, true
	}
	if len(children) == 0 {
		return l.renderMappedLeafSentinel(err)
	}
	return "", nil, false
}

func (l *Localizer) renderDirectPanicError(err error) (string, error, bool) {
	pe, ok := any(err).(*conc.PanicError)
	if !ok {
		return "", nil, false
	}
	if pe == nil || pe.Value() == nil {
		return l.T(KeyConcTaskPanicked), conc.ErrTaskPanicked, true
	}
	return l.T(KeyConcPanic, domi18n.BoundStr("value", fmt.Sprint(pe.Value()))), nil, true
}

func (l *Localizer) renderMappedLeafSentinel(err error) (string, error, bool) {
	switch {
	case isExactLeafSentinel(err, context.Canceled):
		return l.T(KeyStdContextCanceled), context.Canceled, true
	case isExactLeafSentinel(err, context.DeadlineExceeded):
		return l.T(KeyStdDeadlineExceeded), context.DeadlineExceeded, true
	case isExactLeafSentinel(err, conc.ErrTaskPanicked):
		return l.T(KeyConcTaskPanicked), conc.ErrTaskPanicked, true
	default:
		return "", nil, false
	}
}

func isExactLeafSentinel(err, target error) bool {
	return err != nil && target != nil && errors.Is(err, target) && err.Error() == target.Error()
}
