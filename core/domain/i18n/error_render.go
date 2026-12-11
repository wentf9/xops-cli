package i18n

import "github.com/wentf9/xops-cli/core/domain/i18n/internal/errchain"

const (
	maxErrorRenderDepth = errchain.MaxRenderDepth
	maxErrorSuppressed  = errchain.MaxSuppressed
)

type ErrorRenderHooks struct {
	RenderMessage func(Message) string
	JoinCausal    func(head, tail string) string
	// RenderUnstructured handles non-LocalizableNode errors: handled=false falls through; handled=true with bareTarget!=nil allows suppression; bareTarget==nil is never suppressed.
	RenderUnstructured func(err error, children []error) (text string, bareTarget error, handled bool)
}

// CanonicalError renders canonical English; custom LocalizableNode.Error() methods should delegate here to match enLoc.RenderError.
func CanonicalError(err error) string {
	return RenderErrorChain(err, ErrorRenderHooks{})
}

// RenderErrorChain implements shared folding rules M1-M6: facade suppression propagation, bare-sentinel filtering, never suppressing contextual nodes,
// per-branch isolated suppression for errors.Join, exact-text leaf matching, and never calling .Error() on LocalizableNode (M6).
func RenderErrorChain(err error, hooks ErrorRenderHooks) string {
	var renderUnstructured func(error, []error) errchain.UnstructuredRender
	if hooks.RenderUnstructured != nil {
		renderUnstructured = func(e error, children []error) errchain.UnstructuredRender {
			text, bareTarget, handled := hooks.RenderUnstructured(e, children)
			if !handled {
				return errchain.UnstructuredRender{Kind: errchain.UnstructuredUnhandled}
			}
			if bareTarget != nil {
				return errchain.UnstructuredRender{Kind: errchain.UnstructuredBareSentinel, Text: text, BareTarget: bareTarget}
			}
			return errchain.UnstructuredRender{Kind: errchain.UnstructuredContextual, Text: text}
		}
	}
	return errchain.Render(err, errchain.Ops[Message]{
		Inspect:            inspectErrChainNode,
		RenderMessage:      hooks.RenderMessage,
		CanonicalMessage:   Message.Canonical,
		JoinCausal:         hooks.JoinCausal,
		RenderUnstructured: renderUnstructured,
	})
}

func inspectErrChainNode(err error) (errchain.NodeView[Message], bool, bool) {
	view, isNode, hasView := inspectLocalizable(err)
	if !hasView {
		return errchain.NodeView[Message]{}, isNode, false
	}
	return errchain.NodeView[Message]{
		Sentinel:            view.Sentinel,
		Message:             view.Message,
		HasMessage:          view.Message.IsValid(),
		Cause:               view.Cause,
		SuppressedSentinels: view.SuppressedSentinels,
		IsSentinel:          view.IsSentinel,
	}, true, true
}
