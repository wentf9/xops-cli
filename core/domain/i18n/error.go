package i18n

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/i18n/internal/errchain"
	"github.com/wentf9/xops-cli/core/domain/i18n/internal/textalg"
)

const (
	maxErrorInspectNodes     = 64
	degradedParamPlaceholder = "<invalid>"
)

type ErrorNode struct {
	Sentinel            error
	Message             Message
	Cause               error
	SuppressedSentinels []error
	IsSentinel          bool
}

type LocalizableNode interface {
	LocalizableView() ErrorNode
}

func InspectNode(err error) (ErrorNode, bool) {
	view, _, hasView := inspectLocalizable(err)
	return view, hasView
}

func inspectLocalizable(err error) (ErrorNode, bool, bool) {
	if err == nil {
		return ErrorNode{}, false, false
	}
	node, ok := any(err).(LocalizableNode)
	if !ok {
		return ErrorNode{}, false, false
	}
	if node == nil {
		return ErrorNode{}, true, false
	}
	view := node.LocalizableView()
	if !view.Message.IsValid() && view.Sentinel == nil && view.Cause == nil {
		return ErrorNode{}, true, false
	}
	return view, true, true
}

func UnwrapDirect(err error) []error {
	return errchain.UnwrapDirect(err)
}

//xops:opaque
//xops:failclosed
type Error struct {
	sentinel            error
	msg                 Message
	cause               error
	suppressedSentinels []error
	isSentinel          bool
	valid               bool
}

func Sentinel(id MessageID) error {
	return SentinelWithFallback(id, CanonicalFallback(id))
}

func SentinelWithFallback(id MessageID, fallback string) error {
	msg := ensureErrorMessage(id, fallback, nil)
	return &Error{msg: msg, isSentinel: id.IsValid() && msg.IsValid() && msg.ID() == id, valid: true}
}

func NewErrorWithFallback(sentinel, cause error, id MessageID, fallback string, params ...Param) error {
	return &Error{sentinel: sentinel, msg: ensureErrorMessage(id, fallback, params), cause: cause, valid: true}
}

func E(id MessageID, params ...Param) error {
	return NewErrorWithFallback(nil, nil, id, CanonicalFallback(id), params...)
}

func EF(sentinel error, id MessageID, params ...Param) error {
	return NewErrorWithFallback(sentinel, nil, id, CanonicalFallback(id), params...)
}

func Wrap(cause error, id MessageID, params ...Param) error {
	return NewErrorWithFallback(nil, cause, id, CanonicalFallback(id), params...)
}

func WrapS(sentinel, cause error, id MessageID, params ...Param) error {
	return NewErrorWithFallback(sentinel, cause, id, CanonicalFallback(id), params...)
}

// WrapSentinel maps cause to facade sentinel; replaced sentinels suppress duplicate rendering only and are excluded from Unwrap() so errors.Is is not polluted.
func WrapSentinel(sentinel, cause error, replaced ...error) error {
	if sentinel == nil && cause == nil {
		return E(KeyCommonInvalidArgument)
	}
	suppressed := errchain.FilterNonNil(replaced)
	if len(suppressed) > maxErrorSuppressed {
		suppressed = suppressed[:maxErrorSuppressed]
	}
	return &Error{sentinel: sentinel, cause: cause, suppressedSentinels: suppressed, valid: true}
}

func WrapSentinelDetail(sentinel, cause error, detail string, replaced ...error) error {
	bounded, ok := textalg.BoundNonBlankText(detail, MaxParamStringBytes)
	if !ok {
		return WrapSentinel(sentinel, cause, replaced...)
	}
	inner := NewErrorWithFallback(nil, cause, keyCommonDetail, CanonicalFallback(keyCommonDetail), BoundStr("detail", bounded))
	return WrapSentinel(sentinel, inner, replaced...)
}

func DynamicDetailError(detail string) error {
	bounded, ok := textalg.BoundNonBlankText(detail, MaxParamStringBytes)
	if !ok {
		return E(KeyCommonInternalError)
	}
	return NewErrorWithFallback(nil, nil, keyCommonDetail, CanonicalFallback(keyCommonDetail), BoundStr("detail", bounded))
}

func ensureErrorMessage(id MessageID, fallback string, params []Param) Message {
	return ensureClosedMessage(id, fallback, false, 0, params, MaxMessageDepth)
}

func ensureClosedMessage(id MessageID, fallback string, hasCount bool, count int64, params []Param, remDepth uint8) Message {
	if !id.IsValid() {
		return NewMessage(KeyCommonInvalidArgument)
	}
	safeFallback := textalg.SanitizeTemplate(fallback)
	if m := buildMessage(id, safeFallback, hasCount, count, params); m.IsValid() && !hasMissingErrorPlaceholder(m, remDepth) {
		return m
	}
	salvaged, ok := salvageErrorParams(safeFallback, hasCount, params, remDepth)
	if !ok {
		return NewMessage(KeyCommonInvalidArgument)
	}
	if m := buildMessage(id, safeFallback, hasCount, count, salvaged); m.IsValid() {
		return m
	}
	return NewMessage(KeyCommonInvalidArgument)
}

func hasMissingErrorPlaceholder(m Message, remDepth uint8) bool {
	if !m.IsValid() || hasTopLevelMissingPlaceholder(m) {
		return true
	}
	for _, p := range m.params {
		if p.kind != ParamKindMessage {
			continue
		}
		if remDepth == 0 || p.msgVal == nil || hasMissingErrorPlaceholder(*p.msgVal, remDepth-1) {
			return true
		}
	}
	return false
}

func hasTopLevelMissingPlaceholder(m Message) bool {
	if !strings.ContainsRune(m.fallback, '{') {
		return false
	}
	return textalg.HasMissingPlaceholder(m.fallback, func(key string) bool {
		return hasParamKey(m.params, key) || (key == "count" && m.hasCount)
	})
}

func salvageErrorParams(fallback string, hasCount bool, params []Param, remDepth uint8) ([]Param, bool) {
	required := textalg.CollectFormatPlaceholderKeys(fallback)
	if hasCount && len(required) > 0 {
		required = slices.DeleteFunc(required, func(k string) bool { return k == "count" })
	}
	if len(required) > MaxMessageParams {
		return nil, false
	}
	out := make([]Param, 0, min(max(len(params), len(required)), MaxMessageParams))
	out = appendSalvagedParams(out, params, required, true, remDepth)
	for _, k := range required {
		if !hasParamKey(out, k) {
			out = append(out, Str(k, degradedParamPlaceholder))
		}
	}
	out = appendSalvagedParams(out, params, nil, false, remDepth)
	return out, true
}

func appendSalvagedParams(out, params []Param, required []string, requiredOnly bool, remDepth uint8) []Param {
	for _, p := range params {
		if len(out) >= MaxMessageParams {
			break
		}
		if !p.IsValid() || hasParamKey(out, p.key) || (requiredOnly && !slices.Contains(required, p.key)) {
			continue
		}
		if normalized, ok := normalizeSalvagedParam(p, remDepth); ok {
			out = append(out, normalized)
		}
	}
	return out
}

func normalizeSalvagedParam(p Param, remDepth uint8) (Param, bool) {
	if p.kind != ParamKindMessage {
		return p, true
	}
	if p.msgVal == nil || !p.msgVal.IsValid() {
		return Param{}, false
	}
	if remDepth == 0 {
		rebuilt := Msg(p.key, NewMessage(KeyCommonInvalidArgument))
		return rebuilt, rebuilt.IsValid()
	}
	if !hasMissingErrorPlaceholder(*p.msgVal, remDepth-1) {
		return p, true
	}
	closed := ensureClosedMessage(p.msgVal.id, p.msgVal.fallback, p.msgVal.hasCount, p.msgVal.count, p.msgVal.params, remDepth-1)
	rebuilt := Msg(p.key, closed)
	if !rebuilt.IsValid() {
		rebuilt = Msg(p.key, NewMessage(KeyCommonInvalidArgument))
	}
	return rebuilt, rebuilt.IsValid()
}

func (e *Error) Error() string {
	if e == nil || !e.valid {
		return ""
	}
	return CanonicalError(e)
}

func (e *Error) LocalizableView() ErrorNode {
	if e == nil || !e.valid {
		return ErrorNode{}
	}
	return ErrorNode{
		Sentinel:            e.sentinel,
		Message:             e.msg.clone(),
		Cause:               e.cause,
		SuppressedSentinels: slices.Clone(e.suppressedSentinels),
		IsSentinel:          e.isSentinel,
	}
}

func (e *Error) Unwrap() []error {
	if e == nil || !e.valid {
		return nil
	}
	switch {
	case e.sentinel != nil && e.cause != nil:
		return []error{e.sentinel, e.cause}
	case e.sentinel != nil:
		return []error{e.sentinel}
	case e.cause != nil:
		return []error{e.cause}
	default:
		return nil
	}
}

// Is matches sentinels by MessageID (both IsSentinel==true) so re-exported or synonymous sentinels match reliably under errors.Is.
func (e *Error) Is(target error) bool {
	if e == nil || !e.valid || !e.isSentinel || !e.msg.IsValid() || target == nil {
		return false
	}
	view, ok := InspectNode(target)
	return ok && view.IsSentinel && view.Message.IsValid() && view.Message.id == e.msg.id
}

func ErrorID(err error) (MessageID, bool) {
	return errchain.FindFirst(err, maxErrorInspectNodes, inspectNodeMessageID)
}

func HasErrorID(err error, target MessageID) bool {
	if err == nil || !target.IsValid() {
		return false
	}
	_, ok := errchain.FindFirst(err, maxErrorInspectNodes, func(cur error) (struct{}, bool) {
		if matchesNodeMessageID(cur, target) {
			return struct{}{}, true
		}
		return struct{}{}, false
	})
	return ok
}

func matchesNodeMessageID(cur error, target MessageID) bool {
	view, ok := InspectNode(cur)
	if !ok {
		return false
	}
	if view.Message.IsValid() && view.Message.ID() == target {
		return true
	}
	if view.Sentinel != nil {
		if sv, sok := InspectNode(view.Sentinel); sok && sv.Message.IsValid() && sv.Message.ID() == target {
			return true
		}
	}
	return false
}

func inspectNodeMessageID(cur error) (MessageID, bool) {
	view, ok := InspectNode(cur)
	if !ok {
		return MessageIDInvalid, false
	}
	if view.Message.IsValid() {
		return view.Message.ID(), true
	}
	if view.Sentinel != nil {
		if sv, sok := InspectNode(view.Sentinel); sok && sv.Message.IsValid() {
			return sv.Message.ID(), true
		}
	}
	return MessageIDInvalid, false
}
