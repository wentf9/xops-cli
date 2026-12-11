package errchain

import (
	"errors"
	"strings"
)

const (
	MaxRenderDepth = 64
	MaxSuppressed  = 32
	MaxVisitNodes  = 256
)

type NodeView[M any] struct {
	Sentinel            error
	Message             M
	HasMessage          bool
	Cause               error
	SuppressedSentinels []error
	IsSentinel          bool
}

type UnstructuredRenderKind uint8

const (
	UnstructuredUnhandled UnstructuredRenderKind = iota
	UnstructuredBareSentinel
	UnstructuredContextual
)

type UnstructuredRender struct {
	Kind       UnstructuredRenderKind
	Text       string
	BareTarget error
}

type Ops[M any] struct {
	Inspect            func(error) (view NodeView[M], isNode, hasView bool)
	RenderMessage      func(M) string
	CanonicalMessage   func(M) string
	JoinCausal         func(head, tail string) string
	RenderUnstructured func(err error, children []error) UnstructuredRender
}

type singleUnwrapper interface {
	Unwrap() error
}

type multiUnwrapper interface {
	Unwrap() []error
}

func UnwrapDirect(err error) []error {
	if err == nil {
		return nil
	}
	if u, ok := any(err).(multiUnwrapper); ok && u != nil {
		return FilterNonNil(u.Unwrap())
	}
	if u, ok := any(err).(singleUnwrapper); ok && u != nil {
		if child := u.Unwrap(); child != nil {
			return []error{child}
		}
	}
	return nil
}

func FilterNonNil(raw []error) []error {
	if len(raw) == 0 {
		return nil
	}
	out := make([]error, 0, len(raw))
	for _, item := range raw {
		if item != nil {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func FindFirst[T any](err error, maxNodes int, match func(error) (T, bool)) (T, bool) {
	var zero T
	if err == nil || maxNodes <= 0 || match == nil {
		return zero, false
	}
	queue := []error{err}
	for visited := 0; len(queue) > 0 && visited < maxNodes; visited++ {
		cur := queue[0]
		queue = queue[1:]
		if val, ok := match(cur); ok {
			return val, true
		}
		queue = append(queue, UnwrapDirect(cur)...)
	}
	return zero, false
}

func Render[M any](err error, ops Ops[M]) string {
	if err == nil {
		return ""
	}
	r := renderer[M]{ops: ops}
	return r.renderBranch(err, nil, 0)
}

func IsExactLeafSentinel[M any](err, target error, ops Ops[M]) bool {
	if err == nil || target == nil {
		return false
	}
	targetText, ok := bareSentinelLeafText(target, ops)
	if !ok {
		return false
	}
	return errors.Is(err, target) && err.Error() == targetText
}

type renderer[M any] struct {
	ops    Ops[M]
	visits int
}

func (r *renderer[M]) renderBranch(err error, suppressed []error, depth int) string {
	if err == nil {
		return ""
	}
	segments := r.collectSegments(err, suppressed, depth, nil)
	segments = collapseAdjacentDuplicates(segments)
	if len(segments) == 0 {
		return ""
	}
	return r.joinSegments(segments)
}

func (r *renderer[M]) collectSegments(err error, suppressed []error, depth int, acc []string) []string {
	if err == nil {
		return acc
	}
	if r.ops.Inspect != nil {
		if view, isNode, hasView := r.ops.Inspect(err); isNode {
			if !hasView {
				return acc
			}
			if depth >= MaxRenderDepth || r.visits >= MaxVisitNodes {
				return r.collectStructuredAtLimit(err, view, suppressed, acc)
			}
			r.visits++
			return r.collectStructured(err, view, suppressed, depth, acc)
		}
	}
	if depth >= MaxRenderDepth || r.visits >= MaxVisitNodes {
		return appendNonEmpty(acc, err.Error())
	}
	r.visits++
	return r.collectUnstructured(err, suppressed, depth, acc)
}

func (r *renderer[M]) collectStructuredAtLimit(orig error, view NodeView[M], suppressed []error, acc []string) []string {
	if !view.HasMessage {
		return acc
	}
	if view.IsSentinel && matchesAnySentinel(orig, suppressed) {
		return acc
	}
	return appendNonEmpty(acc, r.renderMessage(view.Message))
}

func (r *renderer[M]) collectStructured(orig error, view NodeView[M], suppressed []error, depth int, acc []string) []string {
	if !view.HasMessage && view.Sentinel != nil {
		if !matchesAnySentinel(view.Sentinel, suppressed) {
			acc = appendNonEmpty(acc, r.renderBranch(view.Sentinel, suppressed, depth+1))
		}
		if view.Cause != nil {
			next := mergeSuppressed(suppressed, view.Sentinel, view.SuppressedSentinels...)
			acc = r.collectSegments(view.Cause, next, depth+1, acc)
		}
		return acc
	}
	if view.HasMessage {
		if !view.IsSentinel || !matchesAnySentinel(orig, suppressed) {
			acc = appendNonEmpty(acc, r.renderMessage(view.Message))
		}
	}
	if view.Cause != nil {
		next := mergeSuppressed(suppressed, nil, view.SuppressedSentinels...)
		acc = r.collectSegments(view.Cause, next, depth+1, acc)
	}
	return acc
}

func (r *renderer[M]) collectUnstructured(err error, suppressed []error, depth int, acc []string) []string {
	children := UnwrapDirect(err)
	if r.ops.RenderUnstructured != nil {
		res := r.ops.RenderUnstructured(err, children)
		switch res.Kind {
		case UnstructuredBareSentinel:
			if res.BareTarget != nil && matchesAnySentinel(res.BareTarget, suppressed) {
				return acc
			}
			return appendNonEmpty(acc, res.Text)
		case UnstructuredContextual:
			return appendNonEmpty(acc, res.Text)
		}
	}
	if len(children) > 0 && matchesJoinedErrorText(err, children) {
		if len(children) == 1 {
			return r.collectSegments(children[0], suppressed, depth+1, acc)
		}
		return appendNonEmpty(acc, r.renderJoinedErrors(children, suppressed, depth))
	}
	if len(children) == 0 && r.matchesExactLeafSentinel(err, suppressed) {
		return acc
	}
	return appendNonEmpty(acc, err.Error())
}

func (r *renderer[M]) renderJoinedErrors(children []error, suppressed []error, depth int) string {
	parts := make([]string, 0, len(children))
	for _, child := range children {
		if rendered := r.renderBranch(child, suppressed, depth+1); rendered != "" {
			parts = append(parts, rendered)
		}
	}
	return strings.Join(parts, "\n")
}

func (r *renderer[M]) renderMessage(msg M) string {
	if r.ops.RenderMessage != nil {
		return r.ops.RenderMessage(msg)
	}
	if r.ops.CanonicalMessage != nil {
		return r.ops.CanonicalMessage(msg)
	}
	return ""
}

func (r *renderer[M]) joinSegments(segments []string) string {
	if len(segments) == 0 {
		return ""
	}
	out := segments[0]
	for _, seg := range segments[1:] {
		out = r.joinTwo(out, seg)
	}
	return out
}

func (r *renderer[M]) joinTwo(head, tail string) string {
	if head == "" {
		return tail
	}
	if tail == "" || tail == head {
		return head
	}
	if r.ops.JoinCausal != nil {
		return r.ops.JoinCausal(head, tail)
	}
	return head + ": " + tail
}

func (r *renderer[M]) matchesExactLeafSentinel(err error, suppressed []error) bool {
	if err == nil || len(suppressed) == 0 {
		return false
	}
	for _, s := range suppressed {
		if IsExactLeafSentinel(err, s, r.ops) {
			return true
		}
	}
	return false
}

func bareSentinelLeafText[M any](target error, ops Ops[M]) (string, bool) {
	if ops.Inspect != nil {
		if view, isNode, hasView := ops.Inspect(target); isNode {
			if hasView && view.IsSentinel && view.HasMessage && view.Cause == nil && view.Sentinel == nil && ops.CanonicalMessage != nil {
				return ops.CanonicalMessage(view.Message), true
			}
			return "", false
		}
	}
	if len(UnwrapDirect(target)) != 0 {
		return "", false
	}
	return target.Error(), true
}

func mergeSuppressed(base []error, primary error, extras ...error) []error {
	if len(base) >= MaxSuppressed || (primary == nil && len(extras) == 0) {
		return base
	}
	out := make([]error, len(base), min(len(base)+1+len(extras), MaxSuppressed))
	copy(out, base)
	out = appendUniqueSuppressed(out, primary)
	for _, item := range extras {
		if len(out) >= MaxSuppressed {
			break
		}
		out = appendUniqueSuppressed(out, item)
	}
	if len(out) == len(base) {
		return base
	}
	return out
}

func appendUniqueSuppressed(out []error, candidate error) []error {
	if candidate == nil || len(out) >= MaxSuppressed {
		return out
	}
	for _, existing := range out {
		if errors.Is(candidate, existing) && errors.Is(existing, candidate) {
			return out
		}
	}
	return append(out, candidate)
}

func matchesAnySentinel(err error, suppressed []error) bool {
	if err == nil {
		return false
	}
	for _, s := range suppressed {
		if s != nil && errors.Is(err, s) {
			return true
		}
	}
	return false
}

func matchesJoinedErrorText(err error, children []error) bool {
	return len(children) > 0 && err.Error() == joinChildErrorTexts(children)
}

func joinChildErrorTexts(children []error) string {
	texts := make([]string, len(children))
	for i, child := range children {
		texts[i] = child.Error()
	}
	return strings.Join(texts, "\n")
}

func appendNonEmpty(acc []string, s string) []string {
	if s == "" {
		return acc
	}
	return append(acc, s)
}

func collapseAdjacentDuplicates(segments []string) []string {
	if len(segments) <= 1 {
		return segments
	}
	out := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		if len(out) > 0 && out[len(out)-1] == seg {
			continue
		}
		out = append(out, seg)
	}
	return out
}
