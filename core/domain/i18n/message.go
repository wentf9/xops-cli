package i18n

import (
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/i18n/internal/textalg"
)

const maxMessageIDBytes = textalg.MaxMessageIDBytes

//xops:failclosed
type MessageID string

const MessageIDInvalid MessageID = ""

func (id MessageID) IsValid() bool {
	return textalg.IsValidMessageID(string(id))
}

func (id MessageID) IsZero() bool {
	return id == MessageIDInvalid
}

func (id MessageID) String() string {
	return string(id)
}

//xops:opaque
//xops:failclosed
type Message struct {
	id       MessageID
	fallback string
	params   []Param
	count    int64
	hasCount bool
	depth    uint8
	valid    bool
}

func NewMessage(id MessageID, params ...Param) Message {
	return NewMessageWithFallback(id, CanonicalFallback(id), params...)
}

func NewMessageWithFallback(id MessageID, fallback string, params ...Param) Message {
	return buildMessage(id, fallback, false, 0, params)
}

func NewPluralMessage(id MessageID, count int64, params ...Param) Message {
	return NewPluralMessageWithFallback(id, CanonicalFallback(id), count, params...)
}

func NewPluralMessageWithFallback(id MessageID, fallback string, count int64, params ...Param) Message {
	return buildMessage(id, fallback, true, count, params)
}

func buildMessage(id MessageID, fallback string, hasCount bool, count int64, params []Param) Message {
	if !id.IsValid() || len(fallback) > MaxTemplateBytes || !utf8.ValidString(fallback) || len(params) > MaxMessageParams {
		return Message{}
	}
	cloned, depth, ok := cloneValidatedParams(params)
	if !ok {
		return Message{}
	}
	return Message{
		id:       id,
		fallback: fallback,
		params:   cloned,
		count:    count,
		hasCount: hasCount,
		depth:    depth,
		valid:    true,
	}
}

func cloneValidatedParams(params []Param) ([]Param, uint8, bool) {
	if len(params) == 0 {
		return nil, 0, true
	}
	out := make([]Param, 0, len(params))
	var maxDepth uint8
	for _, p := range params {
		if !p.IsValid() || hasParamKey(out, p.key) {
			return nil, 0, false
		}
		if p.kind == ParamKindMessage {
			childDepth := p.msgVal.depth + 1
			if childDepth > MaxMessageDepth {
				return nil, 0, false
			}
			if childDepth > maxDepth {
				maxDepth = childDepth
			}
		}
		out = append(out, p.clone())
	}
	return out, maxDepth, true
}

func hasParamKey(items []Param, key string) bool {
	for _, item := range items {
		if item.key == key {
			return true
		}
	}
	return false
}

func (m Message) IsValid() bool {
	return m.valid && m.id.IsValid() && m.depth <= MaxMessageDepth && len(m.params) <= MaxMessageParams
}

func (m Message) IsZero() bool {
	return !m.IsValid()
}

func (m Message) ID() MessageID {
	if !m.IsValid() {
		return MessageIDInvalid
	}
	return m.id
}

func (m Message) Fallback() string {
	if !m.IsValid() {
		return ""
	}
	return m.fallback
}

func (m Message) Count() (int64, bool) {
	if !m.IsValid() || !m.hasCount {
		return 0, false
	}
	return m.count, true
}

func (m Message) Depth() uint8 {
	if !m.IsValid() {
		return 0
	}
	return m.depth
}

func (m Message) ParamCount() int {
	if !m.IsValid() {
		return 0
	}
	return len(m.params)
}

func (m Message) Params() []Param {
	if !m.IsValid() || len(m.params) == 0 {
		return nil
	}
	out := make([]Param, len(m.params))
	for i, p := range m.params {
		out[i] = p.clone()
	}
	return out
}

func (m Message) ParamByKey(key string) (Param, bool) {
	if !m.IsValid() || key == "" {
		return Param{}, false
	}
	for _, p := range m.params {
		if p.key == key {
			return p.clone(), true
		}
	}
	return Param{}, false
}

func (m Message) Equal(o Message) bool {
	if !m.IsValid() || !o.IsValid() {
		return false
	}
	if m.id != o.id || m.fallback != o.fallback || m.hasCount != o.hasCount || m.depth != o.depth || len(m.params) != len(o.params) {
		return false
	}
	if m.hasCount && m.count != o.count {
		return false
	}
	for i := range m.params {
		if !m.params[i].Equal(o.params[i]) {
			return false
		}
	}
	return true
}

func (m Message) Canonical() string {
	if !m.IsValid() {
		return ""
	}
	if m.fallback == "" {
		return string(m.id)
	}
	return FormatTemplate(m.fallback, m.resolveCanonicalParam)
}

func (m Message) resolveCanonicalParam(key string) (string, bool) {
	for _, p := range m.params {
		if p.key == key {
			return p.FormatCanonical(), true
		}
	}
	if key == "count" && m.hasCount {
		return strconv.FormatInt(m.count, 10), true
	}
	return "", false
}

func (m Message) clone() Message {
	cp := m
	if len(m.params) > 0 {
		cp.params = make([]Param, len(m.params))
		for i, p := range m.params {
			cp.params[i] = p.clone()
		}
	}
	return cp
}

func FormatTemplate(tmpl string, resolve func(string) (string, bool)) string {
	return textalg.FormatTemplate(tmpl, resolve)
}

func ExtractPlaceholders(tmpl string) ([]string, error) {
	keys, errKind, badKey := textalg.ParsePlaceholderKeys(tmpl)
	switch errKind {
	case textalg.TemplateErrNone:
		return keys, nil
	case textalg.TemplateErrBadKey:
		return nil, fmt.Errorf("%w: invalid placeholder key %s", ErrInvalidTemplate, BoundDisplayText(badKey, MaxParamKeyBytes))
	case textalg.TemplateErrUnclosed:
		return nil, fmt.Errorf("%w: unclosed placeholder", ErrInvalidTemplate)
	case textalg.TemplateErrUnescaped:
		return nil, fmt.Errorf("%w: unescaped closing brace", ErrInvalidTemplate)
	default:
		return nil, ErrInvalidTemplate
	}
}
