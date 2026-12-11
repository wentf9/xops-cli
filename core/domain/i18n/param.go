package i18n

import (
	"math"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/i18n/internal/textalg"
)

const (
	MaxMessageDepth     uint8 = 4
	MaxMessageParams          = 16
	MaxParamKeyBytes          = textalg.MaxParamKeyBytes
	MaxParamStringBytes       = 4096
	MaxTemplateBytes          = textalg.MaxTemplateBytes
	MaxFloatPrec              = 15
)

//xops:opaque
//xops:failclosed
type ParamKind uint8

const (
	ParamKindInvalid  ParamKind = 0
	ParamKindString   ParamKind = 1
	ParamKindInt64    ParamKind = 2
	ParamKindUint64   ParamKind = 3
	ParamKindFloat64  ParamKind = 4
	ParamKindBool     ParamKind = 5
	ParamKindDuration ParamKind = 6
	ParamKindMessage  ParamKind = 7
)

func (k ParamKind) IsValid() bool {
	return k >= ParamKindString && k <= ParamKindMessage
}

func (k ParamKind) IsZero() bool {
	return k == ParamKindInvalid
}

func (k ParamKind) String() string {
	switch k {
	case ParamKindString:
		return "string"
	case ParamKindInt64:
		return "int64"
	case ParamKindUint64:
		return "uint64"
	case ParamKindFloat64:
		return "float64"
	case ParamKindBool:
		return "bool"
	case ParamKindDuration:
		return "duration"
	case ParamKindMessage:
		return "message"
	default:
		return "invalid"
	}
}

//xops:opaque
//xops:failclosed
type Param struct {
	key       string
	kind      ParamKind
	strVal    string
	intVal    int64
	uintVal   uint64
	floatVal  float64
	floatPrec int
	boolVal   bool
	durNanos  int64
	msgVal    *Message
	valid     bool
}

func Str(k, v string) Param {
	if !textalg.IsValidParamKey(k) || len(v) > MaxParamStringBytes || !utf8.ValidString(v) {
		return Param{}
	}
	return Param{key: k, kind: ParamKindString, strVal: v, valid: true}
}

func BoundStr(k, v string) Param {
	if !textalg.IsValidParamKey(k) {
		return Param{}
	}
	return Param{
		key:    k,
		kind:   ParamKindString,
		strVal: BoundDisplayText(v, MaxParamStringBytes),
		valid:  true,
	}
}

func Int(k string, v int) Param {
	return Int64(k, int64(v))
}

func Int64(k string, v int64) Param {
	if !textalg.IsValidParamKey(k) {
		return Param{}
	}
	return Param{key: k, kind: ParamKindInt64, intVal: v, valid: true}
}

func Uint64(k string, v uint64) Param {
	if !textalg.IsValidParamKey(k) {
		return Param{}
	}
	return Param{key: k, kind: ParamKindUint64, uintVal: v, valid: true}
}

func Float(k string, v float64, prec int) Param {
	if !textalg.IsValidParamKey(k) || math.IsNaN(v) || math.IsInf(v, 0) || prec < -1 || prec > MaxFloatPrec {
		return Param{}
	}
	if v == 0 {
		v = 0
	}
	return Param{key: k, kind: ParamKindFloat64, floatVal: v, floatPrec: prec, valid: true}
}

func Bool(k string, v bool) Param {
	if !textalg.IsValidParamKey(k) {
		return Param{}
	}
	return Param{key: k, kind: ParamKindBool, boolVal: v, valid: true}
}

func Dur(k string, d time.Duration) Param {
	return DurNanos(k, int64(d))
}

func DurNanos(k string, nanos int64) Param {
	if !textalg.IsValidParamKey(k) {
		return Param{}
	}
	return Param{key: k, kind: ParamKindDuration, durNanos: nanos, valid: true}
}

func Msg(k string, m Message) Param {
	if !textalg.IsValidParamKey(k) || !m.IsValid() || m.depth >= MaxMessageDepth {
		return Param{}
	}
	cloned := m.clone()
	return Param{key: k, kind: ParamKindMessage, msgVal: &cloned, valid: true}
}

func (p Param) IsValid() bool {
	if !p.valid || !p.kind.IsValid() || !textalg.IsValidParamKey(p.key) {
		return false
	}
	switch p.kind {
	case ParamKindString:
		return len(p.strVal) <= MaxParamStringBytes && utf8.ValidString(p.strVal)
	case ParamKindFloat64:
		return !math.IsNaN(p.floatVal) && !math.IsInf(p.floatVal, 0) &&
			p.floatPrec >= -1 && p.floatPrec <= MaxFloatPrec &&
			!(p.floatVal == 0 && math.Signbit(p.floatVal))
	case ParamKindMessage:
		return p.msgVal != nil && p.msgVal.IsValid() && p.msgVal.depth < MaxMessageDepth
	default:
		return true
	}
}

func (p Param) IsZero() bool {
	return !p.IsValid()
}

func (p Param) Key() string {
	if !p.IsValid() {
		return ""
	}
	return p.key
}

func (p Param) Kind() ParamKind {
	if !p.IsValid() {
		return ParamKindInvalid
	}
	return p.kind
}

func (p Param) StringVal() (string, bool) {
	if !p.IsValid() || p.kind != ParamKindString {
		return "", false
	}
	return p.strVal, true
}

func (p Param) Int64Val() (int64, bool) {
	if !p.IsValid() || p.kind != ParamKindInt64 {
		return 0, false
	}
	return p.intVal, true
}

func (p Param) Uint64Val() (uint64, bool) {
	if !p.IsValid() || p.kind != ParamKindUint64 {
		return 0, false
	}
	return p.uintVal, true
}

func (p Param) Float64Val() (float64, bool) {
	if !p.IsValid() || p.kind != ParamKindFloat64 {
		return 0, false
	}
	return p.floatVal, true
}

func (p Param) FloatPrec() (int, bool) {
	if !p.IsValid() || p.kind != ParamKindFloat64 {
		return 0, false
	}
	return p.floatPrec, true
}

func (p Param) BoolVal() (bool, bool) {
	if !p.IsValid() || p.kind != ParamKindBool {
		return false, false
	}
	return p.boolVal, true
}

func (p Param) DurationVal() (time.Duration, bool) {
	if !p.IsValid() || p.kind != ParamKindDuration {
		return 0, false
	}
	return time.Duration(p.durNanos), true
}

func (p Param) DurationNanos() (int64, bool) {
	if !p.IsValid() || p.kind != ParamKindDuration {
		return 0, false
	}
	return p.durNanos, true
}

func (p Param) MessageVal() (Message, bool) {
	if !p.IsValid() || p.kind != ParamKindMessage || p.msgVal == nil {
		return Message{}, false
	}
	return p.msgVal.clone(), true
}

func (p Param) Equal(o Param) bool {
	if !p.IsValid() || !o.IsValid() || p.key != o.key || p.kind != o.kind {
		return false
	}
	switch p.kind {
	case ParamKindString:
		return p.strVal == o.strVal
	case ParamKindInt64:
		return p.intVal == o.intVal
	case ParamKindUint64:
		return p.uintVal == o.uintVal
	case ParamKindFloat64:
		return p.floatPrec == o.floatPrec && math.Float64bits(p.floatVal) == math.Float64bits(o.floatVal)
	case ParamKindBool:
		return p.boolVal == o.boolVal
	case ParamKindDuration:
		return p.durNanos == o.durNanos
	case ParamKindMessage:
		return p.msgVal != nil && o.msgVal != nil && p.msgVal.Equal(*o.msgVal)
	default:
		return false
	}
}

func (p Param) FormatCanonical() string {
	if !p.IsValid() {
		return ""
	}
	switch p.kind {
	case ParamKindString:
		return p.strVal
	case ParamKindInt64:
		return strconv.FormatInt(p.intVal, 10)
	case ParamKindUint64:
		return strconv.FormatUint(p.uintVal, 10)
	case ParamKindFloat64:
		if p.floatPrec < 0 {
			return strconv.FormatFloat(p.floatVal, 'g', -1, 64)
		}
		return strconv.FormatFloat(p.floatVal, 'f', p.floatPrec, 64)
	case ParamKindBool:
		return strconv.FormatBool(p.boolVal)
	case ParamKindDuration:
		return time.Duration(p.durNanos).String()
	case ParamKindMessage:
		return p.msgVal.Canonical()
	default:
		return ""
	}
}

func (p Param) clone() Param {
	cp := p
	if p.msgVal != nil {
		mc := p.msgVal.clone()
		cp.msgVal = &mc
	}
	return cp
}

func BoundDisplayText(raw string, maxBytes int) string {
	return textalg.BoundDisplayText(raw, maxBytes)
}
