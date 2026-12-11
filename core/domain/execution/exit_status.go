package execution

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
)

//xops:opaque
//xops:failclosed
type ExitStatusKind uint8

const (
	ExitStatusKindInvalid ExitStatusKind = iota
	ExitStatusKindCode
	ExitStatusKindSignal
	ExitStatusKindUnknown
)

func ParseExitStatusKind(raw string) (ExitStatusKind, error) {
	if !hasForbiddenStrictText(raw) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "code":
			return ExitStatusKindCode, nil
		case "signal":
			return ExitStatusKindSignal, nil
		case "unknown":
			return ExitStatusKindUnknown, nil
		}
	}
	return ExitStatusKindInvalid, fmt.Errorf("%w: invalid exit_status.kind: %s", ErrInvalidExitStatus, raw)
}

func (k ExitStatusKind) IsValid() bool { return k >= ExitStatusKindCode && k <= ExitStatusKindUnknown }

func (k ExitStatusKind) IsZero() bool { return k == ExitStatusKindInvalid }

func (k ExitStatusKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "code", "signal", "unknown")
}

func (k ExitStatusKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidExitStatus, uint8(k))
}

func (k ExitStatusKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }

func (k *ExitStatusKind) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(k, ExitStatusKindInvalid, text, ParseExitStatusKind)
}

//xops:failclosed
type ExitStatus interface {
	sealedExitStatus()
	Kind() ExitStatusKind
	IsValid() bool
	IsSuccess() bool
}

//xops:opaque
//xops:failclosed
type ExitCode struct {
	code  int32
	valid bool
}

func NewExitCode(code int32) *ExitCode { return &ExitCode{code: code, valid: true} }

func (*ExitCode) sealedExitStatus() {}

func (e *ExitCode) IsValid() bool { return e != nil && e.valid }

func (e *ExitCode) Kind() ExitStatusKind {
	if !e.IsValid() {
		return ExitStatusKindInvalid
	}
	return ExitStatusKindCode
}

func (e *ExitCode) Code() (int32, bool) {
	if !e.IsValid() {
		return 0, false
	}
	return e.code, true
}

func (e *ExitCode) IsSuccess() bool { return e.IsValid() && e.code == 0 }

//xops:opaque
//xops:failclosed
type ExitSignal struct {
	signal     string
	coreDumped bool
	message    string
	valid      bool
}

func NewExitSignal(signal string, coreDumped bool, message string) (*ExitSignal, error) {
	norm := strings.ToUpper(strings.TrimSpace(signal))
	if !isValidSignalName(norm) {
		return nil, fmt.Errorf("%w: invalid signal: %s", ErrInvalidExitStatus, signal)
	}
	return &ExitSignal{
		signal: norm, coreDumped: coreDumped,
		message: security.SanitizePromptText(message), valid: true,
	}, nil
}

func isValidSignalName(s string) bool {
	if len(s) == 0 || len(s) > maxSignalNameLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func (*ExitSignal) sealedExitStatus() {}

func (e *ExitSignal) IsValid() bool { return e != nil && e.valid && e.signal != "" }

func (e *ExitSignal) Kind() ExitStatusKind {
	if !e.IsValid() {
		return ExitStatusKindInvalid
	}
	return ExitStatusKindSignal
}

func (e *ExitSignal) Signal() string {
	if !e.IsValid() {
		return ""
	}
	return e.signal
}

func (e *ExitSignal) CoreDumped() bool { return e.IsValid() && e.coreDumped }

func (e *ExitSignal) Message() string {
	if !e.IsValid() {
		return ""
	}
	return e.message
}

func (*ExitSignal) IsSuccess() bool { return false }

//xops:opaque
//xops:failclosed
type ExitUnknown struct {
	reason string
	valid  bool
}

func NewExitUnknown(reason string) *ExitUnknown {
	return &ExitUnknown{reason: security.SanitizePromptText(reason), valid: true}
}

func (*ExitUnknown) sealedExitStatus() {}

func (e *ExitUnknown) IsValid() bool { return e != nil && e.valid }

func (e *ExitUnknown) Kind() ExitStatusKind {
	if !e.IsValid() {
		return ExitStatusKindInvalid
	}
	return ExitStatusKindUnknown
}

func (e *ExitUnknown) Reason() string {
	if !e.IsValid() {
		return ""
	}
	return e.reason
}

func (*ExitUnknown) IsSuccess() bool { return false }

func EqualExitStatus(a, b ExitStatus) bool {
	if a == nil || b == nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	switch va := a.(type) {
	case *ExitCode:
		vb, ok := b.(*ExitCode)
		return ok && vb.IsValid() && va.code == vb.code
	case *ExitSignal:
		vb, ok := b.(*ExitSignal)
		return ok && vb.IsValid() && va.signal == vb.signal && va.coreDumped == vb.coreDumped && va.message == vb.message
	case *ExitUnknown:
		vb, ok := b.(*ExitUnknown)
		return ok && vb.IsValid() && va.reason == vb.reason
	default:
		return false
	}
}

func cloneExitStatus(s ExitStatus) (ExitStatus, error) {
	if s == nil || !s.IsValid() {
		return nil, ErrInvalidExitStatus
	}
	switch v := s.(type) {
	case *ExitCode:
		return &ExitCode{code: v.code, valid: true}, nil
	case *ExitSignal:
		return &ExitSignal{signal: v.signal, coreDumped: v.coreDumped, message: v.message, valid: true}, nil
	case *ExitUnknown:
		return &ExitUnknown{reason: v.reason, valid: true}, nil
	default:
		return nil, ErrInvalidExitStatus
	}
}

func copyValidExitStatus(s ExitStatus) ExitStatus {
	switch v := s.(type) {
	case *ExitCode:
		return &ExitCode{code: v.code, valid: true}
	case *ExitSignal:
		return &ExitSignal{signal: v.signal, coreDumped: v.coreDumped, message: v.message, valid: true}
	case *ExitUnknown:
		return &ExitUnknown{reason: v.reason, valid: true}
	default:
		return nil
	}
}
