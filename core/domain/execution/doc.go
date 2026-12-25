// Package execution 提供命令执行计划、多方言安全引用与执行结果代数和类型。
package execution

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	DefaultMaxOutputBytes uint64 = 4 << 20
	MaxAllowedOutputBytes uint64 = 64 << 20

	maxCommandBytes            = 1 << 20
	maxWindowsCommandLineChars = 32767 // Windows CreateProcessW UTF-16 command line limit
	maxCmdCommandLineChars     = 8191  // Windows cmd.exe command-line buffer limit
	maxArgvCount               = 1024
	maxArgBytes                = 64 << 10
	maxEnvCount                = 256
	maxEnvKeyLen               = 256
	maxEnvValBytes             = 64 << 10
	maxSignalNameLen           = 32
	maxCodeLen                 = 128
	maxSummaryRunes            = 120
)

var (
	ErrInvalidLaunchDialect            = errors.New("execution: invalid LaunchDialect")
	ErrInvalidInterpreter              = errors.New("execution: invalid Interpreter")
	ErrInvalidLoginMode                = errors.New("execution: invalid LoginMode")
	ErrInvalidLaunchProfile            = errors.New("execution: invalid LaunchProfile")
	ErrUnsupportedExecutionCombination = errors.New("execution: unsupported launch dialect, interpreter, login mode, or work_dir combination")
	ErrNotPOSIXBourne                  = errors.New("execution: launch profile does not satisfy POSIX Bourne interpreter requirement")
	ErrInvalidPlanKind                 = errors.New("execution: invalid PlanKind")
	ErrInvalidCommandPlan              = errors.New("execution: invalid CommandPlan")
	ErrInvalidEnvVar                   = errors.New("execution: invalid environment variable key or value")
	ErrInvalidShellQuote               = errors.New("execution: text contains illegal control characters or unquotable sequences")
	ErrInvalidPhase                    = errors.New("execution: invalid execution phase")
	ErrInvalidExitStatus               = errors.New("execution: invalid ExitStatus")
	ErrInvalidExecutionOutcome         = errors.New("execution: invalid ExecutionOutcome")
	ErrNilWriter                       = errors.New("execution: canonical writer must not be nil")
	ErrNilReceiver                     = errors.New("execution: unmarshal receiver must not be nil")
)

func enumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

func appendValidText(b []byte, valid bool, text string, baseErr error, raw uint8) ([]byte, error) {
	if !valid {
		return nil, fmt.Errorf("%w: invalid value: %d", baseErr, uint64(raw))
	}
	return append(b, text...), nil
}

func unmarshalTextWithReset[T any](dst *T, zero T, text []byte, parse func(string) (T, error)) error {
	if dst == nil {
		return ErrNilReceiver
	}
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}

func unmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return algebraic.UnmarshalJSONNoNull(dst, dec, ErrNilReceiver, baseErr, build)
}

func isForbiddenStrictRune(r rune) bool { return security.HasForbiddenStrictRune(r) }

func hasForbiddenStrictText(s string) bool { return security.HasForbiddenStrictText(s) }

func isForbiddenCommandRune(r rune) bool {
	if r == '\n' || r == '\r' || r == '\t' {
		return false
	}
	return security.HasForbiddenStrictRune(r)
}

func hasForbiddenCommandText(s string) bool {
	return !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 || strings.ContainsFunc(s, isForbiddenCommandRune)
}

func utf16CodeUnitLen(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func isValidEnvKey(k string) bool { return security.IsValidEnvVarNameMax(k, maxEnvKeyLen) }

func isValidASCIICode(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

type canonicalEncoder struct {
	w   io.Writer
	err error
}

func digestCanonical(writeFn func(io.Writer) error) (security.Digest, error) {
	h := sha256.New()
	if err := writeFn(h); err != nil {
		var zero security.Digest
		return zero, err
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

func (e *canonicalEncoder) fail(err error) {
	if err != nil && e.err == nil {
		e.err = err
	}
}

func (e *canonicalEncoder) writeRaw(p []byte) {
	if e.err == nil && len(p) > 0 {
		_, e.err = e.w.Write(p)
	}
}

func (e *canonicalEncoder) writeUint8(v uint8) { e.writeRaw([]byte{v}) }
func (e *canonicalEncoder) writeBool(v bool) {
	if v {
		e.writeUint8(1)
		return
	}
	e.writeUint8(0)
}
func (e *canonicalEncoder) writeInt64(v int64) { e.writeUint64(uint64(v)) }
func (e *canonicalEncoder) writeUint64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.writeRaw(buf[:])
}

func (e *canonicalEncoder) writeString(s string) {
	e.writeUint64(uint64(len(s)))
	e.writeRaw([]byte(s))
}

func (e *canonicalEncoder) writeStrings(items []string) {
	e.writeUint64(uint64(len(items)))
	for _, item := range items {
		e.writeString(item)
	}
}
