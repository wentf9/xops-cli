package events

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type eventEnum interface {
	~uint8
	IsValid() bool
	String() string
}

func fieldErr(sentinel error, field string) error {
	return fmt.Errorf("%w: %s is invalid", sentinel, field)
}

func missingFieldErr(sentinel error, field string) error {
	return fmt.Errorf("%w: missing required field %s", sentinel, field)
}

func optVal[T any](o algebraic.Option[T]) T {
	v, _ := o.Get()
	return v
}

func isValidASCIIToken(raw string, maxLen int) bool {
	if len(raw) == 0 || len(raw) > maxLen {
		return false
	}
	for i := range len(raw) {
		if raw[i] < 0x21 || raw[i] > 0x7E {
			return false
		}
	}
	return true
}

func sanitizeText(raw string, maxBytes int) string {
	return security.TruncateUTF8Bytes(security.SanitizePromptText(raw), maxBytes)
}

func canonicalizeKVMap(raw map[string]string, baseErr error) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxMapEntries {
		return nil, fmt.Errorf("%w: labels count %d exceeds limit %d", baseErr, len(raw), maxMapEntries)
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if !isValidASCIIToken(k, maxLabelKeyBytes) {
			return nil, fmt.Errorf("%w: invalid label_key: %s", baseErr, sanitizeText(k, maxLabelKeyBytes))
		}
		out[k] = sanitizeText(v, maxLabelValBytes)
	}
	return out, nil
}

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return maps.Clone(m)
}

func equalOptComparable[T interface{ Equal(T) bool }](a, b algebraic.Option[T]) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || va.Equal(vb))
}

func equalOptVal[T comparable](a, b algebraic.Option[T]) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || va == vb)
}

func equalOptOutcome(a, b algebraic.Option[execution.ExecutionOutcome]) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || execution.EqualOutcome(va, vb))
}

func optInvalid[T interface{ IsValid() bool }](opt algebraic.Option[T]) bool {
	v, ok := opt.Get()
	return ok && !v.IsValid()
}

func optOutcomeInvalid(opt algebraic.Option[execution.ExecutionOutcome]) bool {
	v, ok := opt.Get()
	return ok && (v == nil || !v.IsValid())
}

func eOk(idx uint8, csv string) bool { return idx >= 1 && int(idx) <= strings.Count(csv, ",") }

func eStr(idx uint8, csv string) string {
	parts := strings.Split(csv, ",")
	if int(idx) < len(parts) {
		return parts[idx]
	}
	return parts[0]
}

func eP[T eventEnum](raw string, _ T, baseErr error) (T, error) {
	for v := T(1); raw != "" && v < 255 && v.IsValid(); v++ {
		if v.String() == raw {
			return v, nil
		}
	}
	return 0, fmt.Errorf("%w: invalid value: %s", baseErr, sanitizeText(raw, maxCodeBytes))
}

func eA[T eventEnum](b []byte, v T, baseErr error) ([]byte, error) {
	if !v.IsValid() {
		return nil, fmt.Errorf("%w: invalid value: %d", baseErr, uint64(v))
	}
	return append(b, v.String()...), nil
}

func eU[T eventEnum](dst *T, text []byte, baseErr error) error {
	if dst == nil {
		return ErrNilReceiver
	}
	var zero T
	parsed, err := eP(string(text), zero, baseErr)
	*dst = parsed
	return err
}

func rejectJSONNull(dec *jsontext.Decoder, baseErr error) (bool, error) {
	if dec.PeekKind() != 'n' {
		return false, nil
	}
	if _, err := dec.ReadToken(); err != nil {
		return true, err
	}
	return true, fmt.Errorf("%w: JSON null is not a valid value", baseErr)
}

func unmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	if dst == nil || dec == nil {
		return ErrNilReceiver
	}
	*dst = algebraic.Zero[T]()
	if isNull, err := rejectJSONNull(dec, baseErr); isNull {
		return err
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	parsed, err := build(wire)
	if err == nil {
		*dst = parsed
	}
	return err
}

func unmarshalStrictWire[W any](raw jsontext.Value) (W, error) {
	var w W
	if err := jsonv2.Unmarshal(raw, &w, jsonv2.RejectUnknownMembers(true)); err != nil {
		return algebraic.Zero[W](), err
	}
	return w, nil
}

func decodeExactJSON[T any](data []byte, decode func(*jsontext.Decoder) (T, error), errInvalid error) (T, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	v, err := decode(dec)
	if err != nil {
		return algebraic.Zero[T](), err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return algebraic.Zero[T](), fmt.Errorf("%w: unexpected trailing JSON content", errInvalid)
	}
	return v, nil
}

func peekKindToken(raw jsontext.Value, errInvalid, errInvalidKind error) (string, error) {
	if raw.Kind() != '{' {
		return "", fmt.Errorf("%w: event JSON payload must be an object", errInvalid)
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return "", fmt.Errorf("%w: event JSON payload must be an object", errInvalid)
	}
	return scanKindField(dec, errInvalid, errInvalidKind)
}

func scanKindField(dec *jsontext.Decoder, errInvalid, errInvalidKind error) (string, error) {
	var kindRaw string
	found := false
	for dec.PeekKind() != '}' {
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() != '"' {
			return "", fieldErr(errInvalid, "json_key")
		}
		if keyTok.String() != "kind" {
			if err := dec.SkipValue(); err != nil {
				return "", err
			}
			continue
		}
		parsed, err := readUniqueKindString(dec, found, errInvalid, errInvalidKind)
		if err != nil {
			return "", err
		}
		kindRaw, found = parsed, true
	}
	if !found {
		return "", missingFieldErr(errInvalidKind, "kind")
	}
	return kindRaw, nil
}

func readUniqueKindString(dec *jsontext.Decoder, alreadyFound bool, errInvalid, errInvalidKind error) (string, error) {
	if alreadyFound {
		return "", fmt.Errorf("%w: duplicate field: kind", errInvalid)
	}
	valTok, err := dec.ReadToken()
	if err != nil || valTok.Kind() != '"' {
		return "", fieldErr(errInvalidKind, "kind")
	}
	return valTok.String(), nil
}
