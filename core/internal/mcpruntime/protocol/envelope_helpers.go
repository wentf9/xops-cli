package protocol

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const maxCancelReasonBytes = 512

type rawEnvelopeWire struct {
	JSONRPC jsontext.Value `json:"jsonrpc"`
	ID      jsontext.Value `json:"id"`
	Method  jsontext.Value `json:"method"`
	Params  jsontext.Value `json:"params"`
	Result  jsontext.Value `json:"result"`
	Error   jsontext.Value `json:"error"`
}

type decodedRPCError struct {
	Code    int
	Message string
	Data    jsontext.Value
}

type rpcErrorWire struct {
	Code    algebraic.Option[int]    `json:"code"`
	Message algebraic.Option[string] `json:"message"`
	Data    jsontext.Value           `json:"data"`
}

func decodeRawEnvelope(raw []byte) (rawEnvelopeWire, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return rawEnvelopeWire{}, fmt.Errorf("%w: payload must not be empty", ErrParseJSON)
	}
	if trimmed[0] != '{' {
		return rawEnvelopeWire{}, rejectNonObjectEnvelope(trimmed)
	}
	var wire rawEnvelopeWire
	if err := jsonv2.Unmarshal(trimmed, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		if _, isSyntax := errors.AsType[*jsontext.SyntacticError](err); isSyntax {
			return rawEnvelopeWire{}, fmt.Errorf("%w: %w", ErrParseJSON, err)
		}
		return rawEnvelopeWire{}, fmt.Errorf("%w: %w", ErrInvalidJSONRPC, err)
	}
	if err := validateJSONRPCVersion(wire.JSONRPC); err != nil {
		return rawEnvelopeWire{}, err
	}
	return wire, nil
}

func rejectNonObjectEnvelope(trimmed []byte) error {
	var probe jsontext.Value
	if err := jsonv2.Unmarshal(trimmed, &probe); err != nil {
		return fmt.Errorf("%w: %w", ErrParseJSON, err)
	}
	if trimmed[0] == '[' {
		return fmt.Errorf("%w: %w", ErrBatchForbidden, ErrInvalidJSONRPC)
	}
	return fmt.Errorf("%w: payload is invalid", ErrInvalidJSONRPC)
}

func validateJSONRPCVersion(raw jsontext.Value) error {
	jt := bytes.TrimSpace(raw)
	if len(jt) == 0 || jt[0] != '"' {
		return fmt.Errorf("%w: jsonrpc mismatch: expected %s, got %s", ErrInvalidJSONRPC, JSONRPCVersion, string(jt))
	}
	var ver string
	if err := jsonv2.Unmarshal(jt, &ver); err != nil || ver != JSONRPCVersion {
		return fmt.Errorf("%w: jsonrpc mismatch: expected %s, got %s", ErrInvalidJSONRPC, JSONRPCVersion, ver)
	}
	return nil
}

func decodeMethod(raw jsontext.Value) (string, error) {
	mt := bytes.TrimSpace(raw)
	if len(mt) == 0 || mt[0] != '"' {
		return "", fmt.Errorf("%w: method is invalid", ErrInvalidJSONRPC)
	}
	var method string
	if err := jsonv2.Unmarshal(mt, &method); err != nil || !hasValidMethod(method) {
		return "", fmt.Errorf("%w: method must not be empty", ErrInvalidJSONRPC)
	}
	return method, nil
}

func decodeRPCError(raw jsontext.Value) (decodedRPCError, error) {
	et := bytes.TrimSpace(raw)
	if len(et) == 0 || et[0] != '{' {
		return decodedRPCError{}, fmt.Errorf("%w: error is invalid", ErrInvalidJSONRPC)
	}
	var ew rpcErrorWire
	if err := jsonv2.Unmarshal(et, &ew, jsonv2.RejectUnknownMembers(true)); err != nil {
		return decodedRPCError{}, fmt.Errorf("%w: %w", ErrInvalidJSONRPC, err)
	}
	code, okCode := ew.Code.Get()
	if !okCode {
		return decodedRPCError{}, fmt.Errorf("%w: missing required field error.code", ErrInvalidJSONRPC)
	}
	msg, okMsg := ew.Message.Get()
	if !okMsg {
		return decodedRPCError{}, fmt.Errorf("%w: missing required field error.message", ErrInvalidJSONRPC)
	}
	return decodedRPCError{Code: code, Message: msg, Data: cloneTrimmedJSON(ew.Data)}, nil
}

func validateSingleLineJSON(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: frame must not be empty", ErrInvalidJSONRPC)
	}
	if bytes.ContainsAny(raw, "\r\n") {
		return fmt.Errorf("%w: frame is too long or contains invalid UTF-8 or control characters", ErrInvalidJSONRPC)
	}
	if !jsontext.Value(raw).IsValid() {
		return fmt.Errorf("%w: frame is invalid", ErrInvalidJSONRPC)
	}
	return nil
}

func sanitizeCancelReason(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	return security.TruncateUTF8Bytes(strings.ToValidUTF8(strings.TrimSpace(security.SanitizePromptText(raw)), "\uFFFD"), maxCancelReasonBytes)
}

func hasJSONToken(v jsontext.Value) bool { return len(bytes.TrimSpace(v)) > 0 }

func hasValidMethod(method string) bool {
	return strings.TrimSpace(method) != "" && !strings.ContainsFunc(method, unicode.IsControl)
}

func cloneJSONValue(v jsontext.Value) jsontext.Value {
	if len(v) == 0 {
		return nil
	}
	return jsontext.Value(bytes.Clone(v))
}

func cloneTrimmedJSON(v jsontext.Value) jsontext.Value {
	trimmed := bytes.TrimSpace(v)
	if len(trimmed) == 0 {
		return nil
	}
	return jsontext.Value(bytes.Clone(trimmed))
}
