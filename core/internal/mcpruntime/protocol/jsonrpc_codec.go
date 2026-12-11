package protocol

import (
	"bytes"
	"encoding"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	JSONRPCVersion = "2.0"

	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	CodeGateHalted             = -32001
	CodeApprovalRequired       = -32002
	CodeAuthorizationDenied    = -32003
	CodeUncertainOutcome       = -32004
	CodeInvalidState           = -32005
	CodeServerBusy             = -32006
	CodeURLElicitationRequired = -32042
)

const (
	requestIDInvalid uint8 = iota
	requestIDString
	requestIDInt
)

//xops:opaque
//xops:failclosed
type RequestID struct {
	kind   uint8
	strVal string
	numVal int64
	valid  bool
}

func StringRequestID(v string) (RequestID, error) {
	if v == "" {
		return RequestID{}, fmt.Errorf("%w: id must not be empty", ErrInvalidRequestID)
	}
	return RequestID{kind: requestIDString, strVal: v, valid: true}, nil
}

func IntRequestID(v int64) RequestID {
	return RequestID{kind: requestIDInt, numVal: v, valid: true}
}

func (id RequestID) IsValid() bool {
	return id.valid && (id.kind == requestIDInt || (id.kind == requestIDString && id.strVal != ""))
}

func (id RequestID) IsZero() bool { return !id.IsValid() }

func (id RequestID) String() string {
	if !id.IsValid() {
		return ""
	}
	if id.kind == requestIDInt {
		return strconv.FormatInt(id.numVal, 10)
	}
	return id.strVal
}

func (id RequestID) Equal(other RequestID) bool {
	if !id.IsValid() || !other.IsValid() || id.kind != other.kind {
		return false
	}
	if id.kind == requestIDInt {
		return id.numVal == other.numVal
	}
	return id.strVal == other.strVal
}

var (
	_ encoding.TextAppender  = RequestID{}
	_ encoding.TextMarshaler = RequestID{}
)

func (id RequestID) AppendText(b []byte) ([]byte, error) {
	if !id.IsValid() {
		return nil, ErrInvalidRequestID
	}
	if id.kind == requestIDInt {
		return strconv.AppendInt(b, id.numVal, 10), nil
	}
	return append(b, id.strVal...), nil
}

func (id RequestID) MarshalText() ([]byte, error) { return id.AppendText(nil) }

func (id RequestID) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !id.IsValid() {
		return ErrInvalidRequestID
	}
	if id.kind == requestIDInt {
		return enc.WriteToken(jsontext.Int(id.numVal))
	}
	return enc.WriteToken(jsontext.String(id.strVal))
}

func (id *RequestID) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if id == nil {
		return ErrInvalidRequestID
	}
	*id = RequestID{}
	tok, err := dec.ReadToken()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRequestID, err)
	}
	switch tok.Kind() {
	case '"':
		parsed, pErr := StringRequestID(tok.String())
		if pErr != nil {
			return pErr
		}
		*id = parsed
		return nil
	case '0':
		raw := tok.String()
		if strings.ContainsAny(raw, ".eE") {
			return fmt.Errorf("%w: JSON-RPC id must be a non-empty string or exact integer", ErrInvalidRequestID)
		}
		n, nErr := strconv.ParseInt(raw, 10, 64)
		if nErr != nil {
			return fmt.Errorf("%w: invalid id: %s: %w", ErrInvalidRequestID, raw, nErr)
		}
		*id = IntRequestID(n)
		return nil
	default:
		return fmt.Errorf("%w: JSON-RPC id must be a non-empty string or exact integer", ErrInvalidRequestID)
	}
}

type Request struct {
	JSONRPC string                      `json:"jsonrpc"`
	ID      algebraic.Option[RequestID] `json:"id,omitzero"`
	Method  string                      `json:"method"`
	Params  jsontext.Value              `json:"params,omitzero"`
}

func (r Request) IsNotification() bool { return !r.ID.IsSome() }

func (r Request) Validate() error {
	if r.JSONRPC != JSONRPCVersion {
		return fmt.Errorf("%w: jsonrpc mismatch: expected %s, got %s", ErrInvalidJSONRPC, JSONRPCVersion, r.JSONRPC)
	}
	if strings.TrimSpace(r.Method) == "" {
		return fmt.Errorf("%w: method must not be empty", ErrInvalidJSONRPC)
	}
	if id, ok := r.ID.Get(); ok && !id.IsValid() {
		return fmt.Errorf("%w: id is invalid", ErrInvalidJSONRPC)
	}
	return nil
}

func DecodeRequest(raw []byte) (Request, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Request{}, fmt.Errorf("%w: payload must not be empty", ErrParseJSON)
	}
	var req Request
	if err := jsonv2.Unmarshal(trimmed, &req, jsonv2.RejectUnknownMembers(true)); err != nil {
		if _, isSyntax := errors.AsType[*jsontext.SyntacticError](err); isSyntax {
			return Request{}, fmt.Errorf("%w: %w", ErrParseJSON, err)
		}
		return Request{}, fmt.Errorf("%w: %w", ErrInvalidJSONRPC, err)
	}
	if err := req.Validate(); err != nil {
		return Request{}, err
	}
	return req, nil
}

type RPCError struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    jsontext.Value `json:"data,omitzero"`
}

type Response struct {
	JSONRPC string                      `json:"jsonrpc"`
	ID      algebraic.Option[RequestID] `json:"id,omitzero"`
	Result  jsontext.Value              `json:"result,omitzero"`
	Error   *RPCError                   `json:"error,omitzero"`
}

type responseWire struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      jsontext.Value `json:"id,omitzero"`
	Result  jsontext.Value `json:"result,omitzero"`
	Error   *RPCError      `json:"error,omitzero"`
}

func (r Response) MarshalJSONTo(enc *jsontext.Encoder) error {
	wire := responseWire{JSONRPC: r.JSONRPC, Result: r.Result, Error: r.Error}
	if id, ok := r.ID.Get(); ok {
		rawID, err := MarshalCanonical(id)
		if err != nil {
			return err
		}
		wire.ID = jsontext.Value(rawID)
	} else if r.Error != nil {
		wire.ID = jsontext.Value("null")
	}
	return jsonv2.MarshalEncode(enc, wire, jsonv2.Deterministic(true))
}

func (r *Response) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if r == nil {
		return ErrInvalidJSONRPC
	}
	var wire responseWire
	if err := jsonv2.UnmarshalDecode(dec, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	var idOpt algebraic.Option[RequestID]
	trimmedID := bytes.TrimSpace(wire.ID)
	if len(trimmedID) > 0 && !bytes.Equal(trimmedID, []byte("null")) {
		var parsed RequestID
		if err := jsonv2.Unmarshal(trimmedID, &parsed); err != nil {
			return err
		}
		idOpt = algebraic.Some(parsed)
	}
	*r = Response{JSONRPC: wire.JSONRPC, ID: idOpt, Result: wire.Result, Error: wire.Error}
	return nil
}

func MarshalCanonical(v any) ([]byte, error) {
	return jsonv2.Marshal(v, jsonv2.Deterministic(true))
}

type sentinelMsgError struct {
	sentinel error
	msg      string
}

func (e sentinelMsgError) Error() string { return e.msg }
func (e sentinelMsgError) Unwrap() error { return e.sentinel }

func UnmarshalStrict(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("%w: payload must not be empty", ErrInvalidParams)
	}
	if err := jsonv2.Unmarshal(trimmed, dst, jsonv2.RejectUnknownMembers(true)); err != nil {
		if digestErr := classifyDigestUnmarshalError(err); digestErr != nil {
			return digestErr
		}
		return fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}
	return nil
}

// 拦截 json/v2 *SemanticError，消除底层 Go 类型名（security.Digest）向调用方泄漏。
func classifyDigestUnmarshalError(err error) error {
	semErr, ok := errors.AsType[*jsonv2.SemanticError](err)
	if !ok || semErr == nil {
		return nil
	}
	leaf := deepestSemanticError(semErr)
	ptr := leaf.JSONPointer
	if ptr == "" {
		ptr = semErr.JSONPointer
	}
	if !strings.HasSuffix(string(ptr), "/envelope_digest") && !errors.Is(semErr.Err, security.ErrInvalidDigest) && !errors.Is(leaf.Err, security.ErrInvalidDigest) {
		return nil
	}
	return sentinelMsgError{
		sentinel: ErrInvalidParams,
		msg:      fmt.Sprintf("invalid SHA-256 digest for %s (expected sha256:<64 hex chars>)", cleanDigestFieldPointer(ptr)),
	}
}

func deepestSemanticError(root *jsonv2.SemanticError) *jsonv2.SemanticError {
	cur := root
	for cur.Err != nil {
		inner, ok := errors.AsType[*jsonv2.SemanticError](cur.Err)
		if !ok || inner == nil || inner.JSONPointer == "" {
			break
		}
		cur = inner
	}
	return cur
}

func cleanDigestFieldPointer(ptr jsontext.Pointer) string {
	raw := strings.TrimPrefix(string(ptr), "/")
	if raw == "" {
		return "digest"
	}
	clean := strings.Trim(strings.ReplaceAll(raw, "/", "."), ".")
	if !isSafeDigestFieldName(clean) {
		return "digest"
	}
	return clean
}

func isSafeDigestFieldName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func NewResultResponse(id RequestID, result any) (Response, error) {
	if !id.IsValid() {
		return Response{}, ErrInvalidRequestID
	}
	raw, err := MarshalCanonical(result)
	if err != nil {
		return Response{}, fmt.Errorf("failed to marshal MCP jsonrpc_result: %w", err)
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      algebraic.Some(id),
		Result:  jsontext.Value(raw),
	}, nil
}

func NewErrorResponse(id algebraic.Option[RequestID], code int, msg string, data any) (Response, error) {
	if v, ok := id.Get(); ok && !v.IsValid() {
		return Response{}, ErrInvalidRequestID
	}
	var rawData jsontext.Value
	if data != nil {
		encoded, err := MarshalCanonical(data)
		if err != nil {
			return Response{}, fmt.Errorf("failed to marshal MCP jsonrpc_error_data: %w", err)
		}
		rawData = jsontext.Value(encoded)
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: msg,
			Data:    rawData,
		},
	}, nil
}
