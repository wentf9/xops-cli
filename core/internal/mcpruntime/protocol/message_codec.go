package protocol

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

//xops:failclosed
type InboundMessage interface {
	sealedInboundMessage()
	IsValid() bool
}

var (
	_ InboundMessage = (*InboundRequest)(nil)
	_ InboundMessage = (*InboundNotification)(nil)
	_ InboundMessage = (*InboundResponse)(nil)
)

//xops:opaque
//xops:failclosed
type InboundRequest struct {
	req   Request
	valid bool
}

func (*InboundRequest) sealedInboundMessage() {}

func (m *InboundRequest) IsValid() bool {
	return m != nil && m.valid && m.req.JSONRPC == JSONRPCVersion && hasValidMethod(m.req.Method) && hasValidOptionID(m.req.ID)
}

func (m *InboundRequest) Request() Request {
	if !m.IsValid() {
		return Request{}
	}
	cp := m.req
	cp.Params = cloneJSONValue(m.req.Params)
	return cp
}

func (m *InboundRequest) ID() RequestID {
	if !m.IsValid() {
		return RequestID{}
	}
	id, _ := m.req.ID.Get()
	return id
}

func (m *InboundRequest) Method() string {
	if !m.IsValid() {
		return ""
	}
	return m.req.Method
}

func (m *InboundRequest) Params() jsontext.Value {
	if !m.IsValid() {
		return nil
	}
	return cloneJSONValue(m.req.Params)
}

//xops:opaque
//xops:failclosed
type InboundNotification struct {
	req   Request
	valid bool
}

func (*InboundNotification) sealedInboundMessage() {}

func (m *InboundNotification) IsValid() bool {
	return m != nil && m.valid && m.req.JSONRPC == JSONRPCVersion && hasValidMethod(m.req.Method) && m.req.ID.IsNone()
}

func (m *InboundNotification) Request() Request {
	if !m.IsValid() {
		return Request{}
	}
	cp := m.req
	cp.Params = cloneJSONValue(m.req.Params)
	return cp
}

func (m *InboundNotification) Method() string {
	if !m.IsValid() {
		return ""
	}
	return m.req.Method
}

func (m *InboundNotification) Params() jsontext.Value {
	if !m.IsValid() {
		return nil
	}
	return cloneJSONValue(m.req.Params)
}

//xops:opaque
//xops:failclosed
type InboundResponse struct {
	resp  Response
	valid bool
}

func (*InboundResponse) sealedInboundMessage() {}

func (m *InboundResponse) IsValid() bool {
	return m != nil && m.valid && m.resp.JSONRPC == JSONRPCVersion &&
		hasValidOptionID(m.resp.ID) && (hasJSONToken(m.resp.Result) != (m.resp.Error != nil))
}

func (m *InboundResponse) Response() Response {
	if !m.IsValid() {
		return Response{}
	}
	return Response{JSONRPC: m.resp.JSONRPC, ID: m.resp.ID, Result: cloneJSONValue(m.resp.Result), Error: cloneRPCError(m.resp.Error)}
}

func (m *InboundResponse) ID() RequestID {
	if !m.IsValid() {
		return RequestID{}
	}
	id, _ := m.resp.ID.Get()
	return id
}

func (m *InboundResponse) Result() jsontext.Value {
	if !m.IsValid() {
		return nil
	}
	return cloneJSONValue(m.resp.Result)
}

func (m *InboundResponse) Error() *RPCError {
	if !m.IsValid() {
		return nil
	}
	return cloneRPCError(m.resp.Error)
}

func DecodeInboundMessage(raw []byte) (InboundMessage, error) {
	wire, err := decodeRawEnvelope(raw)
	if err != nil {
		return nil, err
	}
	idOpt, hasID, err := decodeInboundID(wire.ID)
	if err != nil {
		return nil, err
	}
	hasMethod, hasResult, hasError := hasJSONToken(wire.Method), hasJSONToken(wire.Result), hasJSONToken(wire.Error)
	if hasMethod {
		return buildInboundCall(wire, idOpt, hasID, hasResult, hasError)
	}
	return buildInboundResponse(wire, idOpt, hasID, hasResult, hasError)
}

func decodeInboundID(raw jsontext.Value) (algebraic.Option[RequestID], bool, error) {
	if !hasJSONToken(raw) {
		return algebraic.None[RequestID](), false, nil
	}
	var id RequestID
	if err := jsonv2.Unmarshal(bytes.TrimSpace(raw), &id); err != nil || !id.IsValid() {
		return algebraic.None[RequestID](), true, fmt.Errorf("%w: %w", ErrInvalidJSONRPC, ErrInvalidRequestID)
	}
	return algebraic.Some(id), true, nil
}

func buildInboundCall(wire rawEnvelopeWire, idOpt algebraic.Option[RequestID], hasID, hasResult, hasError bool) (InboundMessage, error) {
	if hasResult || hasError {
		return nil, fmt.Errorf("%w: method and result|error are mutually exclusive", ErrInvalidJSONRPC)
	}
	method, err := decodeMethod(wire.Method)
	if err != nil {
		return nil, err
	}
	req := Request{JSONRPC: JSONRPCVersion, ID: idOpt, Method: method, Params: cloneTrimmedJSON(wire.Params)}
	if hasID {
		return &InboundRequest{req: req, valid: true}, nil
	}
	return &InboundNotification{req: req, valid: true}, nil
}

func buildInboundResponse(wire rawEnvelopeWire, idOpt algebraic.Option[RequestID], hasID, hasResult, hasError bool) (InboundMessage, error) {
	if !hasID {
		return nil, fmt.Errorf("%w: missing required field id", ErrInvalidJSONRPC)
	}
	if hasJSONToken(wire.Params) {
		return nil, fmt.Errorf("%w: params is invalid", ErrInvalidJSONRPC)
	}
	if hasResult && hasError {
		return nil, fmt.Errorf("%w: result and error are mutually exclusive", ErrInvalidJSONRPC)
	}
	if !hasResult && !hasError {
		return nil, fmt.Errorf("%w: exactly one of result|error must be specified", ErrInvalidJSONRPC)
	}
	resp := Response{JSONRPC: JSONRPCVersion, ID: idOpt}
	if hasResult {
		resp.Result = cloneTrimmedJSON(wire.Result)
		return &InboundResponse{resp: resp, valid: true}, nil
	}
	decErr, err := decodeRPCError(wire.Error)
	if err != nil {
		return nil, err
	}
	resp.Error = &RPCError{Code: decErr.Code, Message: decErr.Message, Data: decErr.Data}
	return &InboundResponse{resp: resp, valid: true}, nil
}

type ServerRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      RequestID      `json:"id"`
	Method  string         `json:"method"`
	Params  jsontext.Value `json:"params,omitzero"`
}

type serverRequestWire ServerRequest

func (r ServerRequest) Validate() error {
	if r.JSONRPC != JSONRPCVersion {
		return fmt.Errorf("%w: jsonrpc mismatch: expected %s, got %s", ErrInvalidJSONRPC, JSONRPCVersion, r.JSONRPC)
	}
	if !r.ID.IsValid() {
		return ErrInvalidRequestID
	}
	if !hasValidMethod(r.Method) {
		return fmt.Errorf("%w: method must not be empty", ErrInvalidJSONRPC)
	}
	return nil
}

func (r ServerRequest) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := r.Validate(); err != nil {
		return err
	}
	return jsonv2.MarshalEncode(enc, serverRequestWire(r), jsonv2.Deterministic(true))
}

func (r ServerRequest) MarshalCanonical() ([]byte, error) { return marshalSingleLine(r) }

func NewServerRequest(id RequestID, method string, params any) (ServerRequest, error) {
	if !id.IsValid() {
		return ServerRequest{}, ErrInvalidRequestID
	}
	if !hasValidMethod(method) {
		return ServerRequest{}, fmt.Errorf("%w: method must not be empty", ErrInvalidJSONRPC)
	}
	rawParams, err := encodeOptionalOutboundParams(params, "server_request")
	if err != nil {
		return ServerRequest{}, err
	}
	return ServerRequest{JSONRPC: JSONRPCVersion, ID: id, Method: method, Params: rawParams}, nil
}

type ServerNotification struct {
	JSONRPC string         `json:"jsonrpc"`
	Method  string         `json:"method"`
	Params  jsontext.Value `json:"params,omitzero"`
}

type serverNotificationWire ServerNotification

func (n ServerNotification) Validate() error {
	if n.JSONRPC != JSONRPCVersion {
		return fmt.Errorf("%w: jsonrpc mismatch: expected %s, got %s", ErrInvalidJSONRPC, JSONRPCVersion, n.JSONRPC)
	}
	if !hasValidMethod(n.Method) {
		return fmt.Errorf("%w: method must not be empty", ErrInvalidJSONRPC)
	}
	return nil
}

func (n ServerNotification) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := n.Validate(); err != nil {
		return err
	}
	return jsonv2.MarshalEncode(enc, serverNotificationWire(n), jsonv2.Deterministic(true))
}

func (n ServerNotification) MarshalCanonical() ([]byte, error) { return marshalSingleLine(n) }

func NewServerNotification(method string, params any) (ServerNotification, error) {
	if !hasValidMethod(method) {
		return ServerNotification{}, fmt.Errorf("%w: method must not be empty", ErrInvalidJSONRPC)
	}
	rawParams, err := encodeOptionalOutboundParams(params, "server_notification")
	if err != nil {
		return ServerNotification{}, err
	}
	return ServerNotification{JSONRPC: JSONRPCVersion, Method: method, Params: rawParams}, nil
}

type CancelledParams struct {
	RequestID RequestID   `json:"requestId"`
	Reason    string      `json:"reason,omitzero"`
	Meta      RequestMeta `json:"_meta,omitzero"`
}

func DecodeCancelledParams(raw jsontext.Value) (CancelledParams, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return CancelledParams{}, fmt.Errorf("%w: params is invalid", ErrInvalidParams)
	}
	var params CancelledParams
	if err := UnmarshalStrict(trimmed, &params); err != nil {
		return CancelledParams{}, err
	}
	if !params.RequestID.IsValid() {
		return CancelledParams{}, fmt.Errorf("%w: missing required field requestId", ErrInvalidParams)
	}
	params.Reason = sanitizeCancelReason(params.Reason)
	return params, nil
}

func NewCancelledNotification(id RequestID, reason string) (ServerNotification, error) {
	if !id.IsValid() {
		return ServerNotification{}, ErrInvalidRequestID
	}
	return NewServerNotification(MethodCancelledNote, CancelledParams{RequestID: id, Reason: sanitizeCancelReason(reason)})
}

func ValidateSingleLineJSON(raw []byte) error {
	return validateSingleLineJSON(raw)
}

func marshalSingleLine(v any) ([]byte, error) {
	raw, err := MarshalCanonical(v)
	if err != nil {
		return nil, err
	}
	if err := ValidateSingleLineJSON(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func encodeOptionalOutboundParams(params any, target string) (jsontext.Value, error) {
	if params == nil {
		return nil, nil
	}
	if rawVal, ok := params.(jsontext.Value); ok && !hasJSONToken(rawVal) {
		return nil, nil
	}
	encoded, err := MarshalCanonical(params)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal MCP %s: %w", target, err)
	}
	if err := ValidateSingleLineJSON(encoded); err != nil {
		return nil, err
	}
	return jsontext.Value(encoded), nil
}

func hasValidOptionID(id algebraic.Option[RequestID]) bool {
	v, ok := id.Get()
	return ok && v.IsValid()
}

func cloneRPCError(e *RPCError) *RPCError {
	if e == nil {
		return nil
	}
	return &RPCError{Code: e.Code, Message: e.Message, Data: cloneJSONValue(e.Data)}
}
