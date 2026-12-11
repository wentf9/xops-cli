package protocol

import (
	"bytes"
	"encoding"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	ElicitModeForm        = "form"
	MaxElicitMessageBytes = 4096
	MaxElicitCommentBytes = 256

	maxElicitRPCErrBytes = 256
)

//xops:opaque
//xops:failclosed
type ClientCapabilities struct {
	elicitationForm bool
	elicitationURL  bool
	valid           bool
}

func ParseClientCapabilities(protocolVersion string, raw jsontext.Value) (ClientCapabilities, error) {
	if !IsSupportedProtocolVersion(protocolVersion) {
		return ClientCapabilities{}, fmt.Errorf("%w: invalid protocolVersion: %s", ErrInvalidParams, protocolVersion)
	}
	formCap, urlCap, err := parseClientElicitationCap(raw)
	if err != nil {
		return ClientCapabilities{}, err
	}
	if !SupportsElicitationProtocolVersion(protocolVersion) {
		return ClientCapabilities{valid: true}, nil
	}
	if protocolVersion == ProtocolVersion20250618 {
		urlCap = false
	}
	return ClientCapabilities{elicitationForm: formCap, elicitationURL: urlCap, valid: true}, nil
}

func (c ClientCapabilities) IsValid() bool { return c.valid }

func (c ClientCapabilities) IsZero() bool { return !c.valid }

func (c ClientCapabilities) SupportsElicitationForm() bool { return c.valid && c.elicitationForm }

func (c ClientCapabilities) SupportsElicitationURL() bool { return c.valid && c.elicitationURL }

func (c ClientCapabilities) Equal(other ClientCapabilities) bool {
	return c.valid && other.valid && c.elicitationForm == other.elicitationForm && c.elicitationURL == other.elicitationURL
}

//xops:opaque
//xops:failclosed
type ElicitAction uint8

const (
	ElicitActionInvalid ElicitAction = iota
	ElicitActionAccept
	ElicitActionDecline
	ElicitActionCancel
)

func ParseElicitAction(raw string) (ElicitAction, error) {
	switch raw {
	case "accept":
		return ElicitActionAccept, nil
	case "decline":
		return ElicitActionDecline, nil
	case "cancel":
		return ElicitActionCancel, nil
	default:
		return ElicitActionInvalid, fmt.Errorf("%w: unknown action: %s", ErrElicitationInvalid, raw)
	}
}

func (a ElicitAction) IsValid() bool {
	return a == ElicitActionAccept || a == ElicitActionDecline || a == ElicitActionCancel
}

func (a ElicitAction) IsZero() bool { return !a.IsValid() }

func (a ElicitAction) String() string {
	switch a {
	case ElicitActionAccept:
		return "accept"
	case ElicitActionDecline:
		return "decline"
	case ElicitActionCancel:
		return "cancel"
	default:
		return ""
	}
}

var (
	_ encoding.TextAppender    = ElicitAction(0)
	_ encoding.TextMarshaler   = ElicitAction(0)
	_ encoding.TextUnmarshaler = (*ElicitAction)(nil)
)

func (a ElicitAction) AppendText(b []byte) ([]byte, error) {
	if !a.IsValid() {
		return nil, ErrElicitationInvalid
	}
	return append(b, a.String()...), nil
}

func (a ElicitAction) MarshalText() ([]byte, error) { return a.AppendText(nil) }

func (a *ElicitAction) UnmarshalText(t []byte) error {
	if a == nil {
		return ErrElicitationInvalid
	}
	parsed, err := ParseElicitAction(string(t))
	if err != nil {
		*a = ElicitActionInvalid
		return err
	}
	*a = parsed
	return nil
}

func ApprovalElicitSchema() (jsontext.Value, error) { return canonicalApprovalElicitSchema() }

type ElicitRequestParams struct {
	Mode            string         `json:"mode,omitzero"`
	Message         string         `json:"message"`
	RequestedSchema jsontext.Value `json:"requestedSchema"`
}

// 协议差异：2025-11-25 携带 "mode":"form"，2025-06-18 须省略 "mode"。
func NewApprovalElicitRequest(id RequestID, protocolVersion string, message string) (ServerRequest, error) {
	if !id.IsValid() {
		return ServerRequest{}, ErrInvalidRequestID
	}
	if !IsSupportedProtocolVersion(protocolVersion) {
		return ServerRequest{}, fmt.Errorf("%w: invalid protocolVersion: %s", ErrElicitationInvalid, protocolVersion)
	}
	if !SupportsElicitationProtocolVersion(protocolVersion) {
		return ServerRequest{}, fmt.Errorf("%w: elicitation is not supported", ErrElicitationUnsupported)
	}
	cleanMsg, err := sanitizeAndBoundElicitMessage(message, MaxElicitMessageBytes)
	if err != nil {
		return ServerRequest{}, err
	}
	schema, err := ApprovalElicitSchema()
	if err != nil {
		return ServerRequest{}, err
	}
	mode := ""
	if protocolVersion != ProtocolVersion20250618 {
		mode = ElicitModeForm
	}
	return NewServerRequest(id, MethodElicitationCreate, ElicitRequestParams{Mode: mode, Message: cleanMsg, RequestedSchema: schema})
}

type ElicitResultWire struct {
	Action  string         `json:"action"`
	Content jsontext.Value `json:"content,omitzero"`
	Meta    RequestMeta    `json:"_meta,omitzero"`
}

//xops:opaque
//xops:failclosed
type ApprovalElicitOutcome struct {
	action   ElicitAction
	decision ports.ApprovalDecisionKind
	comment  string
	valid    bool
}

func (o ApprovalElicitOutcome) IsValid() bool {
	return o.valid && o.action.IsValid() && o.decision.IsValid()
}

func (o ApprovalElicitOutcome) IsZero() bool { return !o.IsValid() }

func (o ApprovalElicitOutcome) Action() ElicitAction {
	if !o.IsValid() {
		return ElicitActionInvalid
	}
	return o.action
}

func (o ApprovalElicitOutcome) Decision() ports.ApprovalDecisionKind {
	if !o.IsValid() {
		return ports.ApprovalDecisionInvalid
	}
	return o.decision
}

func (o ApprovalElicitOutcome) Comment() string {
	if !o.IsValid() {
		return ""
	}
	return o.comment
}

func (o ApprovalElicitOutcome) Approved() bool {
	return o.IsValid() && o.action == ElicitActionAccept && o.decision == ports.ApprovalDecisionApproved
}

func (o ApprovalElicitOutcome) Denied() bool {
	return !o.IsValid() || o.decision == ports.ApprovalDecisionDenied
}

func (o ApprovalElicitOutcome) Canceled() bool {
	return o.IsValid() && o.decision == ports.ApprovalDecisionCanceled
}

func (o ApprovalElicitOutcome) Equal(other ApprovalElicitOutcome) bool {
	return o.IsValid() && other.IsValid() && o.action == other.action && o.decision == other.decision && o.comment == other.comment
}

func DecodeApprovalElicitResult(raw jsontext.Value) (ApprovalElicitOutcome, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ApprovalElicitOutcome{}, fmt.Errorf("%w: result is invalid", ErrElicitationInvalid)
	}
	var wire ElicitResultWire
	if err := jsonv2.Unmarshal(trimmed, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ApprovalElicitOutcome{}, fmt.Errorf("%w: %w", ErrElicitationInvalid, err)
	}
	action, err := ParseElicitAction(wire.Action)
	if err != nil {
		return ApprovalElicitOutcome{}, err
	}
	switch action {
	case ElicitActionDecline:
		if !IsOptionalJSONObject(wire.Content) {
			return ApprovalElicitOutcome{}, fmt.Errorf("%w: content is invalid", ErrElicitationInvalid)
		}
		return ApprovalElicitOutcome{action: action, decision: ports.ApprovalDecisionDenied, valid: true}, nil
	case ElicitActionCancel:
		if !IsOptionalJSONObject(wire.Content) {
			return ApprovalElicitOutcome{}, fmt.Errorf("%w: content is invalid", ErrElicitationInvalid)
		}
		return ApprovalElicitOutcome{action: action, decision: ports.ApprovalDecisionCanceled, valid: true}, nil
	case ElicitActionAccept:
		confirm, cleanComment, err := decodeAcceptElicitContent(wire.Content, MaxElicitCommentBytes)
		if err != nil {
			return ApprovalElicitOutcome{}, err
		}
		decision := ports.ApprovalDecisionDenied
		if confirm {
			decision = ports.ApprovalDecisionApproved
		}
		return ApprovalElicitOutcome{action: action, decision: decision, comment: cleanComment, valid: true}, nil
	default:
		return ApprovalElicitOutcome{}, ErrElicitationInvalid
	}
}

func DecodeApprovalElicitResponse(resp Response, expectedDigest security.Digest) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	if !expectedDigest.IsValid() {
		return zero, fmt.Errorf("%w: invalid SHA-256 digest for envelope_digest (expected sha256:<64 hex chars>)", ErrElicitationInvalid)
	}
	if err := validateElicitRPCEnvelope(resp); err != nil {
		return zero, err
	}
	if resp.Error != nil {
		return zero, fmt.Errorf("%w: %s", ErrElicitationInvalid, formatSanitizedRPCError(resp.Error.Code, resp.Error.Message, maxElicitRPCErrBytes))
	}
	outcome, err := DecodeApprovalElicitResult(resp.Result)
	if err != nil {
		return zero, err
	}
	decisionResp, err := ports.NewApprovalDecisionResponse(outcome.Decision(), expectedDigest, ports.ApprovalChannelMCPElicitation, outcome.Comment())
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrElicitationInvalid, err)
	}
	return decisionResp, nil
}

func validateElicitRPCEnvelope(resp Response) error {
	if resp.JSONRPC != JSONRPCVersion {
		return fmt.Errorf("%w: jsonrpc mismatch: expected %s, got %s", ErrElicitationInvalid, JSONRPCVersion, resp.JSONRPC)
	}
	if !hasValidOptionID(resp.ID) {
		return fmt.Errorf("%w: %w", ErrElicitationInvalid, ErrInvalidRequestID)
	}
	hasResult, hasError := hasJSONToken(resp.Result), resp.Error != nil
	if hasResult && hasError {
		return fmt.Errorf("%w: result and error are mutually exclusive", ErrElicitationInvalid)
	}
	if !hasResult && !hasError {
		return fmt.Errorf("%w: exactly one of result|error must be specified", ErrElicitationInvalid)
	}
	return nil
}
