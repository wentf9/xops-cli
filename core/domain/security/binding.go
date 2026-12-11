package security

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

const operationBindingDomainTag = "xops.security.operation_binding.v1"

type OperationBindingSpec struct {
	Capability     CapabilityKind
	Tool           string
	Action         string
	NodeID         string
	NodeIDs        []string
	Endpoint       algebraic.Option[netaddr.Endpoint]
	CanonicalPaths []string
	RecursivePaths []string
	CommandDigest  algebraic.Option[Digest]
	PlanDigest     algebraic.Option[Digest]
	Parameters     map[string]string
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type OperationBinding struct {
	capability     CapabilityKind
	tool           string
	action         string
	nodeID         string
	nodeIDs        []string
	endpoint       algebraic.Option[netaddr.Endpoint]
	canonicalPaths []string
	recursivePaths []string
	commandDigest  algebraic.Option[Digest]
	planDigest     algebraic.Option[Digest]
	parameters     []bindingParam
	valid          bool
}

func NewOperationBinding(spec OperationBindingSpec) (OperationBinding, error) {
	if err := validateBindingSpec(spec); err != nil {
		return OperationBinding{}, err
	}
	nodeIDs, err := canonicalizeUniqueFiltered(spec.NodeIDs, "node_ids", ErrInvalidOperationBinding, IsValidNodeID)
	if err != nil {
		return OperationBinding{}, err
	}
	canonicalPaths, err := canonicalizeUniqueStrings(spec.CanonicalPaths, "canonical_paths", ErrInvalidOperationBinding)
	if err != nil {
		return OperationBinding{}, err
	}
	recursivePaths, err := canonicalizeUniqueStrings(spec.RecursivePaths, "recursive_paths", ErrInvalidOperationBinding)
	if err != nil {
		return OperationBinding{}, err
	}
	params, err := canonicalizeBindingParams(spec.Parameters, ErrInvalidOperationBinding)
	if err != nil {
		return OperationBinding{}, err
	}
	return OperationBinding{
		capability: spec.Capability, tool: spec.Tool, action: spec.Action,
		nodeID: spec.NodeID, nodeIDs: nodeIDs, endpoint: spec.Endpoint,
		canonicalPaths: canonicalPaths, recursivePaths: recursivePaths,
		commandDigest: spec.CommandDigest, planDigest: spec.PlanDigest,
		parameters: params, valid: true,
	}, nil
}

func validateBindingSpec(spec OperationBindingSpec) error {
	switch {
	case !spec.Capability.IsValid():
		return domi18n.WrapSentinel(ErrInvalidOperationBinding, ErrInvalidCapability)
	case !isValidASCIIToken(spec.Tool, maxOperationIDLen) || !isValidASCIIToken(spec.Action, maxOperationIDLen):
		return domi18n.EF(ErrInvalidOperationBinding, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tool/action"))
	case spec.NodeID != "" && !IsValidNodeID(spec.NodeID):
		return domi18n.EF(ErrInvalidOperationBinding, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "node_id"), domi18n.BoundStr("value", spec.NodeID))
	case optInvalid(spec.Endpoint) || optInvalid(spec.CommandDigest) || optInvalid(spec.PlanDigest):
		return domi18n.EF(ErrInvalidOperationBinding, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "endpoint/digest"))
	}
	return nil
}

func (b OperationBinding) IsValid() bool {
	return b.valid && b.capability.IsValid() && b.tool != "" && b.action != ""
}

func (b OperationBinding) IsZero() bool { return !b.IsValid() }

func (b OperationBinding) Capability() CapabilityKind {
	if !b.IsValid() {
		return CapabilityInvalid
	}
	return b.capability
}

func (b OperationBinding) Tool() string { return b.tool }

func (b OperationBinding) Action() string { return b.action }

func (b OperationBinding) NodeID() string { return b.nodeID }

func (b OperationBinding) NodeIDs() []string { return slices.Clone(b.nodeIDs) }

func (b OperationBinding) Endpoint() algebraic.Option[netaddr.Endpoint] { return b.endpoint }

func (b OperationBinding) CanonicalPaths() []string { return slices.Clone(b.canonicalPaths) }

func (b OperationBinding) RecursivePaths() []string { return slices.Clone(b.recursivePaths) }

func (b OperationBinding) CommandDigest() algebraic.Option[Digest] { return b.commandDigest }

func (b OperationBinding) PlanDigest() algebraic.Option[Digest] { return b.planDigest }

func (b OperationBinding) Parameters() map[string]string {
	if !b.IsValid() {
		return nil
	}
	return bindingParamsToMap(b.parameters)
}

func (b OperationBinding) Param(key string) (string, bool) {
	if !b.IsValid() {
		return "", false
	}
	return lookupBindingParam(b.parameters, key)
}

func (b OperationBinding) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !b.valid || !b.IsValid() {
		return ErrInvalidOperationBinding
	}
	enc := newCanonicalEncoder(w)
	enc.writeString(operationBindingDomainTag)
	enc.writeUint8(uint8(b.capability))
	enc.writeString(b.tool)
	enc.writeString(b.action)
	enc.writeString(b.nodeID)
	enc.writeStrings(b.nodeIDs)
	enc.writeOptEndpoint(b.endpoint)
	enc.writeStrings(b.canonicalPaths)
	enc.writeStrings(b.recursivePaths)
	enc.writeOptDigest(b.commandDigest)
	enc.writeOptDigest(b.planDigest)
	enc.writeParams(b.parameters)
	return enc.Err()
}

func (b OperationBinding) Digest() (Digest, error) { return digestCanonical(b.WriteCanonical) }

func (b OperationBinding) Equal(other OperationBinding) bool {
	return b.IsValid() && other.IsValid() && b.capability == other.capability && b.tool == other.tool &&
		b.action == other.action && b.nodeID == other.nodeID && slices.Equal(b.nodeIDs, other.nodeIDs) &&
		equalOpt(b.endpoint, other.endpoint) && slices.Equal(b.canonicalPaths, other.canonicalPaths) &&
		slices.Equal(b.recursivePaths, other.recursivePaths) && equalOpt(b.commandDigest, other.commandDigest) &&
		equalOpt(b.planDigest, other.planDigest) && slices.Equal(b.parameters, other.parameters)
}

type operationBindingWire struct {
	Capability     algebraic.Option[CapabilityKind]   `json:"capability"`
	Tool           algebraic.Option[string]           `json:"tool"`
	Action         algebraic.Option[string]           `json:"action"`
	NodeID         string                             `json:"node_id,omitzero"`
	NodeIDs        []string                           `json:"node_ids,omitzero"`
	Endpoint       algebraic.Option[netaddr.Endpoint] `json:"endpoint,omitzero"`
	CanonicalPaths []string                           `json:"canonical_paths,omitzero"`
	RecursivePaths []string                           `json:"recursive_paths,omitzero"`
	CommandDigest  algebraic.Option[Digest]           `json:"command_digest,omitzero"`
	PlanDigest     algebraic.Option[Digest]           `json:"plan_digest,omitzero"`
	Parameters     map[string]string                  `json:"parameters,omitzero"`
}

func (b OperationBinding) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !b.IsValid() {
		return ErrInvalidOperationBinding
	}
	return jsonv2.MarshalEncode(enc, operationBindingWire{
		Capability: algebraic.Some(b.capability), Tool: algebraic.Some(b.tool), Action: algebraic.Some(b.action),
		NodeID: b.nodeID, NodeIDs: b.nodeIDs, Endpoint: b.endpoint, CanonicalPaths: b.canonicalPaths,
		RecursivePaths: b.recursivePaths, CommandDigest: b.commandDigest, PlanDigest: b.planDigest,
		Parameters: b.Parameters(),
	})
}

func (b *OperationBinding) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(b, dec, ErrInvalidOperationBinding, func(w operationBindingWire) (OperationBinding, error) {
		capKind, okC := w.Capability.Get()
		tool, okT := w.Tool.Get()
		action, okA := w.Action.Get()
		if !okC || !okT || !okA {
			return OperationBinding{}, domi18n.EF(ErrInvalidOperationBinding, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", "capability/tool/action"))
		}
		return NewOperationBinding(OperationBindingSpec{
			Capability: capKind, Tool: tool, Action: action, NodeID: w.NodeID, NodeIDs: w.NodeIDs,
			Endpoint: w.Endpoint, CanonicalPaths: w.CanonicalPaths, RecursivePaths: w.RecursivePaths,
			CommandDigest: w.CommandDigest, PlanDigest: w.PlanDigest, Parameters: w.Parameters,
		})
	})
}
