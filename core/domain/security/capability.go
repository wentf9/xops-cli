package security

import "cmp"

//xops:failclosed
type Capability interface {
	sealedCapability()
}

type sealedCap struct{}

func (sealedCap) sealedCapability() {}

type (
	CapInspect  struct{ sealedCap }
	CapExecute  struct{ sealedCap }
	CapFileRead struct{ sealedCap }
	CapFileMut  struct{ sealedCap }
	CapTransfer struct{ sealedCap }
	CapTunnel   struct{ sealedCap }
	CapMutate   struct{ sealedCap }
)

func (CapInspect) Kind() CapabilityKind { return CapabilityInspect }

func (CapExecute) Kind() CapabilityKind { return CapabilityExecute }

func (CapFileRead) Kind() CapabilityKind { return CapabilityFileRead }

func (CapFileMut) Kind() CapabilityKind { return CapabilityFileMut }

func (CapTransfer) Kind() CapabilityKind { return CapabilityTransfer }

func (CapTunnel) Kind() CapabilityKind { return CapabilityTunnel }

func (CapMutate) Kind() CapabilityKind { return CapabilityMutate }

//xops:opaque
//xops:failclosed
type CapabilityKind uint8

const (
	CapabilityInvalid CapabilityKind = iota
	CapabilityInspect
	CapabilityExecute
	CapabilityFileRead
	CapabilityFileMut
	CapabilityTransfer
	CapabilityTunnel
	CapabilityMutate
)

func CapabilityKindOf[C Capability]() CapabilityKind {
	var zero C
	return capabilityKindFromValue(zero)
}

func capabilityKindFromValue(c Capability) CapabilityKind {
	switch c.(type) {
	case CapInspect, *CapInspect:
		return CapabilityInspect
	case CapExecute, *CapExecute:
		return CapabilityExecute
	case CapFileRead, *CapFileRead:
		return CapabilityFileRead
	case CapFileMut, *CapFileMut:
		return CapabilityFileMut
	case CapTransfer, *CapTransfer:
		return CapabilityTransfer
	case CapTunnel, *CapTunnel:
		return CapabilityTunnel
	case CapMutate, *CapMutate:
		return CapabilityMutate
	default:
		return CapabilityInvalid
	}
}

func ParseCapabilityKind(raw string) (CapabilityKind, error) {
	return parseEnumByName(raw, CapabilityInspect, CapabilityMutate, CapabilityInvalid, CapabilityKind.String, ErrInvalidCapability)
}

func (k CapabilityKind) IsValid() bool { return k >= CapabilityInspect && k <= CapabilityMutate }

func (k CapabilityKind) IsZero() bool { return k == CapabilityInvalid }

func (k CapabilityKind) normCode() uint8 {
	if !k.IsValid() {
		return 0
	}
	return uint8(k)
}

func (k CapabilityKind) Compare(other CapabilityKind) int {
	return cmp.Compare(k.normCode(), other.normCode())
}

func (k CapabilityKind) String() string {
	return enumName(uint8(k), "invalid", "invalid", "inspect", "execute", "file_read", "file_mut", "transfer", "tunnel", "mutate")
}

func (k CapabilityKind) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, k.IsValid(), k.String(), ErrInvalidCapability, uint8(k))
}

func (k CapabilityKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }

func (k *CapabilityKind) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(k, CapabilityInvalid, text, ParseCapabilityKind)
}
