package opstream

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

//xops:opaque
//xops:failclosed
type SecretReferencedError struct {
	sentinel  error
	subject   string
	ref       secret.Ref
	refs      []inventory.SecretReference
	detailKey domi18n.MessageID
	valid     bool
}

func NewSecretReferencedErrorForSubject(sentinel error, subject string, refs []inventory.SecretReference) *SecretReferencedError {
	parsedRef, _ := secret.ParseRef(subject)
	return &SecretReferencedError{
		sentinel:  sentinel,
		subject:   subject,
		ref:       parsedRef,
		refs:      slices.Clone(refs),
		detailKey: domi18n.KeyUCInvSecretRefDetail,
		valid:     sentinel != nil && subject != "" && len(refs) > 0,
	}
}

func NewSecretReferencedErrorForRef(sentinel error, ref secret.Ref, refs []inventory.SecretReference) *SecretReferencedError {
	return &SecretReferencedError{
		sentinel:  sentinel,
		subject:   ref.String(),
		ref:       ref,
		refs:      slices.Clone(refs),
		detailKey: domi18n.KeyUCCredSecretRefDetail,
		valid:     sentinel != nil && ref.IsValid() && len(refs) > 0,
	}
}

func (e *SecretReferencedError) IsValid() bool {
	return e != nil && e.valid && e.sentinel != nil && e.subject != "" && len(e.refs) > 0
}

func (e *SecretReferencedError) Subject() string {
	if !e.IsValid() {
		return ""
	}
	return e.subject
}

func (e *SecretReferencedError) Ref() secret.Ref {
	if !e.IsValid() {
		var zero secret.Ref
		return zero
	}
	return e.ref
}

func (e *SecretReferencedError) References() []inventory.SecretReference {
	if !e.IsValid() {
		return nil
	}
	return slices.Clone(e.refs)
}

func (e *SecretReferencedError) Unwrap() error {
	if !e.IsValid() {
		return nil
	}
	return e.sentinel
}

var _ domi18n.LocalizableNode = (*SecretReferencedError)(nil)

func (e *SecretReferencedError) LocalizableView() domi18n.ErrorNode {
	if !e.IsValid() {
		return domi18n.ErrorNode{Message: domi18n.NewMessage(domi18n.KeyUCCredSecretReferenced)}
	}
	if e.detailKey == domi18n.KeyUCCredSecretRefDetail {
		return domi18n.ErrorNode{
			Sentinel: e.sentinel,
			Message: domi18n.NewMessage(
				domi18n.KeyUCCredSecretRefDetail,
				domi18n.BoundStr("ref", e.subject),
				domi18n.Int("count", len(e.refs)),
				domi18n.BoundStr("location", e.refs[0].Location.String()),
				domi18n.BoundStr("owner", e.refs[0].OwnerID),
			),
		}
	}
	return domi18n.ErrorNode{
		Sentinel: e.sentinel,
		Message: domi18n.NewMessage(
			domi18n.KeyUCInvSecretRefDetail,
			domi18n.BoundStr("subject", e.subject),
			domi18n.Int("count", len(e.refs)),
		),
	}
}

func (e *SecretReferencedError) Error() string {
	return domi18n.CanonicalError(e)
}
