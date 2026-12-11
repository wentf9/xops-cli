package inventory

import (
	"encoding/json/jsontext"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

const MaxNodeProfiles = 8

type ProfileSpec struct {
	ID                   ProfileID
	IdentityRef          algebraic.Option[IdentityID]
	Proxy                option.ProxyRoute
	Options              option.OptionLayer
	Execution            algebraic.Option[execution.LaunchProfile]
	Privilege            algebraic.Option[PrivilegePolicy]
	PrivilegePasswordRef algebraic.Option[secret.Ref]
	Tags                 []Tag
	Description          string
}

//xops:opaque
//xops:failclosed
type Profile struct {
	id                   ProfileID
	identityRef          algebraic.Option[IdentityID]
	proxy                option.ProxyRoute
	options              option.OptionLayer
	execution            algebraic.Option[execution.LaunchProfile]
	privilege            algebraic.Option[PrivilegePolicy]
	privilegePasswordRef algebraic.Option[secret.Ref]
	tags                 []Tag
	description          string
	valid                bool
}

func NewProfile(spec ProfileSpec) (Profile, error) {
	if err := validateProfileHeader(spec); err != nil {
		return Profile{}, err
	}
	if err := validateProfilePrivilege(spec.Privilege, spec.PrivilegePasswordRef); err != nil {
		return Profile{}, err
	}
	desc, tags, err := sanitizeDescAndSortedTags(spec.Description, spec.Tags, Tag.IsZero, Tag.Compare, Tag.Equal, ErrInvalidProfile)
	if err != nil {
		return Profile{}, err
	}
	proxy := spec.Proxy
	if proxy == nil {
		proxy = option.NewProxyUnset()
	}
	return Profile{
		spec.ID, spec.IdentityRef, option.ComposeProxyRoute(proxy, nil), spec.Options.Compose(option.UnsetOptionLayer()),
		spec.Execution, spec.Privilege, spec.PrivilegePasswordRef, tags, desc, true,
	}, nil
}

func validateProfileHeader(spec ProfileSpec) error {
	if !spec.ID.IsValid() {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "id"))
	}
	if iid, ok := spec.IdentityRef.Get(); ok && !iid.IsValid() {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "identity_ref"))
	}
	if prof, ok := spec.Execution.Get(); ok && !prof.IsValid() {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "execution"))
	}
	if option.ValidateProxyRoute(spec.Proxy) != nil || spec.Options.Validate() != nil {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "profile_options"))
	}
	if field, forbidden := spec.Options.FirstNodeForbiddenOptionField(); forbidden {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyInventoryProfileOptionForbidden, domi18n.Str("field", field))
	}
	return nil
}

func validateProfilePrivilege(privOpt algebraic.Option[PrivilegePolicy], refOpt algebraic.Option[secret.Ref]) error {
	priv, hasPriv := privOpt.Get()
	ref, hasRef := refOpt.Get()
	if hasPriv && !priv.IsValid() {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege"))
	}
	if hasRef && !ref.IsValid() {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_password_ref"))
	}
	if !hasPriv && hasRef {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyInventoryProfilePrivRefRequiresPolicy)
	}
	if hasPriv && priv.Method() == PrivilegePolicyNone && hasRef {
		return domi18n.EF(ErrInvalidProfile, domi18n.KeyCommonMutuallyExclusive,
			domi18n.Str("first", "privilege.none"), domi18n.Str("second", "privilege_password_ref"))
	}
	return nil
}

func (p Profile) IsValid() bool {
	if !p.valid || !p.id.IsValid() {
		return false
	}
	if iid, ok := p.identityRef.Get(); ok && !iid.IsValid() {
		return false
	}
	if ep, ok := p.execution.Get(); ok && !ep.IsValid() {
		return false
	}
	priv, hasPriv := p.privilege.Get()
	ref, hasRef := p.privilegePasswordRef.Get()
	if (hasPriv && !priv.IsValid()) || (hasRef && !ref.IsValid()) {
		return false
	}
	return !hasRef || (hasPriv && priv.Method() != PrivilegePolicyNone)
}

func (p Profile) IsZero() bool { return !p.IsValid() }
func (p Profile) ID() ProfileID {
	if p.IsValid() {
		return p.id
	}
	return ProfileID{}
}
func (p Profile) Tags() []Tag {
	if p.IsValid() {
		return slices.Clone(p.tags)
	}
	return nil
}
func (p Profile) Description() string { return algebraic.OrZero(p.IsValid(), p.description) }
func (p Profile) IdentityRef() algebraic.Option[IdentityID] {
	return algebraic.OrZero(p.IsValid(), p.identityRef)
}
func (p Profile) Proxy() option.ProxyRoute {
	if p.IsValid() && p.proxy != nil {
		return option.ComposeProxyRoute(p.proxy, nil)
	}
	return option.ProxyRoute(option.NewProxyUnset())
}
func (p Profile) Options() option.OptionLayer {
	if p.IsValid() {
		return p.options.Compose(option.UnsetOptionLayer())
	}
	return option.UnsetOptionLayer()
}
func (p Profile) Execution() algebraic.Option[execution.LaunchProfile] {
	return algebraic.OrZero(p.IsValid(), p.execution)
}
func (p Profile) Privilege() algebraic.Option[PrivilegePolicy] {
	return algebraic.OrZero(p.IsValid(), p.privilege)
}
func (p Profile) PrivilegePasswordRef() algebraic.Option[secret.Ref] {
	return algebraic.OrZero(p.IsValid(), p.privilegePasswordRef)
}

func (p Profile) Equal(o Profile) bool {
	return p.IsValid() && o.IsValid() &&
		p.id.Equal(o.id) &&
		equalOptionFunc(p.identityRef, o.identityRef, IdentityID.Equal) &&
		option.EqualProxyRoute(p.proxy, o.proxy) &&
		p.options.Equal(o.options) &&
		equalOptionFunc(p.execution, o.execution, execution.LaunchProfile.Equal) &&
		equalOptionFunc(p.privilege, o.privilege, PrivilegePolicy.Equal) &&
		equalOptionFunc(p.privilegePasswordRef, o.privilegePasswordRef, secret.Ref.Equal) &&
		slices.EqualFunc(p.tags, o.tags, Tag.Equal) &&
		p.description == o.description
}

type profileWire struct {
	ID                   ProfileID                                 `json:"id"`
	IdentityRef          algebraic.Option[IdentityID]              `json:"identity,omitzero"`
	Proxy                proxyRouteField                           `json:"proxy,omitzero"`
	Options              option.OptionLayer                        `json:"options,omitzero"`
	Execution            algebraic.Option[execution.LaunchProfile] `json:"execution,omitzero"`
	Privilege            algebraic.Option[PrivilegePolicy]         `json:"privilege,omitzero"`
	PrivilegePasswordRef algebraic.Option[secret.Ref]              `json:"privilege_password_ref,omitzero"`
	Tags                 []Tag                                     `json:"tags,omitzero"`
	Description          string                                    `json:"description,omitzero"`
}

func (p Profile) MarshalJSONTo(e *jsontext.Encoder) error {
	return marshalValidWire(e, p.IsValid(), ErrInvalidProfile, profileWire{
		p.id, p.identityRef, proxyRouteField{p.proxy}, p.options, p.execution, p.privilege, p.privilegePasswordRef, p.tags, p.description,
	})
}

func (p *Profile) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(p, d, ErrInvalidProfile, func(w profileWire) (Profile, error) {
		return NewProfile(ProfileSpec{w.ID, w.IdentityRef, w.Proxy.route, w.Options, w.Execution, w.Privilege, w.PrivilegePasswordRef, w.Tags, w.Description})
	})
}
