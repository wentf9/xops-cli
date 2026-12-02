package invval

import (
	"encoding/json/jsontext"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// MaxNodeProfiles 表示单节点允许绑定的最大复用模板 Profile 数量（有序去重）。
const MaxNodeProfiles = invgraph.MaxNodeProfiles

// ProfileSpec 是构造不可变复用模板 Profile 的显式入参规格。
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

// Profile 表示可被节点有序复用或被顶层只读 adhoc_rules 引用的不可变连接配置模板；零值恒无效并失败关闭。
//
// 构造期强制约束（ADR-021 R-M1）：
//   - Profile 间严禁嵌套继承，从结构上物理杜绝模板环路；
//   - Options 严禁设置 hostname/port/user/proxy（4 项实体独占字段）；
//   - 严禁配置孤立的 PrivilegePasswordRef（未声明 Privilege 时不得携带密码引用）；
//   - 严禁将 PrivilegePolicyNone 与 PrivilegePasswordRef.IsSome() 同设。
//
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

// NewProfile 校验模板标识、可选身份引用、代理路由、选项层、执行配置、提权策略组合约束、描述与标签，构造不可变 Profile。
func NewProfile(spec ProfileSpec) (Profile, error) {
	if err := validateProfileHeader(spec); err != nil {
		return Profile{}, err
	}
	if err := validateProfilePrivilege(spec.Privilege, spec.PrivilegePasswordRef); err != nil {
		return Profile{}, err
	}
	desc, tags, err := invgraph.SanitizeDescAndSortedTags(spec.Description, spec.Tags, Tag.IsZero, Tag.Compare, Tag.Equal, ErrInvalidProfile)
	if err != nil {
		return Profile{}, err
	}
	proxy := pickIf(spec.Proxy != nil, spec.Proxy, option.ProxyRoute(option.NewProxyUnset()))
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

// IsValid 报告 Profile 是否经过合法构造并满足全部结构化不变量；零值恒返回 false。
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

func (p Profile) IsZero() bool        { return !p.IsValid() }
func (p Profile) ID() ProfileID       { return pickIf(p.IsValid(), p.id, ProfileID{}) }
func (p Profile) Tags() []Tag         { return pickIf(p.IsValid(), slices.Clone(p.tags), nil) }
func (p Profile) Description() string { return pickIf(p.IsValid(), p.description, "") }
func (p Profile) IdentityRef() algebraic.Option[IdentityID] {
	return pickIf(p.IsValid(), p.identityRef, algebraic.None[IdentityID]())
}
func (p Profile) Proxy() option.ProxyRoute {
	return pickIf(p.IsValid() && p.proxy != nil, option.ComposeProxyRoute(p.proxy, nil), option.ProxyRoute(option.NewProxyUnset()))
}
func (p Profile) Options() option.OptionLayer {
	return pickIf(p.IsValid(), p.options.Compose(option.UnsetOptionLayer()), option.UnsetOptionLayer())
}
func (p Profile) Execution() algebraic.Option[execution.LaunchProfile] {
	return pickIf(p.IsValid(), p.execution, algebraic.None[execution.LaunchProfile]())
}
func (p Profile) Privilege() algebraic.Option[PrivilegePolicy] {
	return pickIf(p.IsValid(), p.privilege, algebraic.None[PrivilegePolicy]())
}
func (p Profile) PrivilegePasswordRef() algebraic.Option[secret.Ref] {
	return pickIf(p.IsValid(), p.privilegePasswordRef, algebraic.None[secret.Ref]())
}

// Equal 执行值语义等价判定；任一无效恒返回 false。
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

type (
	profileProxyField struct{ route option.ProxyRoute }
	profileWire       struct {
		ID                   ProfileID                                 `json:"id"`
		IdentityRef          algebraic.Option[IdentityID]              `json:"identity,omitzero"`
		Proxy                profileProxyField                         `json:"proxy,omitzero"`
		Options              option.OptionLayer                        `json:"options,omitzero"`
		Execution            algebraic.Option[execution.LaunchProfile] `json:"execution,omitzero"`
		Privilege            algebraic.Option[PrivilegePolicy]         `json:"privilege,omitzero"`
		PrivilegePasswordRef algebraic.Option[secret.Ref]              `json:"privilege_password_ref,omitzero"`
		Tags                 []Tag                                     `json:"tags,omitzero"`
		Description          string                                    `json:"description,omitzero"`
	}
)

func (f profileProxyField) IsZero() bool {
	return f.route == nil || option.EqualProxyRoute(f.route, option.NewProxyUnset())
}
func (f profileProxyField) MarshalJSONTo(e *jsontext.Encoder) error {
	return option.MarshalProxyRouteTo(e, f.route)
}
func (f *profileProxyField) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	r, err := option.UnmarshalProxyRouteFrom(d)
	f.route = pickIf(err == nil, r, nil)
	return err
}

// MarshalJSONTo 为 Profile 提供值接收者 Go 1.27 JSON/v2 确定性编码；零值失败关闭。
func (p Profile) MarshalJSONTo(e *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(e, p.IsValid(), ErrInvalidProfile, profileWire{
		p.id, p.identityRef, profileProxyField{p.proxy}, p.options, p.execution, p.privilege, p.privilegePasswordRef, p.tags, p.description,
	})
}

// UnmarshalJSONFrom 为 Profile 提供严格失败关闭 JSON/v2 解码，拒绝 null、未知字段与非法约束组合。
func (p *Profile) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	return unmarshalJSONStrict(p, d, ErrInvalidProfile, func(w profileWire) (Profile, error) {
		return NewProfile(ProfileSpec{w.ID, w.IdentityRef, w.Proxy.route, w.Options, w.Execution, w.Privilege, w.PrivilegePasswordRef, w.Tags, w.Description})
	})
}
