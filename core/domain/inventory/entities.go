package inventory

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// NodeOrigin 是节点来源分类的封闭代数和类型（ADR-021 收敛为二态）：
// *OriginManaged | *OriginAdHoc。
//
//xops:failclosed
type NodeOrigin interface {
	sealedNodeOrigin()
	Kind() option.OriginKind
	IsValid() bool
}

// OriginManaged 与 OriginAdHoc 为全部封闭来源变体（不可变）。
//
//xops:opaque
//xops:failclosed
type OriginManaged struct{ valid bool }

//xops:opaque
//xops:failclosed
type OriginAdHoc struct {
	parentNode algebraic.Option[NodeID]
	valid      bool
}

// NewOriginManaged 与 NewOriginAdHoc 构造节点来源。
func NewOriginManaged() *OriginManaged { return &OriginManaged{true} }
func NewOriginAdHoc(parentNode algebraic.Option[NodeID]) (*OriginAdHoc, error) {
	if pid, ok := parentNode.Get(); ok && !pid.IsValid() {
		return nil, domi18n.EF(ErrInvalidNodeOrigin, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "parent_node"))
	}
	return &OriginAdHoc{parentNode, true}, nil
}

func (*OriginManaged) sealedNodeOrigin() {}
func (*OriginAdHoc) sealedNodeOrigin()   {}

// 两类节点来源变体的零值与 nil 安全只读访问器。
func (o *OriginManaged) IsValid() bool           { return o != nil && o.valid }
func (o *OriginManaged) Kind() option.OriginKind { return kindIf(o.IsValid(), option.OriginManaged) }
func (o *OriginAdHoc) IsValid() bool             { return o != nil && o.valid }
func (o *OriginAdHoc) Kind() option.OriginKind   { return kindIf(o.IsValid(), option.OriginAdHoc) }
func (o *OriginAdHoc) ParentNode() algebraic.Option[NodeID] {
	return getValid(o, func(v *OriginAdHoc) algebraic.Option[NodeID] { return v.parentNode })
}

// ToOptionOriginKind 穷尽地将 NodeOrigin 投影为 option.OriginKind；nil 或无效变体返回 option.OriginInvalid。
func ToOptionOriginKind(origin NodeOrigin) option.OriginKind {
	if origin == nil {
		return option.OriginInvalid
	}
	switch v := origin.(type) {
	case *OriginManaged, *OriginAdHoc:
		return v.Kind()
	default:
		return option.OriginInvalid
	}
}

// EqualNodeOrigin 严格比对两个 NodeOrigin 是否均有效且完全一致（nil 或零值恒返回 false）。
func EqualNodeOrigin(a, b NodeOrigin) bool {
	if a == nil || b == nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	switch va := a.(type) {
	case *OriginManaged:
		vb, ok := b.(*OriginManaged)
		return ok && vb.IsValid()
	case *OriginAdHoc:
		vb, ok := b.(*OriginAdHoc)
		return ok && vb.IsValid() && algebraic.EqualOption(va.parentNode, vb.parentNode)
	default:
		return false
	}
}

// HostSpec、IdentitySpec 与 NodeSpec 是构造不可变核心资产实体的显式入参规格。
type (
	HostSpec struct {
		ID          HostID
		Endpoint    netaddr.Endpoint
		Aliases     []Alias
		Description string
		Tags        []Tag
		SyncSource  algebraic.Option[SyncSource]
	}
	IdentitySpec struct {
		ID          IdentityID
		User        option.Username
		Auth        AuthMethod
		Description string
		Tags        []Tag
		SyncSource  algebraic.Option[SyncSource]
	}
	NodeSpec struct {
		ID                   NodeID
		HostRef              HostID
		IdentityRef          algebraic.Option[IdentityID]
		Profiles             []ProfileID
		Aliases              []Alias
		Tags                 []Tag
		Proxy                option.ProxyRoute
		Execution            algebraic.Option[execution.LaunchProfile]
		Options              option.OptionLayer
		Privilege            algebraic.Option[PrivilegePolicy]
		PrivilegePasswordRef algebraic.Option[secret.Ref]
		Origin               NodeOrigin
		SyncSource           algebraic.Option[SyncSource]
		Description          string
	}
)

// Host、Identity 与 Node 分别为资产图中的不可变主机端点、认证身份与目标节点实体；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type Host struct {
	id          HostID
	endpoint    netaddr.Endpoint
	aliases     []Alias
	description string
	tags        []Tag
	syncSource  algebraic.Option[SyncSource]
	valid       bool
}

//xops:opaque
//xops:failclosed
type Identity struct {
	id          IdentityID
	user        option.Username
	auth        AuthMethod
	description string
	tags        []Tag
	syncSource  algebraic.Option[SyncSource]
	valid       bool
}

//xops:opaque
//xops:failclosed
type Node struct {
	id                   NodeID
	hostRef              HostID
	identityRef          algebraic.Option[IdentityID]
	profiles             []ProfileID
	aliases              []Alias
	tags                 []Tag
	proxy                option.ProxyRoute
	execution            algebraic.Option[execution.LaunchProfile]
	options              option.OptionLayer
	privilege            algebraic.Option[PrivilegePolicy]
	privilegePasswordRef algebraic.Option[secret.Ref]
	origin               NodeOrigin
	syncSource           algebraic.Option[SyncSource]
	description          string
	valid                bool
}

// NewHost 校验主机标识、端点、规范排序去重别名（上限约束且不得与自身 HostID 同名）、描述、标签与可选 SyncSource 并构造不可变 Host。
func NewHost(spec HostSpec) (Host, error) {
	if !spec.ID.IsValid() || !spec.Endpoint.IsValid() {
		return Host{}, domi18n.EF(ErrInvalidHost, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "id/endpoint"))
	}
	if err := validateOptionalSyncSource(spec.SyncSource, ErrInvalidHost); err != nil {
		return Host{}, err
	}
	aliases, err := canonicalizeAliases(spec.Aliases, spec.ID.String())
	if err != nil {
		return Host{}, domi18n.WrapSentinel(ErrInvalidHost, err)
	}
	desc, tags, err := sanitizeDescAndTags(spec.Description, spec.Tags, ErrInvalidHost)
	if err != nil {
		return Host{}, err
	}
	return Host{id: spec.ID, endpoint: spec.Endpoint, aliases: aliases, description: desc, tags: tags, syncSource: spec.SyncSource, valid: true}, nil
}

// NewIdentity 校验身份标识、用户名、不可变认证方式、描述、标签与可选 SyncSource 并构造不可变 Identity。
func NewIdentity(spec IdentitySpec) (Identity, error) {
	if !spec.ID.IsValid() || !spec.User.IsValid() {
		return Identity{}, domi18n.EF(ErrInvalidIdentity, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "id/user"))
	}
	if err := validateOptionalSyncSource(spec.SyncSource, ErrInvalidIdentity); err != nil {
		return Identity{}, err
	}
	if err := validateAuthMethodDepth(spec.Auth, 1, make(map[*AuthComposite]bool)); err != nil {
		return Identity{}, domi18n.WrapSentinel(ErrInvalidIdentity, err)
	}
	desc, tags, err := sanitizeDescAndTags(spec.Description, spec.Tags, ErrInvalidIdentity)
	if err != nil {
		return Identity{}, err
	}
	return Identity{spec.ID, spec.User, spec.Auth, desc, tags, spec.SyncSource, true}, nil
}

// NewNode 校验节点关联标识、有序去重模板列表（上限 8）、别名/标签、代理路由、执行配置、选项层、持久化提权策略、
// 提权凭据、来源与可选 SyncSource，构造不可变 Node。
func NewNode(spec NodeSpec) (Node, error) {
	if err := validateNodeHeader(spec); err != nil {
		return Node{}, err
	}
	profiles, err := validateNodeProfiles(spec.Profiles)
	if err != nil {
		return Node{}, err
	}
	aliases, err := canonicalizeAliases(spec.Aliases, spec.ID.String())
	if err != nil {
		return Node{}, domi18n.WrapSentinel(ErrInvalidNode, err)
	}
	desc, tags, err := sanitizeDescAndTags(spec.Description, spec.Tags, ErrInvalidNode)
	if err != nil {
		return Node{}, err
	}
	proxy := pickIf(spec.Proxy != nil, spec.Proxy, option.ProxyRoute(option.NewProxyUnset()))
	return Node{
		spec.ID, spec.HostRef, spec.IdentityRef, profiles, aliases, tags,
		option.ComposeProxyRoute(proxy, nil), spec.Execution, spec.Options.Compose(option.UnsetOptionLayer()),
		spec.Privilege, spec.PrivilegePasswordRef, spec.Origin, spec.SyncSource, desc, true,
	}, nil
}

func validateNodeHeader(spec NodeSpec) error {
	iid, hasIID := spec.IdentityRef.Get()
	prof, hasProf := spec.Execution.Get()
	priv, hasPriv := spec.Privilege.Get()
	ref, hasRef := spec.PrivilegePasswordRef.Get()
	switch {
	case !spec.ID.IsValid() || !spec.HostRef.IsValid() || (hasIID && !iid.IsValid()):
		return domi18n.EF(ErrInvalidNode, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "id/host_ref/identity_ref"))
	case spec.Origin == nil || !spec.Origin.IsValid():
		return domi18n.WrapSentinel(ErrInvalidNode, ErrInvalidNodeOrigin)
	case hasPriv && !priv.IsValid():
		return domi18n.EF(ErrInvalidNode, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege"))
	case option.ValidateProxyRoute(spec.Proxy) != nil || spec.Options.Validate() != nil || (hasProf && !prof.IsValid()) || (hasRef && !ref.IsValid()):
		return domi18n.EF(ErrInvalidNode, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "node_options"))
	}
	if err := validateOptionalSyncSource(spec.SyncSource, ErrInvalidNode); err != nil {
		return err
	}
	if field, forbidden := spec.Options.FirstNodeForbiddenOptionField(); forbidden {
		return domi18n.EF(ErrInvalidNode, domi18n.KeyInventoryNodeOptionForbidden, domi18n.Str("field", field))
	}
	return nil
}

func validateNodeProfiles(raw []ProfileID) ([]ProfileID, error) {
	return invgraph.ValidateUniqueOrdered(raw, MaxNodeProfiles, "profiles", "profile", ProfileID.IsValid, ProfileID.String, ErrInvalidNode)
}

func validateOptionalSyncSource(opt algebraic.Option[SyncSource], baseErr error) error {
	if ss, ok := opt.Get(); ok && !ss.IsValid() {
		return domi18n.WrapSentinel(baseErr, ErrInvalidSyncSource)
	}
	return nil
}

func sanitizeDescAndTags(rawDesc string, rawTags []Tag, baseErr error) (string, []Tag, error) {
	return invgraph.SanitizeDescAndSortedTags(rawDesc, rawTags, Tag.IsZero, Tag.Compare, Tag.Equal, baseErr)
}

func canonicalizeAliases(raw []Alias, selfID string) ([]Alias, error) {
	return invgraph.CanonicalizeAliases(raw, selfID, Alias.IsValid, Alias.String, Alias.Compare, Alias.Equal)
}

// Host、Identity 与 Node 只读访问器与值等价判定。
func (h Host) IsValid() bool {
	ss, hasSS := h.syncSource.Get()
	return h.valid && h.id.IsValid() && h.endpoint.IsValid() && (!hasSS || ss.IsValid())
}
func (h Host) IsZero() bool               { return !h.IsValid() }
func (h Host) ID() HostID                 { return h.id }
func (h Host) Endpoint() netaddr.Endpoint { return h.endpoint }
func (h Host) Aliases() []Alias           { return slices.Clone(h.aliases) }
func (h Host) HasAlias(alias Alias) bool {
	return h.IsValid() && alias.IsValid() && slices.ContainsFunc(h.aliases, alias.Equal)
}
func (h Host) Description() string { return h.description }
func (h Host) Tags() []Tag         { return slices.Clone(h.tags) }
func (h Host) SyncSource() algebraic.Option[SyncSource] {
	return pickIf(h.IsValid(), h.syncSource, algebraic.None[SyncSource]())
}
func (h Host) Equal(o Host) bool {
	return h.IsValid() && o.IsValid() && h.id.Equal(o.id) && h.endpoint.Equal(o.endpoint) &&
		slices.EqualFunc(h.aliases, o.aliases, Alias.Equal) && h.description == o.description &&
		slices.EqualFunc(h.tags, o.tags, Tag.Equal) && equalOptionFunc(h.syncSource, o.syncSource, SyncSource.Equal)
}
func (id Identity) IsValid() bool {
	ss, hasSS := id.syncSource.Get()
	return id.valid && id.id.IsValid() && id.user.IsValid() && id.auth != nil && id.auth.IsValid() && (!hasSS || ss.IsValid())
}
func (id Identity) IsZero() bool          { return !id.IsValid() }
func (id Identity) ID() IdentityID        { return id.id }
func (id Identity) User() option.Username { return id.user }
func (id Identity) Description() string   { return id.description }
func (id Identity) Tags() []Tag           { return slices.Clone(id.tags) }
func (id Identity) Auth() AuthMethod      { return pickIf(id.IsValid(), id.auth, nil) }
func (id Identity) SyncSource() algebraic.Option[SyncSource] {
	return pickIf(id.IsValid(), id.syncSource, algebraic.None[SyncSource]())
}
func (id Identity) Equal(o Identity) bool {
	return id.IsValid() && o.IsValid() && id.id.Equal(o.id) && id.user.Equal(o.user) &&
		EqualAuthMethod(id.auth, o.auth) && id.description == o.description &&
		slices.EqualFunc(id.tags, o.tags, Tag.Equal) && equalOptionFunc(id.syncSource, o.syncSource, SyncSource.Equal)
}
func (n Node) IsValid() bool {
	if !n.valid || !n.id.IsValid() || !n.hostRef.IsValid() || n.origin == nil || !n.origin.IsValid() || len(n.profiles) > MaxNodeProfiles {
		return false
	}
	iid, hasIID := n.identityRef.Get()
	priv, hasPriv := n.privilege.Get()
	ref, hasRef := n.privilegePasswordRef.Get()
	ss, hasSS := n.syncSource.Get()
	return (!hasIID || iid.IsValid()) && (!hasPriv || priv.IsValid()) && (!hasRef || ref.IsValid()) && (!hasSS || ss.IsValid()) &&
		!slices.ContainsFunc(n.profiles, ProfileID.IsZero)
}
func (n Node) IsZero() bool    { return !n.IsValid() }
func (n Node) ID() NodeID      { return n.id }
func (n Node) HostRef() HostID { return n.hostRef }
func (n Node) IdentityRef() algebraic.Option[IdentityID] {
	return pickIf(n.IsValid(), n.identityRef, algebraic.None[IdentityID]())
}
func (n Node) Profiles() []ProfileID                                { return pickIf(n.IsValid(), slices.Clone(n.profiles), nil) }
func (n Node) Aliases() []Alias                                     { return slices.Clone(n.aliases) }
func (n Node) Tags() []Tag                                          { return slices.Clone(n.tags) }
func (n Node) Execution() algebraic.Option[execution.LaunchProfile] { return n.execution }
func (n Node) Options() option.OptionLayer                          { return n.options.Compose(option.UnsetOptionLayer()) }
func (n Node) Privilege() algebraic.Option[PrivilegePolicy] {
	return pickIf(n.IsValid(), n.privilege, algebraic.None[PrivilegePolicy]())
}
func (n Node) PrivilegePasswordRef() algebraic.Option[secret.Ref] { return n.privilegePasswordRef }
func (n Node) Description() string                                { return n.description }
func (n Node) Origin() NodeOrigin                                 { return pickIf(n.IsValid(), n.origin, nil) }
func (n Node) OriginKind() option.OriginKind {
	return pickIf(n.IsValid(), ToOptionOriginKind(n.origin), option.OriginInvalid)
}
func (n Node) SyncSource() algebraic.Option[SyncSource] {
	return pickIf(n.IsValid(), n.syncSource, algebraic.None[SyncSource]())
}
func (n Node) Proxy() option.ProxyRoute {
	return pickIf(n.IsValid() && n.proxy != nil, option.ComposeProxyRoute(n.proxy, nil), option.ProxyRoute(option.NewProxyUnset()))
}

// EffectiveProxy 仅返回节点自身声明的代理路由（不含 Profiles 折叠；无效零值失败关闭返回 NewProxyDisabled()）。
// 需要计算节点与模板的组合代理时必须调用 Graph.EffectiveNodeProxy(n)。
func (n Node) EffectiveProxy() option.ProxyRoute {
	return pickIf(n.IsValid(), n.Proxy(), option.ProxyRoute(option.NewProxyDisabled()))
}
func (n Node) Equal(o Node) bool {
	return n.IsValid() && o.IsValid() && n.id.Equal(o.id) && n.hostRef.Equal(o.hostRef) &&
		equalOptionFunc(n.identityRef, o.identityRef, IdentityID.Equal) &&
		slices.EqualFunc(n.profiles, o.profiles, ProfileID.Equal) &&
		slices.EqualFunc(n.aliases, o.aliases, Alias.Equal) && slices.EqualFunc(n.tags, o.tags, Tag.Equal) &&
		option.EqualProxyRoute(n.proxy, o.proxy) && equalOptionFunc(n.execution, o.execution, execution.LaunchProfile.Equal) &&
		n.options.Equal(o.options) && equalOptionFunc(n.privilege, o.privilege, PrivilegePolicy.Equal) &&
		equalOptionFunc(n.privilegePasswordRef, o.privilegePasswordRef, secret.Ref.Equal) &&
		EqualNodeOrigin(n.origin, o.origin) && equalOptionFunc(n.syncSource, o.syncSource, SyncSource.Equal) &&
		n.description == o.description
}
