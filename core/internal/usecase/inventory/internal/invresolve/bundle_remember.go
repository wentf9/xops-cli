package invresolve

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// UpsertManagedNodeBundleRequest 描述单次 CAS 原子 Upsert 三实体（Host + Identity + Node）的写请求（ADR-020）。
type UpsertManagedNodeBundleRequest struct {
	Host                     inventory.Host
	Identity                 inventory.Identity
	Node                     inventory.Node
	ExpectedRevision         algebraic.Option[ports.Revision]
	GCUnreferencedOldSecrets bool
	ScopeSummary             string
	Risk                     algebraic.Option[security.RiskLevel]
	Approval                 algebraic.Option[gate.ApprovalSubmission]
	OperationStream          *events.OperationStream
}

// RememberTargetRequest 描述显式 CLI 首连目标记忆入库请求（ADR-020）：
//   - ExplicitCLI 必须为 true（零值 false 失败关闭，物理不可暴露给 MCP）；
//   - Origin 仅接受 *inventory.OriginAdHoc 或 *inventory.OriginOpenSSHVirtual；
//   - HostKeyVerified 必须为 true；
//   - 严禁包含密码/明文认证，仅允许 ExistingIdentityRef 或纯安全认证（AuthAgent / AuthPrivateKey）。
type RememberTargetRequest struct {
	ExplicitCLI         bool
	HostKeyVerified     bool
	Origin              inventory.NodeOrigin
	NodeID              inventory.NodeID
	HostID              algebraic.Option[inventory.HostID]
	IdentityID          algebraic.Option[inventory.IdentityID]
	ExistingIdentityRef algebraic.Option[inventory.IdentityID]
	Endpoint            netaddr.Endpoint
	User                option.Username
	Auth                inventory.AuthMethod
	Aliases             []inventory.Alias
	Tags                []inventory.Tag
	Proxy               option.ProxyRoute
	Execution           algebraic.Option[execution.LaunchProfile]
	Options             option.OptionLayer
	Description         string
	ExpectedRevision    algebraic.Option[ports.Revision]
	ScopeSummary        string
	Risk                algebraic.Option[security.RiskLevel]
	Approval            algebraic.Option[gate.ApprovalSubmission]
	OperationStream     *events.OperationStream
}

// ApplyManagedNodeBundle 在单次 CAS 图变换中校验并原子 Upsert Host + Identity + Node，
// 返回更新后的三实体切片与可能被替换的旧凭据引用集合（供可选安全 GC 使用）。
func ApplyManagedNodeBundle(
	g inventory.Graph,
	h inventory.Host,
	id inventory.Identity,
	n inventory.Node,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
	if err := ValidateManagedNodeBundle(h, id, n); err != nil {
		return nil, nil, nil, nil, err
	}
	hosts := upsertSliceItem(g.Hosts(), h, func(x inventory.Host) bool { return x.ID().Equal(h.ID()) })
	idents, replacedIdent := upsertSliceItemTracked(g.Identities(), id, func(x inventory.Identity) bool { return x.ID().Equal(id.ID()) })
	nodes, replacedNode, prevNode := upsertSliceItemWithPrev(g.Nodes(), n, func(x inventory.Node) bool { return x.ID().Equal(n.ID()) })
	var oldRefs []secret.Ref
	if replacedIdent {
		oldRefs = append(oldRefs, SecretRefsForIdentity(g, id.ID())...)
	}
	if replacedNode {
		oldRefs = append(oldRefs, NodePrivSecretRefs(prevNode)...)
	}
	return hosts, idents, nodes, dedupSortedRefs(oldRefs), nil
}

// ValidateManagedNodeBundle 校验三实体均有效、节点正确引用包内 Host/Identity 且来源为 OriginManaged。
func ValidateManagedNodeBundle(h inventory.Host, id inventory.Identity, n inventory.Node) error {
	if !h.IsValid() || !id.IsValid() || !n.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedNodeBundle"))
	}
	if !n.HostRef().Equal(h.ID()) || !n.IdentityRef().Equal(id.ID()) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvBundleRefMismatch,
			domi18n.BoundStr("node", n.ID().String()),
			domi18n.BoundStr("host", h.ID().String()),
			domi18n.BoundStr("identity", id.ID().String()))
	}
	if n.Origin().Kind() != option.OriginManaged {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvOriginUnsupported, domi18n.Str("origin", n.Origin().Kind().String()))
	}
	return nil
}

// ValidateRememberTargetRequest 严格执行 RememberTarget 的全部失败关闭安全守卫：
// ExplicitCLI、OriginAdHoc/OriginOpenSSHVirtual、HostKeyVerified、零密码/明文认证与有效标识。
func ValidateRememberTargetRequest(req RememberTargetRequest) error {
	if !req.ExplicitCLI {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberRequiresCLI)
	}
	if err := validateRememberOrigin(req.Origin); err != nil {
		return err
	}
	if !req.NodeID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NodeID"))
	}
	if !req.HostKeyVerified {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberTrustRequired, domi18n.BoundStr("target", req.NodeID.String()))
	}
	if !req.Endpoint.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Endpoint"))
	}
	if hID, ok := req.HostID.Get(); ok && !hID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "HostID"))
	}
	if iID, ok := req.IdentityID.Get(); ok && !iID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IdentityID"))
	}
	return validateRememberIdentitySpec(req)
}

func validateRememberOrigin(origin inventory.NodeOrigin) error {
	if origin == nil || !origin.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", "invalid"))
	}
	switch origin.(type) {
	case *inventory.OriginAdHoc, *inventory.OriginOpenSSHVirtual:
		return nil
	case *inventory.OriginManaged, *inventory.OriginOpenSSHDerived:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", origin.Kind().String()))
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", "unknown"))
	}
}

func validateRememberIdentitySpec(req RememberTargetRequest) error {
	if existingRef, ok := req.ExistingIdentityRef.Get(); ok {
		if !existingRef.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExistingIdentityRef"))
		}
		if req.Auth != nil || req.IdentityID.IsSome() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive,
				domi18n.Str("first", "ExistingIdentityRef"), domi18n.Str("second", "Auth/IdentityID"))
		}
		return nil
	}
	if !req.User.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "User"))
	}
	if !IsSafeRememberAuth(req.Auth) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberAuthForbidden)
	}
	return nil
}

// IsSafeRememberAuth 穷尽校验认证方式仅包含免明文密码的安全变体（*AuthAgent / *AuthPrivateKey 及其纯组合），
// 严格拒绝 *AuthPassword、*AuthKeyboardInteractive 及无效或未知变体。
func IsSafeRememberAuth(auth inventory.AuthMethod) bool {
	if auth == nil || !auth.IsValid() {
		return false
	}
	switch v := auth.(type) {
	case *inventory.AuthAgent, *inventory.AuthPrivateKey:
		return true
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if !IsSafeRememberAuth(sub) {
				return false
			}
		}
		return true
	case *inventory.AuthPassword, *inventory.AuthKeyboardInteractive:
		return false
	default:
		return false
	}
}

// RememberBuiltEntities 承载 RememberTarget 在单次 CAS 中构造的三实体产物。
type RememberBuiltEntities struct {
	Host     inventory.Host
	Identity inventory.Identity
	Node     inventory.Node
}

// ApplyRememberTarget 在当前资产图上构造并追加 RememberTarget 产物：
// 严格拒绝覆写既有 NodeID（ErrAssetAlreadyExists），并在单次 CAS 内返回待提交的三实体切片。
func ApplyRememberTarget(
	g inventory.Graph,
	req RememberTargetRequest,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, RememberBuiltEntities, error) {
	if slices.ContainsFunc(g.Nodes(), func(n inventory.Node) bool { return n.ID().Equal(req.NodeID) }) {
		return nil, nil, nil, RememberBuiltEntities{}, domi18n.EF(ErrAssetAlreadyExists,
			domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", req.NodeID.String()))
	}
	hostID, err := resolveRememberHostID(req)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	host, err := inventory.NewHost(inventory.HostSpec{ID: hostID, Endpoint: req.Endpoint, Description: req.Description, Tags: req.Tags})
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	hosts, host, err := mergeRememberHost(g.Hosts(), host)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	idents, ident, err := mergeRememberIdentity(g.Identities(), req)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: req.NodeID, HostRef: host.ID(), IdentityRef: ident.ID(),
		Aliases: req.Aliases, Tags: req.Tags, Proxy: req.Proxy,
		Execution: req.Execution, Options: req.Options,
		Origin: inventory.NewOriginManaged(), Description: req.Description,
	})
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	nodes := append(g.Nodes(), node)
	return hosts, idents, nodes, RememberBuiltEntities{Host: host, Identity: ident, Node: node}, nil
}

func resolveRememberHostID(req RememberTargetRequest) (inventory.HostID, error) {
	if hID, ok := req.HostID.Get(); ok {
		return hID, nil
	}
	return inventory.ParseHostID("host-" + req.NodeID.String())
}

func mergeRememberHost(hosts []inventory.Host, host inventory.Host) ([]inventory.Host, inventory.Host, error) {
	if idx := slices.IndexFunc(hosts, func(h inventory.Host) bool { return h.ID().Equal(host.ID()) }); idx >= 0 {
		if hosts[idx].Endpoint().Equal(host.Endpoint()) {
			return hosts, hosts[idx], nil
		}
		return nil, ZeroVal[inventory.Host](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "host"), domi18n.BoundStr("value", host.ID().String()))
	}
	return append(hosts, host), host, nil
}

func mergeRememberIdentity(idents []inventory.Identity, req RememberTargetRequest) ([]inventory.Identity, inventory.Identity, error) {
	if existingRef, ok := req.ExistingIdentityRef.Get(); ok {
		idx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(existingRef) })
		if idx < 0 {
			return nil, ZeroVal[inventory.Identity](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "identity "+existingRef.String())
		}
		return idents, idents[idx], nil
	}
	identID, hasID := req.IdentityID.Get()
	if !hasID {
		var err error
		identID, err = inventory.ParseIdentityID("id-" + req.NodeID.String())
		if err != nil {
			return nil, ZeroVal[inventory.Identity](), err
		}
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: req.User, Auth: req.Auth, Description: req.Description, Tags: req.Tags})
	if err != nil {
		return nil, ZeroVal[inventory.Identity](), err
	}
	if idx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(ident.ID()) }); idx >= 0 {
		if idents[idx].User().Equal(ident.User()) && inventory.EqualAuthMethod(idents[idx].Auth(), ident.Auth()) {
			return idents, idents[idx], nil
		}
		return nil, ZeroVal[inventory.Identity](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "identity"), domi18n.BoundStr("value", ident.ID().String()))
	}
	return append(idents, ident), ident, nil
}

func upsertSliceItem[T any](items []T, item T, match func(T) bool) []T {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		items[idx] = item
		return items
	}
	return append(items, item)
}

func upsertSliceItemTracked[T any](items []T, item T, match func(T) bool) ([]T, bool) {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		items[idx] = item
		return items, true
	}
	return append(items, item), false
}

func upsertSliceItemWithPrev[T any](items []T, item T, match func(T) bool) ([]T, bool, T) {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		prev := items[idx]
		items[idx] = item
		return items, true, prev
	}
	return append(items, item), false, ZeroVal[T]()
}

func dedupSortedRefs(refs []secret.Ref) []secret.Ref {
	if len(refs) <= 1 {
		return refs
	}
	slices.SortFunc(refs, secret.Ref.Compare)
	return slices.CompactFunc(refs, secret.Ref.Equal)
}
