package invresolve

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// RememberTargetRequest 描述显式 CLI 首连目标记忆入库请求（ADR-020 / ADR-021 R-M5）：
//   - ExplicitCLI 必须为 true（零值 false 失败关闭，物理不可暴露给 MCP）；
//   - Origin 仅接受 *inventory.OriginAdHoc；
//   - HostKeyVerified 必须为 true；
//   - NodeID 可选：显式指定（--alias）时严格使用并拒覆盖；省略时在 CAS 内确定性分配无位置耦合 ID（node-<8hex>）；
//   - 支持优先绑定 Profiles（例如命中 AdHocRule 的 Profile）加 IdentityRef=None，此时仅沿用所绑定 Profiles 自身声明的有效身份
//     （要求 User/Auth 均未显式传入且绝不隐式回落 Graph.DefaultIdentity，ADR-021 R-B10）且不触碰明文密码；
//   - 若显式创建或复用 Identity，严禁包含密码/明文认证，仅允许 ExistingIdentityRef 或纯安全认证（AuthAgent / AuthPrivateKey）。
type RememberTargetRequest struct {
	ExplicitCLI         bool
	HostKeyVerified     bool
	Origin              inventory.NodeOrigin
	NodeID              algebraic.Option[inventory.NodeID]
	HostID              algebraic.Option[inventory.HostID]
	IdentityID          algebraic.Option[inventory.IdentityID]
	ExistingIdentityRef algebraic.Option[inventory.IdentityID]
	Profiles            []inventory.ProfileID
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

// ValidateRememberTargetRequest 严格执行 RememberTarget 的全部失败关闭安全守卫：
// ExplicitCLI、OriginAdHoc、HostKeyVerified、零密码/明文认证（或纯 Profile 继承）与有效标识。
func ValidateRememberTargetRequest(req RememberTargetRequest) error {
	if !req.ExplicitCLI {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberRequiresCLI)
	}
	if err := validateRememberOrigin(req.Origin); err != nil {
		return err
	}
	if nid, hasNID := req.NodeID.Get(); hasNID && !nid.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NodeID"))
	}
	if !req.Endpoint.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Endpoint"))
	}
	if !req.HostKeyVerified {
		targetLabel := req.Endpoint.String()
		if nid, hasNID := req.NodeID.Get(); hasNID {
			targetLabel = nid.String()
		}
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberTrustRequired, domi18n.BoundStr("target", targetLabel))
	}
	if err := validateRememberOptionalFields(req); err != nil {
		return err
	}
	return validateRememberIdentitySpec(req)
}

func validateRememberOptionalFields(req RememberTargetRequest) error {
	if hID, ok := req.HostID.Get(); ok && !hID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "HostID"))
	}
	if iID, ok := req.IdentityID.Get(); ok && !iID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IdentityID"))
	}
	if err := validateRememberProfiles(req.Profiles); err != nil {
		return err
	}
	if req.Proxy != nil {
		if err := option.ValidateProxyRoute(req.Proxy); err != nil {
			return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Proxy"))
		}
	}
	if err := req.Options.Validate(); err != nil {
		return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Options"))
	}
	return nil
}

func validateRememberProfiles(profiles []inventory.ProfileID) error {
	if len(profiles) > inventory.MaxNodeProfiles {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonCountLimit,
			domi18n.Str("kind", "profiles"), domi18n.Int("count", len(profiles)), domi18n.Int("limit", inventory.MaxNodeProfiles))
	}
	seen := make(map[inventory.ProfileID]bool, len(profiles))
	for i, pid := range profiles {
		if !pid.IsValid() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Profiles"), domi18n.Int("index", i))
		}
		if seen[pid] {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "profile"), domi18n.BoundStr("value", pid.String()))
		}
		seen[pid] = true
	}
	return nil
}

func validateRememberOrigin(origin inventory.NodeOrigin) error {
	if origin == nil || !origin.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", "invalid"))
	}
	switch origin.(type) {
	case *inventory.OriginAdHoc:
		return nil
	case *inventory.OriginManaged:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", origin.Kind().String()))
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvRememberOriginForbid, domi18n.Str("origin", "unknown"))
	}
}

func rememberUsesProfileInheritedIdentity(req RememberTargetRequest) bool {
	return len(req.Profiles) > 0 && req.ExistingIdentityRef.IsNone() && req.IdentityID.IsNone() && !req.User.IsValid() && req.Auth == nil
}

func validateRememberIdentitySpec(req RememberTargetRequest) error {
	if rememberUsesProfileInheritedIdentity(req) {
		return nil
	}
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

// RememberBuiltEntities 承载 RememberTarget 在单次 CAS 中构造的资产产物（Identity 为节点最终生效身份）。
type RememberBuiltEntities struct {
	Host     inventory.Host
	Identity inventory.Identity
	Node     inventory.Node
}

// ApplyRememberTarget 在当前资产图上构造并追加 RememberTarget 产物：
// 显式指定 NodeID 时严格拒绝覆写既有 NodeID（ErrAssetAlreadyExists）；省略 NodeID 时确定性分配无位置耦合 ID（node-<8hex>）；
// 支持经 Profiles + IdentityRef=None 继承所绑定模板自身声明的既有身份（绝不隐式回落 Graph.DefaultIdentity，ADR-021 R-B10），自动提升 Options.Proxy 并剥离 node.options 4 项冗余字段。
func ApplyRememberTarget(
	g inventory.Graph,
	req RememberTargetRequest,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, RememberBuiltEntities, error) {
	nodeID, isOpaque, err := allocateRememberNodeID(g, req)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	hostID, err := resolveRememberHostID(req, nodeID, isOpaque)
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
	idents, ident, identRefOpt, err := mergeRememberIdentity(g, req, nodeID, isOpaque)
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	proxy := option.ComposeProxyRoute(req.Proxy, req.Options.Proxy())
	cleanOpts := req.Options.WithoutEntityTargetAndProxyFields()
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nodeID, HostRef: host.ID(), IdentityRef: identRefOpt, Profiles: req.Profiles,
		Aliases: req.Aliases, Tags: req.Tags, Proxy: proxy,
		Execution: req.Execution, Options: cleanOpts,
		Origin: inventory.NewOriginManaged(), Description: req.Description,
	})
	if err != nil {
		return nil, nil, nil, RememberBuiltEntities{}, err
	}
	nodes := append(g.Nodes(), node)
	return hosts, idents, nodes, RememberBuiltEntities{Host: host, Identity: ident, Node: node}, nil
}

func allocateRememberNodeID(g inventory.Graph, req RememberTargetRequest) (inventory.NodeID, bool, error) {
	usedNodes := IndexManagedNames(g.Nodes())
	if explicitID, hasExplicit := req.NodeID.Get(); hasExplicit {
		if usedNodes[explicitID.String()] {
			return ZeroVal[inventory.NodeID](), false, domi18n.EF(ErrAssetAlreadyExists,
				domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "node"), domi18n.BoundStr("value", explicitID.String()))
		}
		return explicitID, false, nil
	}
	nid, err := allocateOpaqueNodeID(g, usedNodes, req)
	return nid, err == nil, err
}

func allocateOpaqueNodeID(g inventory.Graph, usedNodes map[string]bool, req RememberTargetRequest) (inventory.NodeID, error) {
	usedHosts := indexRememberHostNames(g.Hosts())
	usedIdents := indexRememberIdentNames(g.Identities())
	seedUser := resolveRememberSeedUser(g, req)
	sum := sha256.Sum256([]byte(seedUser + "@" + req.Endpoint.String()))
	hash8 := hex.EncodeToString(sum[:4])
	needsNewIdent := !rememberUsesProfileInheritedIdentity(req) && req.ExistingIdentityRef.IsNone() && req.IdentityID.IsNone()
	for seq := 1; ; seq++ {
		suffix := hash8
		if seq > 1 {
			suffix = hash8 + "-" + strconv.Itoa(seq)
		}
		nodeCand := "node-" + suffix
		if usedNodes[nodeCand] || (req.HostID.IsNone() && usedHosts["host-"+suffix]) || (needsNewIdent && usedIdents["id-"+suffix]) {
			continue
		}
		return inventory.ParseNodeID(nodeCand)
	}
}

func resolveRememberSeedUser(g inventory.Graph, req RememberTargetRequest) string {
	if req.User.IsValid() {
		return req.User.String()
	}
	if existingRef, ok := req.ExistingIdentityRef.Get(); ok {
		if id, found := findIdentityByID(g.Identities(), existingRef); found {
			return id.User().String()
		}
		return existingRef.String()
	}
	if id, err := resolveRememberInheritedIdentity(g, req.Profiles); err == nil {
		return id.User().String()
	}
	return ""
}

func findIdentityByID(idents []inventory.Identity, id inventory.IdentityID) (inventory.Identity, bool) {
	if idx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(id) }); idx >= 0 {
		return idents[idx], true
	}
	return ZeroVal[inventory.Identity](), false
}

// resolveRememberInheritedIdentity 仅在 req.Profiles 有序列表中查找首个声明 IdentityRef 的模板身份；
// 依据 ADR-021 R-B3 / R-B10，OriginAdHoc 连接期绝不使用 Graph.DefaultIdentity，故此处严禁隐式回落默认身份。
func resolveRememberInheritedIdentity(g inventory.Graph, profiles []inventory.ProfileID) (inventory.Identity, error) {
	var effID inventory.IdentityID
	var foundRef bool
	for _, pid := range profiles {
		p, ok := g.LookupProfile(pid)
		if !ok {
			return ZeroVal[inventory.Identity](), domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound, domi18n.BoundStr("profile", pid.String()))
		}
		if !foundRef {
			if iid, has := p.IdentityRef().Get(); has {
				effID, foundRef = iid, true
			}
		}
	}
	if !foundRef {
		return ZeroVal[inventory.Identity](), domi18n.EF(inventory.ErrMissingAssetRef, domi18n.KeyInventoryNodeNoEffectiveIdentity, domi18n.BoundStr("node", "remember"))
	}
	ident, ok := findIdentityByID(g.Identities(), effID)
	if !ok {
		return ZeroVal[inventory.Identity](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "identity "+effID.String())
	}
	return ident, nil
}

func indexRememberHostNames(hosts []inventory.Host) map[string]bool {
	used := make(map[string]bool, len(hosts)*2)
	for _, h := range hosts {
		used[h.ID().String()] = true
		for _, a := range h.Aliases() {
			used[a.String()] = true
		}
	}
	return used
}

func indexRememberIdentNames(idents []inventory.Identity) map[string]bool {
	used := make(map[string]bool, len(idents))
	for _, id := range idents {
		used[id.ID().String()] = true
	}
	return used
}

func resolveRememberHostID(req RememberTargetRequest, nodeID inventory.NodeID, isOpaque bool) (inventory.HostID, error) {
	if hID, ok := req.HostID.Get(); ok {
		return hID, nil
	}
	return inventory.ParseHostID(formatBoundedDerivedID("host-", nodeID.String(), isOpaque))
}

func formatBoundedDerivedID(prefix, nodeID string, stripNodePrefix bool) string {
	body := nodeID
	if stripNodePrefix {
		if trimmed, ok := strings.CutPrefix(nodeID, "node-"); ok && trimmed != "" {
			body = trimmed
		}
	}
	cand := prefix + body
	const maxAssetIDLen = 128
	if len(cand) <= maxAssetIDLen {
		return cand
	}
	sum := sha256.Sum256([]byte(prefix + nodeID))
	tag := "-" + hex.EncodeToString(sum[:4])
	keep := maxAssetIDLen - len(prefix) - len(tag)
	for keep > 0 && !utf8.RuneStart(body[keep]) {
		keep--
	}
	truncated := strings.TrimRight(body[:keep], ".-_")
	if truncated == "" {
		return prefix + hex.EncodeToString(sum[:4])
	}
	return prefix + truncated + tag
}

func mergeRememberHost(hosts []inventory.Host, host inventory.Host) ([]inventory.Host, inventory.Host, error) {
	for _, h := range hosts {
		if h.ID().Equal(host.ID()) {
			if h.Endpoint().Equal(host.Endpoint()) {
				return hosts, h, nil
			}
			return nil, ZeroVal[inventory.Host](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "host"), domi18n.BoundStr("value", host.ID().String()))
		}
		if slices.ContainsFunc(h.Aliases(), func(a inventory.Alias) bool { return a.String() == host.ID().String() }) {
			return nil, ZeroVal[inventory.Host](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "host"), domi18n.BoundStr("value", host.ID().String()))
		}
	}
	return append(hosts, host), host, nil
}

func mergeRememberIdentity(g inventory.Graph, req RememberTargetRequest, nodeID inventory.NodeID, isOpaque bool) ([]inventory.Identity, inventory.Identity, algebraic.Option[inventory.IdentityID], error) {
	idents := g.Identities()
	if rememberUsesProfileInheritedIdentity(req) {
		ident, err := resolveRememberInheritedIdentity(g, req.Profiles)
		return idents, ident, algebraic.None[inventory.IdentityID](), err
	}
	if existingRef, ok := req.ExistingIdentityRef.Get(); ok {
		ident, found := findIdentityByID(idents, existingRef)
		if !found {
			return nil, ZeroVal[inventory.Identity](), algebraic.None[inventory.IdentityID](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "identity "+existingRef.String())
		}
		return idents, ident, algebraic.Some(ident.ID()), nil
	}
	identID, hasID := req.IdentityID.Get()
	if !hasID {
		var err error
		if identID, err = inventory.ParseIdentityID(formatBoundedDerivedID("id-", nodeID.String(), isOpaque)); err != nil {
			return nil, ZeroVal[inventory.Identity](), algebraic.None[inventory.IdentityID](), err
		}
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: req.User, Auth: req.Auth, Description: req.Description, Tags: req.Tags})
	if err != nil {
		return nil, ZeroVal[inventory.Identity](), algebraic.None[inventory.IdentityID](), err
	}
	if existing, found := findIdentityByID(idents, ident.ID()); found {
		if existing.User().Equal(ident.User()) && inventory.EqualAuthMethod(existing.Auth(), ident.Auth()) {
			return idents, existing, algebraic.Some(existing.ID()), nil
		}
		return nil, ZeroVal[inventory.Identity](), algebraic.None[inventory.IdentityID](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "identity"), domi18n.BoundStr("value", ident.ID().String()))
	}
	return append(idents, ident), ident, algebraic.Some(ident.ID()), nil
}
