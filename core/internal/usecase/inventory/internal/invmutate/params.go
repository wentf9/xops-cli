package invmutate

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

// CanonicalPayloadDigest 将零明文领域实体或结构化写请求载荷按确定性 JSON/v2 编码并计算 SHA-256 承诺摘要，
// 写入 OperationBinding.Parameters["payload_digest"]，从架构层杜绝两步审批参数替换（INV-E4 / INV-E5）。
func CanonicalPayloadDigest(v any) (string, error) {
	raw, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return "", domi18n.WrapS(invresolve.ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "payload"))
	}
	return security.DigestBytes(raw).String(), nil
}

// RenameGateParams 构造 RenameNode 的完整规范审批参数绑定。
func RenameGateParams(req RenameNodeRequest) (map[string]string, error) {
	return map[string]string{
		"old_id":               req.OldID.String(),
		"new_id":               req.NewID.String(),
		"keep_old_id_as_alias": strconv.FormatBool(req.KeepOldIDAsAlias),
		"cascade_refs":         strconv.FormatBool(req.CascadeReferences),
		"strict_policy_drift":  strconv.FormatBool(req.StrictPolicyDrift),
	}, nil
}

// HostGateParams 构造 CreateHost / UpdateHost 的完整规范审批参数与实体载荷摘要绑定。
func HostGateParams(req HostMutationRequest, isUpdate bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Host)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"host_id":        req.Host.ID().String(),
		"endpoint":       req.Host.Endpoint().String(),
		"payload_digest": dig,
	}
	if isUpdate {
		p["sync_derived_node_ids"] = strconv.FormatBool(req.SyncDerivedNodeIDs)
	}
	return p, nil
}

// IdentityGateParams 构造 CreateIdentity / UpdateIdentity 的完整规范审批参数与实体载荷摘要绑定。
func IdentityGateParams(req IdentityMutationRequest, isUpdate bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Identity)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"identity_id":    req.Identity.ID().String(),
		"user":           req.Identity.User().String(),
		"payload_digest": dig,
	}
	if isUpdate {
		p["sync_derived_node_ids"] = strconv.FormatBool(req.SyncDerivedNodeIDs)
		p["gc_unreferenced_old_secrets"] = strconv.FormatBool(req.GCUnreferencedOldSecrets)
	}
	return p, nil
}

// ProfileGateParams 构造 CreateProfile / UpdateProfile / UpsertProfile 的完整规范审批参数与载荷摘要绑定。
func ProfileGateParams(req ProfileMutationRequest, includeGC bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Profile)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"profile_id":     req.Profile.ID().String(),
		"payload_digest": dig,
	}
	if includeGC {
		p["gc_unreferenced_old_secrets"] = strconv.FormatBool(req.GCUnreferencedOldSecrets)
	}
	return p, nil
}

// DeleteProfileGateParams 构造 DeleteProfile 的规范审批参数绑定（含凭据删除副作用标志）。
func DeleteProfileGateParams(req DeleteProfileRequest) (map[string]string, error) {
	return map[string]string{
		"profile_id":                   req.ID.String(),
		"delete_unused_secrets":        strconv.FormatBool(req.DeleteUnusedSecrets),
		"require_secrets_unreferenced": strconv.FormatBool(req.RequireSecretsUnreferenced),
	}, nil
}

// SetDefaultIdentityGateParams 构造 SetDefaultIdentity 的规范审批参数绑定（区分设置与清除语义）。
func SetDefaultIdentityGateParams(req SetDefaultIdentityRequest) (map[string]string, error) {
	p := map[string]string{
		"clear": strconv.FormatBool(req.IdentityID.IsNone()),
	}
	if id, ok := req.IdentityID.Get(); ok {
		p["identity_id"] = id.String()
	}
	return p, nil
}

// NodeGateParams 构造 CreateNode / UpdateNode 的完整规范审批参数与实体载荷摘要绑定（含 Profiles/Proxy/Options/Aliases/Privilege）。
func NodeGateParams(req NodeMutationRequest, isUpdate bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Node)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":        req.Node.ID().String(),
		"host_id":        req.Node.HostRef().String(),
		"payload_digest": dig,
	}
	if iid, ok := req.Node.IdentityRef().Get(); ok {
		p["identity_id"] = iid.String()
	}
	if isUpdate {
		p["cascade_removed_alias_refs"] = strconv.FormatBool(req.CascadeRemovedAliasRefs)
		p["gc_unreferenced_old_secrets"] = strconv.FormatBool(req.GCUnreferencedOldSecrets)
	}
	return p, nil
}

// DeleteHostGateParams 构造 DeleteHost 的规范审批参数绑定。
func DeleteHostGateParams(req DeleteHostRequest) (map[string]string, error) {
	return map[string]string{"host_id": req.ID.String()}, nil
}

// DeleteIdentityGateParams 构造 DeleteIdentity 的规范审批参数绑定（含凭据删除副作用标志）。
func DeleteIdentityGateParams(req DeleteIdentityRequest) (map[string]string, error) {
	return map[string]string{
		"identity_id":                  req.ID.String(),
		"delete_unused_secrets":        strconv.FormatBool(req.DeleteUnusedSecrets),
		"require_secrets_unreferenced": strconv.FormatBool(req.RequireSecretsUnreferenced),
	}, nil
}

// DeleteNodeGateParams 构造 DeleteNode 的规范审批参数绑定（含凭据删除副作用标志）。
func DeleteNodeGateParams(req DeleteNodeRequest) (map[string]string, error) {
	return map[string]string{
		"node_id":                      req.ID.String(),
		"delete_unused_secrets":        strconv.FormatBool(req.DeleteUnusedSecrets),
		"require_secrets_unreferenced": strconv.FormatBool(req.RequireSecretsUnreferenced),
	}, nil
}

// BundleGateParams 构造 UpsertManagedNodeBundle 的完整载荷摘要（Host + 可选 Identity + Node）与全量控制标志绑定。
func BundleGateParams(req invresolve.UpsertManagedNodeBundleRequest) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(struct {
		Host     inventory.Host                       `json:"host"`
		Identity algebraic.Option[inventory.Identity] `json:"identity,omitzero"`
		Node     inventory.Node                       `json:"node"`
	}{Host: req.Host, Identity: req.Identity, Node: req.Node})
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":                     req.Node.ID().String(),
		"host_id":                     req.Host.ID().String(),
		"sync_derived_id":             strconv.FormatBool(req.SyncDerivedID),
		"keep_old_id_as_alias":        strconv.FormatBool(req.KeepOldIDAsAlias),
		"cascade_refs":                strconv.FormatBool(req.CascadeReferences),
		"strict_policy_drift":         strconv.FormatBool(req.StrictPolicyDrift),
		"prune_orphaned_entities":     strconv.FormatBool(req.PruneOrphanedEntities),
		"gc_unreferenced_old_secrets": strconv.FormatBool(req.GCUnreferencedOldSecrets),
		"payload_digest":              dig,
	}
	if ident, ok := req.Identity.Get(); ok {
		p["identity_id"] = ident.ID().String()
	}
	if from, ok := req.RenameFrom.Get(); ok {
		p["rename_from"] = from.String()
	}
	return p, nil
}

type rememberDigestWire struct {
	Origin              inventory.NodeOrigin                      `json:"origin"`
	NodeID              algebraic.Option[inventory.NodeID]        `json:"node_id,omitzero"`
	HostID              algebraic.Option[inventory.HostID]        `json:"host_id,omitzero"`
	IdentityID          algebraic.Option[inventory.IdentityID]    `json:"identity_id,omitzero"`
	ExistingIdentityRef algebraic.Option[inventory.IdentityID]    `json:"existing_identity_ref,omitzero"`
	Profiles            []inventory.ProfileID                     `json:"profiles,omitzero"`
	Endpoint            netaddr.Endpoint                          `json:"endpoint"`
	User                algebraic.Option[option.Username]         `json:"user,omitzero"`
	Auth                inventory.AuthMethod                      `json:"auth,omitzero"`
	Aliases             []inventory.Alias                         `json:"aliases,omitzero"`
	Tags                []inventory.Tag                           `json:"tags,omitzero"`
	Proxy               option.ProxyRoute                         `json:"proxy,omitzero"`
	Execution           algebraic.Option[execution.LaunchProfile] `json:"execution,omitzero"`
	Options             option.OptionLayer                        `json:"options"`
	Description         string                                    `json:"description,omitzero"`
}

// RememberGateParams 构造 RememberTarget 的完整规范意图摘要与目标参数绑定（含可选 Profiles）。
func RememberGateParams(req invresolve.RememberTargetRequest) (map[string]string, error) {
	var userOpt algebraic.Option[option.Username]
	if req.User.IsValid() {
		userOpt = algebraic.Some(req.User)
	}
	dig, err := CanonicalPayloadDigest(rememberDigestWire{
		Origin: req.Origin, NodeID: req.NodeID, HostID: req.HostID, IdentityID: req.IdentityID,
		ExistingIdentityRef: req.ExistingIdentityRef, Profiles: req.Profiles, Endpoint: req.Endpoint, User: userOpt,
		Auth: req.Auth, Aliases: req.Aliases, Tags: req.Tags, Proxy: req.Proxy,
		Execution: req.Execution, Options: req.Options, Description: req.Description,
	})
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"endpoint":       req.Endpoint.String(),
		"payload_digest": dig,
	}
	if nid, ok := req.NodeID.Get(); ok {
		p["node_id"] = nid.String()
	}
	if req.User.IsValid() {
		p["user"] = req.User.String()
	}
	if ref, ok := req.ExistingIdentityRef.Get(); ok {
		p["existing_identity_ref"] = ref.String()
	}
	if len(req.Profiles) > 0 {
		names := make([]string, len(req.Profiles))
		for i, pid := range req.Profiles {
			names[i] = pid.String()
		}
		p["profiles"] = strings.Join(names, ",")
	}
	return p, nil
}

// EnrollChallengeGateParams 构造 EnrollChallenge 的完整规范规则摘要与控制参数绑定。
func EnrollChallengeGateParams(req invresolve.EnrollChallengeRequest) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Rule)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"identity_id":                 req.IdentityID.String(),
		"replace_rule":                strconv.FormatBool(req.ReplaceRule),
		"gc_unreferenced_old_secrets": strconv.FormatBool(req.GCUnreferencedOldSecrets),
		"payload_digest":              dig,
	}, nil
}

// ImportGateParamsSpec 承载 ApplyImport 规范审批参数绑定所需的全部声明式同步与文件导入控制字段（ADR-021 R-B5 / R-B9 / INV-E4）。
type ImportGateParamsSpec struct {
	Format         string
	SourceName     string
	FilePath       string
	SyncMode       inventory.ImportSyncMode
	SyncScope      algebraic.Option[inventory.SyncScope]
	MergePolicy    algebraic.Option[inventory.ImportMergePolicy]
	FollowIncludes bool
	SymlinkPolicy  pathalg.SymlinkPolicy
	DryRun         bool
}

// ImportGateParams 构造 ApplyImport 的完整规范审批参数绑定：
// 显式锁定 sync_mode、sync_source、follow_includes、symlink_policy、merge_policy、dry_run 与 ImportBundle 确定性载荷摘要，
// 阻断以低危 add_only/reject 审批令牌重放高危 upsert/prune、换源、展开 Include 或跟随符号链接的 INV-E4 攻击。
func ImportGateParams(bundle inventory.ImportBundle, spec ImportGateParamsSpec) (map[string]string, error) {
	if !spec.SymlinkPolicy.IsValid() {
		return nil, domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "symlink_policy"))
	}
	dig, err := CanonicalPayloadDigest(bundle)
	if err != nil {
		return nil, err
	}
	mode := spec.SyncMode
	if mode.IsZero() {
		mode = inventory.ImportSyncAddOnly
	}
	p := map[string]string{
		"dry_run":         strconv.FormatBool(spec.DryRun),
		"sync_mode":       mode.String(),
		"follow_includes": strconv.FormatBool(spec.FollowIncludes),
		"symlink_policy":  spec.SymlinkPolicy.String(),
		"payload_digest":  dig,
	}
	if fmtName := cmp.Or(strings.ToLower(strings.TrimSpace(spec.Format)), bundle.SourceFormat()); fmtName != "" {
		p["format"] = fmtName
	}
	if spec.SourceName != "" {
		p["source_name"] = spec.SourceName
	}
	if spec.FilePath != "" {
		p["file_path"] = spec.FilePath
	}
	if sc, ok := spec.SyncScope.Get(); ok && sc.IsValid() {
		p["sync_source"] = sc.SourceKey()
	}
	if mp, ok := spec.MergePolicy.Get(); ok && mp.IsValid() {
		p["merge_policy"] = mp.String()
	}
	return p, nil
}

// PendingEnrollGateParams 构造 WithPendingEnrollment 的完整载荷承诺摘要与目标参数绑定（防 INV-E4 审批掉包）。
func PendingEnrollGateParams(req PendingEnrollmentRequest) (map[string]string, error) {
	pinned := make([]string, 0, len(req.PinnedRefs))
	for _, r := range req.PinnedRefs {
		if !r.IsValid() {
			return nil, domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PinnedRefs"))
		}
		pinned = append(pinned, r.String())
	}
	slices.Sort(pinned)
	pinned = slices.Compact(pinned)
	dig, err := CanonicalPayloadDigest(struct {
		Host       algebraic.Option[inventory.Host]     `json:"host,omitzero"`
		Identity   algebraic.Option[inventory.Identity] `json:"identity,omitzero"`
		Node       inventory.Node                       `json:"node"`
		PinnedRefs []string                             `json:"pinned_refs,omitzero"`
	}{Host: req.Host, Identity: req.Identity, Node: req.Node, PinnedRefs: pinned})
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":        req.Node.ID().String(),
		"host_id":        req.Node.HostRef().String(),
		"payload_digest": dig,
	}
	if h, ok := req.Host.Get(); ok {
		p["host_id"] = h.ID().String()
	}
	if ident, ok := req.Identity.Get(); ok {
		p["identity_id"] = ident.ID().String()
	} else if iid, ok := req.Node.IdentityRef().Get(); ok {
		p["identity_id"] = iid.String()
	}
	if len(pinned) > 0 {
		p["pinned_refs"] = strings.Join(pinned, ",")
	}
	return p, nil
}
