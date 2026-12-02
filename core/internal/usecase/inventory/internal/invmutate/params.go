package invmutate

import (
	jsonv2 "encoding/json/v2"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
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

// NodeGateParams 构造 CreateNode / UpdateNode 的完整规范审批参数与实体载荷摘要绑定（含 Proxy/Options/Aliases/Privilege）。
func NodeGateParams(req NodeMutationRequest, isUpdate bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Node)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":        req.Node.ID().String(),
		"host_id":        req.Node.HostRef().String(),
		"identity_id":    req.Node.IdentityRef().String(),
		"payload_digest": dig,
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

// BundleGateParams 构造 UpsertManagedNodeBundle 的完整三实体载荷摘要与全量控制标志绑定。
func BundleGateParams(req invresolve.UpsertManagedNodeBundleRequest) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(struct {
		Host     inventory.Host     `json:"host"`
		Identity inventory.Identity `json:"identity"`
		Node     inventory.Node     `json:"node"`
	}{Host: req.Host, Identity: req.Identity, Node: req.Node})
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":                     req.Node.ID().String(),
		"host_id":                     req.Host.ID().String(),
		"identity_id":                 req.Identity.ID().String(),
		"sync_derived_id":             strconv.FormatBool(req.SyncDerivedID),
		"keep_old_id_as_alias":        strconv.FormatBool(req.KeepOldIDAsAlias),
		"cascade_refs":                strconv.FormatBool(req.CascadeReferences),
		"strict_policy_drift":         strconv.FormatBool(req.StrictPolicyDrift),
		"prune_orphaned_entities":     strconv.FormatBool(req.PruneOrphanedEntities),
		"gc_unreferenced_old_secrets": strconv.FormatBool(req.GCUnreferencedOldSecrets),
		"payload_digest":              dig,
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

// RememberGateParams 构造 RememberTarget 的完整规范意图摘要与目标参数绑定。
func RememberGateParams(req invresolve.RememberTargetRequest) (map[string]string, error) {
	var userOpt algebraic.Option[option.Username]
	if req.User.IsValid() {
		userOpt = algebraic.Some(req.User)
	}
	dig, err := CanonicalPayloadDigest(rememberDigestWire{
		Origin: req.Origin, NodeID: req.NodeID, HostID: req.HostID, IdentityID: req.IdentityID,
		ExistingIdentityRef: req.ExistingIdentityRef, Endpoint: req.Endpoint, User: userOpt,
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

// ImportGateParams 构造 ApplyImport 的规范审批参数绑定，包含已解析 ImportBundle 的完整确定性载荷摘要。
func ImportGateParams(bundle inventory.ImportBundle, format, sourceName string, dryRun bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(bundle)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"dry_run":        strconv.FormatBool(dryRun),
		"payload_digest": dig,
	}
	if format != "" {
		p["format"] = format
	}
	if sourceName != "" {
		p["source_name"] = sourceName
	}
	return p, nil
}
