package nodeops

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
)

// Args 是 MCP nodes 工具的强类型入参 DTO（经 DecodeToolArgs 严格解码，未知字段拒绝）。
//
// Host 与 Node 保留为原始 jsontext.Value，供 update_host / update_node 先完成别名 -> 规范 ID 改写后再严格解码，
// 避免领域层 CanonicalizeAliases 在别名归约前因 alias == selfID 误拒合法更新。
// FollowIncludes 与 FilePath 不在工具 JSON Schema 中暴露，仅保留于解码结构体以便参数层发射结构化物理拒载错误。
type Args struct {
	Action                     string                                           `json:"action"`
	ID                         string                                           `json:"id,omitzero"`
	IdentityID                 string                                           `json:"identity_id,omitzero"`
	Clear                      bool                                             `json:"clear,omitzero"`
	OldID                      string                                           `json:"old_id,omitzero"`
	NewID                      string                                           `json:"new_id,omitzero"`
	KeepOldIDAsAlias           bool                                             `json:"keep_old_id_as_alias,omitzero"`
	CascadeRefs                algebraic.Option[bool]                           `json:"cascade_refs,omitzero"`
	SyncDerivedNodeIDs         bool                                             `json:"sync_derived_node_ids,omitzero"`
	Target                     string                                           `json:"target,omitzero"`
	Host                       jsontext.Value                                   `json:"host,omitzero"`
	Identity                   algebraic.Option[inventory.Identity]             `json:"identity,omitzero"`
	Profile                    algebraic.Option[inventory.Profile]              `json:"profile,omitzero"`
	Node                       jsontext.Value                                   `json:"node,omitzero"`
	ExpectedRevision           string                                           `json:"expected_revision,omitzero"`
	GCUnreferencedOldSecrets   bool                                             `json:"gc_unreferenced_old_secrets,omitzero"`
	DeleteUnusedSecrets        bool                                             `json:"delete_unused_secrets,omitzero"`
	RequireSecretsUnreferenced bool                                             `json:"require_secrets_unreferenced,omitzero"`
	CheckVaultSecrets          bool                                             `json:"check_vault_secrets,omitzero"`
	CheckPrivateKeys           bool                                             `json:"check_private_keys,omitzero"`
	Format                     string                                           `json:"format,omitzero"`
	SourceName                 string                                           `json:"source_name,omitzero"`
	Content                    string                                           `json:"content,omitzero"`
	Bundle                     algebraic.Option[inventory.ImportBundle]         `json:"bundle,omitzero"`
	SyncMode                   string                                           `json:"sync_mode,omitzero"`
	SyncSource                 string                                           `json:"sync_source,omitzero"`
	MergePolicy                string                                           `json:"merge_policy,omitzero"`
	FollowIncludes             bool                                             `json:"follow_includes,omitzero"`
	FilePath                   string                                           `json:"file_path,omitzero"`
	DryRun                     bool                                             `json:"dry_run,omitzero"`
	ScopeSummary               string                                           `json:"scope_summary,omitzero"`
	Risk                       algebraic.Option[security.RiskLevel]             `json:"risk,omitzero"`
	Approval                   algebraic.Option[protocol.ApprovalSubmissionDTO] `json:"approval,omitzero"`
}

// HasRawJSONField 报告原始 JSON 字段片段是否已提供且非 null。
func HasRawJSONField(raw jsontext.Value) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// DecodeStrictEntity 严格解码单个资产 JSON 对象片段（拒绝未知成员与空输入）。
func DecodeStrictEntity[T any](raw jsontext.Value) (T, error) {
	var out T
	if err := protocol.UnmarshalStrict([]byte(raw), &out); err != nil {
		return toolutil.ZeroVal[T](), err
	}
	return out, nil
}

// DecodeCanonicalizedAsset 在领域反序列化前先读取原始 JSON 对象中的 "id" 字段执行别名归约：
// 若 "id" 命中规范资产 ID 且不同于原别名，则将 "id" 改写为规范 ID，并从 "aliases" 剔除与规范 ID 同名的条目
// （同时保留原别名及全部原始成员，由后续 protocol.UnmarshalStrict 统一执行严格校验）。
func DecodeCanonicalizedAsset[T any](
	raw jsontext.Value,
	resolveFn func(rawID string) (string, bool, error),
) (T, error) {
	payload, err := rewriteAssetPayloadIDAndAliases(raw, resolveFn)
	if err != nil {
		return toolutil.ZeroVal[T](), err
	}
	return DecodeStrictEntity[T](payload)
}

func rewriteAssetPayloadIDAndAliases(
	raw jsontext.Value,
	resolveFn func(rawID string) (string, bool, error),
) (jsontext.Value, error) {
	if resolveFn == nil {
		return raw, nil
	}
	var obj map[string]jsontext.Value
	if err := jsonv2.Unmarshal([]byte(raw), &obj); err != nil || len(obj) == 0 {
		return raw, nil
	}
	rawID := extractRawObjectID(obj)
	if rawID == "" {
		return raw, nil
	}
	canon, ok, err := resolveFn(rawID)
	if err != nil {
		return nil, err
	}
	if !ok || canon == "" || canon == rawID {
		return raw, nil
	}
	canonJSON, err := jsonv2.Marshal(canon)
	if err != nil {
		return raw, nil
	}
	obj["id"] = jsontext.Value(canonJSON)
	if aliasesRaw, hasAliases := obj["aliases"]; hasAliases && HasRawJSONField(aliasesRaw) {
		obj["aliases"] = stripCanonicalAliasJSON(aliasesRaw, canon)
	}
	rewritten, err := jsonv2.Marshal(obj, jsonv2.Deterministic(true))
	if err != nil {
		return raw, nil
	}
	return jsontext.Value(rewritten), nil
}

func extractRawObjectID(obj map[string]jsontext.Value) string {
	idVal, hasID := obj["id"]
	if !hasID {
		return ""
	}
	var rawID string
	if err := jsonv2.Unmarshal([]byte(idVal), &rawID); err != nil {
		return ""
	}
	return strings.TrimSpace(rawID)
}

func stripCanonicalAliasJSON(raw jsontext.Value, canon string) jsontext.Value {
	var items []jsontext.Value
	if err := jsonv2.Unmarshal([]byte(raw), &items); err != nil {
		return raw
	}
	out := make([]jsontext.Value, 0, len(items))
	changed := false
	for _, it := range items {
		var s string
		if err := jsonv2.Unmarshal([]byte(it), &s); err == nil && s == canon {
			changed = true
			continue
		}
		out = append(out, it)
	}
	if !changed {
		return raw
	}
	enc, err := jsonv2.Marshal(out)
	if err != nil {
		return raw
	}
	return jsontext.Value(enc)
}

// ExtractTargetAliasCandidate 从目标输入剥离可选 managed: 命名空间前缀与 user@ 覆写前缀，
// 供预解析失败后离线补查托管节点规范 ID。
func ExtractTargetAliasCandidate(trimmed string) string {
	s := trimmed
	const managedPrefix = "managed:"
	if len(s) >= len(managedPrefix) && strings.EqualFold(s[:len(managedPrefix)], managedPrefix) {
		s = strings.TrimSpace(s[len(managedPrefix):])
	}
	if _, after, hasAt := strings.Cut(s, "@"); hasAt && strings.TrimSpace(after) != "" {
		s = strings.TrimSpace(after)
	}
	return s
}
