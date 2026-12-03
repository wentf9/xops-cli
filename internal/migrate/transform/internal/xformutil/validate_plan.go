package xformutil

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
)

// ProxyJumpViolation 描述规划期发现的节点 ProxyJump 悬空跳板引用。
type ProxyJumpViolation struct {
	Path      string
	OldNodeID string
	Target    string
}

// ValidateNodeProxyJumps 在规划期校验全部节点的生效 ProxyJump 跳板链：
//   - 检查每个跳板主机名是否存在于目标 v2 托管节点 ID 或别名集合中（跳过已报告歧义的跳板防重复）；
//   - 无悬空与歧义跳板时，基于核心 inventory.ValidateProxyDAG 检验自环、多跳环与最大跳板深度上限。
func ValidateNodeProxyJumps(
	oldNodeIDs []string,
	nodeMap map[string]string,
	nodesDTO map[string]yamlcodec.NodeDTO,
	ambiguousByOldNode map[string]map[string]bool,
) ([]ProxyJumpViolation, error) {
	if len(nodesDTO) == 0 {
		return nil, nil
	}
	managedNames := collectManagedNodeNames(nodesDTO)
	var violations []ProxyJumpViolation
	hasAmbiguous := false
	for _, oldID := range oldNodeIDs {
		ambSet := ambiguousByOldNode[oldID]
		if len(ambSet) > 0 {
			hasAmbiguous = true
		}
		dto, ok := nodesDTO[nodeMap[oldID]]
		if !ok {
			continue
		}
		violations = append(violations, findSingleNodeProxyViolations(oldID, dto, managedNames, ambSet)...)
	}
	if len(violations) > 0 || hasAmbiguous {
		return violations, nil
	}
	return nil, validateProxyDAGOnNodeDTOs(nodesDTO)
}

func collectManagedNodeNames(nodesDTO map[string]yamlcodec.NodeDTO) map[string]bool {
	names := make(map[string]bool, len(nodesDTO)*2)
	for id, dto := range nodesDTO {
		names[id] = true
		for _, a := range dto.Aliases {
			if a != "" {
				names[a] = true
			}
		}
	}
	return names
}

func findSingleNodeProxyViolations(
	oldID string,
	dto yamlcodec.NodeDTO,
	managedNames map[string]bool,
	ambSet map[string]bool,
) []ProxyJumpViolation {
	hops, path := extractEffectiveNodeJumpHops(oldID, dto)
	if len(hops) == 0 {
		return nil
	}
	var out []ProxyJumpViolation
	for _, rawHop := range hops {
		parsed, err := option.ParseHopTarget(rawHop)
		if err != nil {
			continue
		}
		hopHost := parsed.Host()
		if managedNames[hopHost] || ambSet[hopHost] || ambSet[rawHop] {
			continue
		}
		out = append(out, ProxyJumpViolation{
			Path:      path,
			OldNodeID: oldID,
			Target:    hopHost,
		})
	}
	return out
}

func extractEffectiveNodeJumpHops(oldID string, dto yamlcodec.NodeDTO) ([]string, string) {
	if dto.Proxy != nil {
		if strings.EqualFold(strings.TrimSpace(dto.Proxy.Kind), "jump") {
			return dto.Proxy.Hops, "nodes." + oldID + ".proxy_jump"
		}
		return nil, ""
	}
	if dto.Options != nil && dto.Options.Proxy != nil && strings.EqualFold(strings.TrimSpace(dto.Options.Proxy.Kind), "jump") {
		return dto.Options.Proxy.Hops, "nodes." + oldID + ".ssh_options.proxy_jump"
	}
	return nil, ""
}

func validateProxyDAGOnNodeDTOs(nodesDTO map[string]yamlcodec.NodeDTO) error {
	dummyHost, err := inventory.ParseHostID("h")
	if err != nil {
		return err
	}
	dummyIdent, err := inventory.ParseIdentityID("i")
	if err != nil {
		return err
	}
	stubNodes := make([]inventory.Node, 0, len(nodesDTO))
	for _, id := range slices.Sorted(maps.Keys(nodesDTO)) {
		node, bErr := buildDAGStubNode(id, nodesDTO[id], dummyHost, dummyIdent)
		if bErr != nil {
			return bErr
		}
		stubNodes = append(stubNodes, node)
	}
	_, err = inventory.ValidateProxyDAG(stubNodes, nil, inventory.DefaultMaxJumpDepth)
	return err
}

func buildDAGStubNode(
	id string,
	dto yamlcodec.NodeDTO,
	dummyHost inventory.HostID,
	dummyIdent inventory.IdentityID,
) (zero inventory.Node, err error) {
	nid, err := inventory.ParseNodeID(id)
	if err != nil {
		return zero, err
	}
	aliases := make([]inventory.Alias, 0, len(dto.Aliases))
	for _, raw := range dto.Aliases {
		a, aErr := inventory.ParseAlias(raw)
		if aErr != nil {
			return zero, aErr
		}
		aliases = append(aliases, a)
	}
	proxyRoute, err := decodeProxyForDAG(dto.Proxy)
	if err != nil {
		return zero, err
	}
	optsLayer, err := yamlcodec.DecodeOptionLayerDTO(dto.Options)
	if err != nil {
		return zero, err
	}
	return inventory.NewNode(inventory.NodeSpec{
		ID:          nid,
		HostRef:     dummyHost,
		IdentityRef: algebraic.Some(dummyIdent),
		Aliases:     aliases,
		Proxy:       proxyRoute,
		Options:     optsLayer,
		Origin:      inventory.NewOriginManaged(),
	})
}

func decodeProxyForDAG(dto *yamlcodec.ProxyRouteDTO) (option.ProxyRoute, error) {
	if dto == nil {
		return option.NewProxyUnset(), nil
	}
	switch strings.ToLower(strings.TrimSpace(dto.Kind)) {
	case "jump":
		return option.ParseProxyJump(strings.Join(dto.Hops, ","))
	case "disabled":
		if strings.EqualFold(strings.TrimSpace(dto.Scope), "jump_only") {
			return option.NewProxyJumpDisabled(), nil
		}
		return option.NewProxyDisabled(), nil
	case "command":
		return option.NewProxyDisabled(), nil
	default:
		return nil, option.ErrInvalidProxyRoute
	}
}

// ValidateV2DocumentRoundTrip 执行同源 v2 ConfigDocument 编码与严格解码往返校验，
// 保障无阻断的迁移计划生成的 config.yaml 100% 可被 xops 主程序（YAMLInventoryStore）无错加载。
func ValidateV2DocumentRoundTrip(doc yamlcodec.ConfigDocument) error {
	raw, err := yamlcodec.EncodeConfigDocumentYAML(doc)
	if err != nil {
		return err
	}
	decoded, _, err := yamlcodec.DecodeConfigDocumentYAML(raw)
	if err != nil {
		return err
	}
	if decoded.Policy != nil && decoded.Policy.Guardrail != nil {
		for _, pat := range decoded.Policy.Guardrail.ProtectedPaths {
			if gErr := security.ValidateGlob(pat); gErr != nil {
				return gErr
			}
		}
	}
	return nil
}
