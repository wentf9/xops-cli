package transform

import (
	"context"
	"maps"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

// TransformConfig 执行纯函数无副作用配置转换，将旧版 Schema v2（LegacyConfig）转换为 XOps v2 ConfigMigrationPlan：
//   - 确定性重映射不合规的旧资产/存储/凭据标识符并级联更新全图引用；
//   - 按 INV-F1 优先级补算私钥公钥指纹（Manual -> .pub -> 委派解密 -> Blocking/剥离）；
//   - 映射全部 5 种凭据库、6 种认证方式、6 态 SudoMode 与 prompt_pattern 下推、52 支持 + 5 忽略 OpenSSH 选项、护栏、执行环境与 MCP；
//   - 所有残余不兼容项与忽略告警均结构化汇总至 Plan.Report（不直接中断规划，供向导确认或 CI 阻断裁决）。
func TransformConfig(
	ctx context.Context,
	legacy legacyschema.LegacyConfig,
	opts ConfigTransformOptions,
) (ConfigMigrationPlan, error) {
	if ctx == nil {
		return ConfigMigrationPlan{}, i18n.EF(ErrTransformFailed, i18n.KeyMigrateSchemaNilContext)
	}
	if err := ctx.Err(); err != nil {
		return ConfigMigrationPlan{}, err
	}

	rep := &reportBuilder{}
	recordUnknownFields(legacy.UnknownFields, rep)

	remapper, err := buildRemapState(legacy, opts, rep)
	if err != nil {
		return ConfigMigrationPlan{}, err
	}
	vaultState := transformVault(legacy.Credential, opts, remapper, rep)
	if err := remapper.preallocateSecretItems(legacy, vaultState); err != nil {
		return ConfigMigrationPlan{}, err
	}

	hostsDTO := transformHosts(legacy.Hosts, remapper, rep)
	identsDTO, err := transformIdentities(ctx, legacy.Identities, opts, remapper, vaultState, rep)
	if err != nil {
		return ConfigMigrationPlan{}, err
	}
	nodesDTO, hostToNodes, err := transformNodes(legacy, opts, remapper, vaultState, rep)
	if err != nil {
		return ConfigMigrationPlan{}, err
	}

	globalOptsDTO, _, err := transformSSHOptions("ssh_options", legacy.SSHOptions, opts, remapper.proxyJumpLookup(), rep)
	if err != nil {
		return ConfigMigrationPlan{}, err
	}
	globalExecDTO := yamlcodec.EncodeLaunchProfileDTO(buildLaunchProfile("execution", legacy.Execution, rep))
	policyDTO := transformGuardrail(legacy.Guardrail, opts, remapper, rep)
	mcpDTO := transformMCP(legacy.MCP, opts, vaultState, rep)

	doc := yamlcodec.ConfigDocument{
		Version:   yamlcodec.SchemaVersionV2,
		Vault:     vaultState.vaultDTO,
		Policy:    policyDTO,
		Options:   globalOptsDTO,
		Execution: globalExecDTO,
		MCP:       mcpDTO,
		Inventory: yamlcodec.InventoryConfigDTO{
			KnownStores: vaultState.knownStores,
			Hosts:       hostsDTO,
			Identities:  identsDTO,
			Nodes:       nodesDTO,
		},
	}
	validateAssembledV2Doc(doc, rep)

	return ConfigMigrationPlan{
		Document:         doc,
		SecretMigrations: vaultState.sortedDedupTasks(),
		Remaps:           remapper.sortedRemaps(),
		HostToNodeIDs:    hostToNodes,
		NodeIDRemaps:     xformutil.BuildNodeRemapLookup(remapper.nodeMap, remapper.nodeAliasOwners),
		TagRemaps:        xformutil.BuildDiffMap(remapper.tagMap),
		Report:           rep.build(),
	}, nil
}

func transformHosts(
	legacyHosts map[string]legacyschema.LegacyHost,
	remapper *remapState,
	rep *reportBuilder,
) map[string]yamlcodec.HostDTO {
	if len(legacyHosts) == 0 {
		return nil
	}
	out := make(map[string]yamlcodec.HostDTO, len(legacyHosts))
	for _, oldID := range slices.Sorted(maps.Keys(legacyHosts)) {
		h := legacyHosts[oldID]
		newID := remapper.hostMap[oldID]
		if _, err := netaddr.ParseCanonicalHost(h.Address); err != nil {
			rep.add(SeverityBlocking, IncompatInvalidReference, "hosts."+oldID+".address", i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", h.Address),
				i18n.Str("field", "address"),
				i18n.BoundStr("section", "hosts."+oldID),
			))
		}
		dto := yamlcodec.HostDTO{
			Address: h.Address,
			Aliases: xformutil.CollectMappedAliases(oldID, h.Alias, newID, remapper.hostAliasMap),
		}
		if h.HasPort && h.Port > 0 {
			p := h.Port
			dto.Port = &p
		}
		out[newID] = dto
	}
	return out
}

func transformNodes(
	legacy legacyschema.LegacyConfig,
	opts ConfigTransformOptions,
	remapper *remapState,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (map[string]yamlcodec.NodeDTO, map[string][]string, error) {
	if len(legacy.Nodes) == 0 {
		return nil, nil, nil
	}
	out := make(map[string]yamlcodec.NodeDTO, len(legacy.Nodes))
	hostToNodes := make(map[string][]string)
	ambiguousByOldNode := make(map[string]map[string]bool)
	proxyFromSSHOpts := make(map[string]bool)
	jumpLookup := remapper.proxyJumpLookup()
	sortedOldIDs := slices.Sorted(maps.Keys(legacy.Nodes))
	anySuInherited := false
	anyNonSuEscalation := false

	for _, oldID := range sortedOldIDs {
		dto, privRes, oldHostID, err := transformSingleNode(oldID, legacy, opts, remapper, vaultState, jumpLookup, ambiguousByOldNode, proxyFromSSHOpts, rep)
		if err != nil {
			return nil, nil, err
		}
		anySuInherited = anySuInherited || privRes.UsedGlobal
		anyNonSuEscalation = anyNonSuEscalation || privRes.NonSuEscalation
		newID := remapper.nodeMap[oldID]
		out[newID] = dto
		xformutil.IndexHostToNode(hostToNodes, oldHostID, dto.Host, newID, legacy.Hosts, remapper.hostAliasMap)
	}
	validateNodeProxyJumpsPlan(sortedOldIDs, remapper.nodeMap, out, ambiguousByOldNode, proxyFromSSHOpts, rep)

	if strings.TrimSpace(legacy.PasswordPromptPattern) != "" && (!anySuInherited || anyNonSuEscalation) {
		rep.add(SeverityWarning, IncompatIgnoredField, "password_prompt_pattern", i18n.NewMessage(
			domi18n.KeyCommonMutuallyExclusive,
			i18n.Str("first", "sudo"),
			i18n.Str("second", "password_prompt_pattern"),
		))
	}

	xformutil.FinalizeHostToNodes(hostToNodes)
	if len(hostToNodes) == 0 {
		hostToNodes = nil
	}
	return out, hostToNodes, nil
}

func transformSingleNode(
	oldID string,
	legacy legacyschema.LegacyConfig,
	opts ConfigTransformOptions,
	remapper *remapState,
	vaultState *vaultTransformState,
	jumpLookup xformutil.ProxyJumpLookup,
	ambiguousByOldNode map[string]map[string]bool,
	proxyFromSSHOpts map[string]bool,
	rep *reportBuilder,
) (yamlcodec.NodeDTO, xformutil.NodePrivilegeOutcome, string, error) {
	node := legacy.Nodes[oldID]
	newID := remapper.nodeMap[oldID]
	hostID, oldHostID := resolveNodeHostRef(oldID, node.HostRef, remapper, rep)
	identID := resolveNodeIdentityRef(oldID, node.IdentityRef, remapper, rep)
	privRes := applyNodePrivilege(oldID, node, legacy.PasswordPromptPattern, rep)
	privRef, err := vaultState.resolveSecretRef(node.PrivilegePasswordRef, SecretPurposeNodePrivilege, "nodes."+oldID+".privilege_password_ref")
	if err != nil {
		return yamlcodec.NodeDTO{}, privRes, "", err
	}
	proxyDTO := buildTransformedNodeProxy(oldID, node.ProxyJump, jumpLookup, ambiguousByOldNode, rep)
	optsDTO, optProxyRoute, optIssues, err := transformNodeSSHOptions("nodes."+oldID+".ssh_options", node.SSHOptions, opts, jumpLookup, rep)
	if err != nil {
		return yamlcodec.NodeDTO{}, privRes, "", err
	}
	mergedProxyDTO, fromSSHOpts, err := composeNodeProxyDTO(proxyDTO, optProxyRoute)
	if err != nil {
		return yamlcodec.NodeDTO{}, privRes, "", err
	}
	proxyDTO = mergedProxyDTO
	if fromSSHOpts {
		proxyFromSSHOpts[oldID] = true
	}
	trackAmbiguousHops(oldID, optIssues, ambiguousByOldNode)
	execDTO := yamlcodec.EncodeLaunchProfileDTO(buildLaunchProfile("nodes."+oldID+".execution", node.Execution, rep))
	return yamlcodec.NodeDTO{
		Host:                 hostID,
		Identity:             identID,
		Aliases:              xformutil.CollectMappedAliases(oldID, node.Alias, newID, remapper.nodeAliasMap),
		Tags:                 xformutil.CollectMappedTags(node.Tags, remapper.tagMap),
		Proxy:                proxyDTO,
		Execution:            execDTO,
		Options:              optsDTO,
		Privilege:            privRes.DTO,
		PrivilegePasswordRef: privRef,
	}, privRes, oldHostID, nil
}

func buildTransformedNodeProxy(
	oldID, rawProxyJump string,
	jumpLookup xformutil.ProxyJumpLookup,
	ambiguousByOldNode map[string]map[string]bool,
	rep *reportBuilder,
) *yamlcodec.ProxyRouteDTO {
	proxyDTO, proxyIssues, proxyErr := xformutil.BuildNodeProxyDTOWithLookup(rawProxyJump, jumpLookup)
	recordProxyJumpAmbiguities(oldID, "nodes."+oldID+".proxy_jump", proxyIssues, ambiguousByOldNode, rep)
	if proxyErr != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "nodes."+oldID+".proxy_jump", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", rawProxyJump),
			i18n.Str("field", "proxy_jump"),
			i18n.BoundStr("section", "nodes."+oldID),
		))
	}
	return proxyDTO
}

func applyNodePrivilege(oldNodeID string, node legacyschema.LegacyNode, globalPat string, rep *reportBuilder) xformutil.NodePrivilegeOutcome {
	res := xformutil.BuildNodePrivilegeDTO(node, globalPat)
	if res.DroppedModeLabel != "" {
		rep.add(SeverityWarning, IncompatIgnoredField, "nodes."+oldNodeID+".password_prompt_pattern", i18n.NewMessage(
			domi18n.KeyCommonMutuallyExclusive,
			i18n.BoundStr("first", res.DroppedModeLabel),
			i18n.Str("second", "password_prompt_pattern"),
		))
	}
	if res.InvalidPromptPattern != "" {
		rep.add(SeverityBlocking, IncompatInvalidReference, "nodes."+oldNodeID+".password_prompt_pattern", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", res.InvalidPromptPattern),
			i18n.Str("field", "password_prompt_pattern"),
			i18n.BoundStr("section", "nodes."+oldNodeID),
		))
	}
	return res
}

func resolveNodeHostRef(oldNodeID, rawHostRef string, remapper *remapState, rep *reportBuilder) (newHostID, oldHostID string) {
	if mapped, ok := remapper.hostMap[rawHostRef]; ok {
		return mapped, rawHostRef
	}
	owners := remapper.hostAliasOwners[rawHostRef]
	if len(owners) == 1 {
		return remapper.hostMap[owners[0]], owners[0]
	}
	if len(owners) > 1 {
		rep.add(SeverityBlocking, IncompatInvalidReference, "nodes."+oldNodeID+".host_ref", i18n.NewMessage(
			i18n.KeyMigrateTransformAmbiguousRef,
			i18n.BoundStr("entity", "nodes."+oldNodeID),
			i18n.Str("kind", "host_alias"),
			i18n.BoundStr("target", rawHostRef),
		))
		return rawHostRef, ""
	}
	rep.add(SeverityBlocking, IncompatInvalidReference, "nodes."+oldNodeID+".host_ref", i18n.NewMessage(
		i18n.KeyMigrateTransformInvalidRef,
		i18n.BoundStr("entity", "nodes."+oldNodeID),
		i18n.Str("kind", "host"),
		i18n.BoundStr("target", rawHostRef),
	))
	return rawHostRef, ""
}

func resolveNodeIdentityRef(oldNodeID, rawIdentRef string, remapper *remapState, rep *reportBuilder) string {
	if mapped, ok := remapper.identMap[rawIdentRef]; ok {
		return mapped
	}
	rep.add(SeverityBlocking, IncompatInvalidReference, "nodes."+oldNodeID+".identity_ref", i18n.NewMessage(
		i18n.KeyMigrateTransformInvalidRef,
		i18n.BoundStr("entity", "nodes."+oldNodeID),
		i18n.Str("kind", "identity"),
		i18n.BoundStr("target", rawIdentRef),
	))
	return rawIdentRef
}

func recordProxyJumpAmbiguities(oldNodeID, path string, issues []xformutil.ProxyJumpRewriteIssue, amb map[string]map[string]bool, rep *reportBuilder) {
	if len(issues) == 0 {
		return
	}
	trackAmbiguousHops(oldNodeID, issues, amb)
	for _, iss := range issues {
		rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
			i18n.KeyMigrateTransformAmbiguousRef, i18n.BoundStr("entity", "nodes."+oldNodeID),
			i18n.Str("kind", iss.Kind), i18n.BoundStr("target", iss.Hop),
		))
	}
}

func trackAmbiguousHops(oldNodeID string, issues []xformutil.ProxyJumpRewriteIssue, dst map[string]map[string]bool) {
	if len(issues) == 0 {
		return
	}
	if dst[oldNodeID] == nil {
		dst[oldNodeID] = make(map[string]bool, len(issues)*2)
	}
	for _, iss := range issues {
		dst[oldNodeID][iss.Hop] = true
		if iss.CanonicalHop != "" {
			dst[oldNodeID][iss.CanonicalHop] = true
		}
		if iss.CanonicalHost != "" {
			dst[oldNodeID][iss.CanonicalHost] = true
		}
	}
}

func validateNodeProxyJumpsPlan(sortedOldIDs []string, nodeMap map[string]string, nodesDTO map[string]yamlcodec.NodeDTO, amb map[string]map[string]bool, proxyFromSSHOpts map[string]bool, rep *reportBuilder) {
	violations, dagErr := xformutil.ValidateNodeProxyJumps(sortedOldIDs, nodeMap, nodesDTO, amb)
	for _, v := range violations {
		path := v.Path
		if proxyFromSSHOpts[v.OldNodeID] && path == "nodes."+v.OldNodeID+".proxy_jump" {
			path = "nodes." + v.OldNodeID + ".ssh_options.proxy_jump"
		}
		rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
			i18n.KeyMigrateTransformInvalidRef, i18n.BoundStr("entity", "nodes."+v.OldNodeID),
			i18n.Str("kind", "proxy_jump"), i18n.BoundStr("target", v.Target),
		))
	}
	if dagErr != nil {
		addPlanValidationError("nodes", dagErr, rep)
	}
}

func validateAssembledV2Doc(doc yamlcodec.ConfigDocument, rep *reportBuilder) {
	for _, f := range rep.findings {
		if f.Severity == SeverityBlocking && (f.Category == IncompatLegacyStore || f.Category == IncompatMissingFingerprint || f.Category == IncompatInvalidReference) {
			return
		}
	}
	if err := xformutil.ValidateV2DocumentRoundTrip(doc); err != nil {
		addPlanValidationError("config", err, rep)
	}
}

func addPlanValidationError(path string, err error, rep *reportBuilder) {
	msg, ok := xformutil.ExtractLocalizedErrorMessage(err)
	if !ok {
		msg = i18n.NewMessage(i18n.KeyMigrateTransformFailed)
	}
	rep.add(SeverityBlocking, IncompatInvalidReference, path, msg)
}
