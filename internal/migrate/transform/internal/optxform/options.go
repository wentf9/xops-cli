// Package optxform 封装迁移转换层专用的旧版 SSH 选项解析、目标字段剥离与代理复合纯转换器。
package optxform

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

// Finding 描述旧 SSH 选项转换过程中产生的单条结构化告警或阻断发现。
type Finding struct {
	Blocking     bool
	IgnoredField bool
	Path         string
	Message      domi18n.Message
}

// TransformSSHOptions 将旧版 57 项 OpenSSH 选项中的 52 项 v2 支持选项解析并编码为 v2 OptionLayerDTO，
// 将已移除的 5 项 canonicalize_* 降级为非阻塞忽略告警（提示改用 dns.search_domains），同时返回跳板歧义与告警。
func TransformSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	lookup xformutil.ProxyJumpLookup,
	baseErr error,
) (*yamlcodec.OptionLayerDTO, []xformutil.ProxyJumpRewriteIssue, []Finding, error) {
	layer, issues, findings := parseLegacySSHOptionsLayer(scope, legacyOpts, lookup)
	if layer.IsUnset() {
		return nil, issues, findings, nil
	}
	dto, err := yamlcodec.EncodeOptionLayerDTO(layer)
	if err != nil {
		return nil, issues, findings, domi18n.WrapSentinel(baseErr, err)
	}
	return dto, issues, findings, nil
}

// TransformNodeSSHOptions 解析节点级旧 ssh_options，将可能存在的代理路由提升为强类型 option.ProxyRoute，
// 记录并剥离托管节点严禁设置的 hostname/port/user/proxy 4 项主字段。
func TransformNodeSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	lookup xformutil.ProxyJumpLookup,
	baseErr error,
) (*yamlcodec.OptionLayerDTO, option.ProxyRoute, []xformutil.ProxyJumpRewriteIssue, []Finding, error) {
	layer, issues, findings := parseLegacySSHOptionsLayer(scope, legacyOpts, lookup)
	if layer.IsUnset() {
		return nil, nil, issues, findings, nil
	}
	promotedProxy := layer.Proxy()
	findings = append(findings, collectDroppedNodeTargetSSHOptions(scope, layer)...)
	cleaned := layer.WithoutEntityTargetAndProxyFields()
	if cleaned.IsUnset() {
		return nil, promotedProxy, issues, findings, nil
	}
	dto, err := yamlcodec.EncodeOptionLayerDTO(cleaned)
	if err != nil {
		return nil, promotedProxy, issues, findings, domi18n.WrapSentinel(baseErr, err)
	}
	return dto, promotedProxy, issues, findings, nil
}

// ComposeNodeProxyDTO 按 RFC §3.6 代理复合代数将节点主 proxy_jump 与 ssh_options 提升出的代理路由归并编码至 NodeDTO.Proxy。
func ComposeNodeProxyDTO(primaryDTO *yamlcodec.ProxyRouteDTO, optRoute option.ProxyRoute, baseErr error) (*yamlcodec.ProxyRouteDTO, bool, error) {
	if optRoute == nil || option.ValidateProxyRoute(optRoute) != nil {
		return primaryDTO, false, nil
	}
	if _, isUnset := optRoute.(*option.ProxyUnset); isUnset {
		return primaryDTO, false, nil
	}
	if primaryDTO == nil {
		encoded, err := yamlcodec.EncodeOptionLayerDTO(option.UnsetOptionLayer().WithProxyRoute(optRoute))
		if err != nil {
			return nil, false, domi18n.WrapSentinel(baseErr, err)
		}
		if encoded == nil {
			return nil, false, nil
		}
		return encoded.Proxy, true, nil
	}
	primaryLayer, err := yamlcodec.DecodeOptionLayerDTO(&yamlcodec.OptionLayerDTO{Proxy: primaryDTO})
	if err != nil {
		return primaryDTO, false, nil
	}
	composed := option.ComposeProxyRoute(primaryLayer.Proxy(), optRoute)
	encoded, err := yamlcodec.EncodeOptionLayerDTO(option.UnsetOptionLayer().WithProxyRoute(composed))
	if err != nil {
		return nil, false, domi18n.WrapSentinel(baseErr, err)
	}
	if encoded == nil {
		return nil, false, nil
	}
	return encoded.Proxy, false, nil
}

func collectDroppedNodeTargetSSHOptions(scope string, layer option.OptionLayer) []Finding {
	var out []Finding
	for _, item := range []struct {
		set  bool
		name string
	}{
		{layer.HostName().IsSome(), "hostname"},
		{layer.Port().IsSome(), "port"},
		{layer.User().IsSome(), "user"},
	} {
		if !item.set {
			continue
		}
		out = append(out, Finding{
			IgnoredField: true,
			Path:         scope + "." + item.name,
			Message: i18n.NewMessage(
				i18n.KeyMigrateTransformIgnoredUnknownField,
				i18n.Str("field", item.name),
				i18n.BoundStr("section", scope),
			),
		})
	}
	return out
}

func parseLegacySSHOptionsLayer(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	lookup xformutil.ProxyJumpLookup,
) (option.OptionLayer, []xformutil.ProxyJumpRewriteIssue, []Finding) {
	if legacyOpts.IsEmpty() {
		return option.UnsetOptionLayer(), nil, nil
	}
	layer := option.UnsetOptionLayer()
	var proxyCmdEntry *legacyschema.LegacySSHOptionValue
	var issues []xformutil.ProxyJumpRewriteIssue
	var findings []Finding

	for _, key := range legacyOpts.Keys() {
		entry := legacyOpts.Entries[key]
		if entry.CanonicalKey == legacyschema.OptionProxyCommand {
			cp := entry
			proxyCmdEntry = &cp
			continue
		}
		var entryIssues []xformutil.ProxyJumpRewriteIssue
		var entryFindings []Finding
		layer, entryIssues, entryFindings = applyOptionEntry(layer, scope, entry, lookup)
		issues = append(issues, entryIssues...)
		findings = append(findings, entryFindings...)
	}

	// OpenSSH 语义中 ProxyJump 优先于同层 ProxyCommand；后施加 ProxyCommand 仅写入被遮蔽命令槽位。
	if proxyCmdEntry != nil {
		var cmdIssues []xformutil.ProxyJumpRewriteIssue
		var cmdFindings []Finding
		layer, cmdIssues, cmdFindings = applyOptionEntry(layer, scope, *proxyCmdEntry, lookup)
		issues = append(issues, cmdIssues...)
		findings = append(findings, cmdFindings...)
	}
	return layer, issues, findings
}

func applyOptionEntry(
	layer option.OptionLayer,
	scope string,
	entry legacyschema.LegacySSHOptionValue,
	lookup xformutil.ProxyJumpLookup,
) (option.OptionLayer, []xformutil.ProxyJumpRewriteIssue, []Finding) {
	// ADR-021 拍板决策 #4：旧版 5 项 canonicalize_* 在 v2 已移除并收敛至顶层 dns.search_domains，
	// 迁移期统一降级为非阻塞 IncompatIgnoredField 告警，绝不阻断存量配置迁移。
	if entry.Canonicalize || legacyschema.IsCanonicalizeOption(entry.CanonicalKey) {
		return layer, nil, []Finding{{
			IgnoredField: true,
			Path:         scope + "." + entry.CanonicalKey,
			Message: i18n.NewMessage(
				i18n.KeyMigrateTransformIgnoredCanonicalize,
				i18n.BoundStr("option", entry.CanonicalKey),
				i18n.BoundStr("section", scope),
			),
		}}
	}
	next, issues, err := xformutil.ApplyLegacySSHOptionWithLookup(layer, entry, lookup)
	var findings []Finding
	for _, iss := range issues {
		findings = append(findings, Finding{
			Blocking: true,
			Path:     scope + "." + entry.CanonicalKey,
			Message: i18n.NewMessage(
				i18n.KeyMigrateTransformAmbiguousRef,
				i18n.BoundStr("entity", scope),
				i18n.Str("kind", iss.Kind),
				i18n.BoundStr("target", iss.Hop),
			),
		})
	}
	if err != nil {
		findings = append(findings, Finding{
			Blocking: true,
			Path:     scope + "." + entry.CanonicalKey,
			Message: i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidSSHOption,
				i18n.BoundStr("option", entry.CanonicalKey),
				i18n.BoundStr("section", scope),
			),
		})
		return layer, issues, findings
	}
	return next, issues, findings
}
