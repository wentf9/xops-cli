package transform

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

type optTransformFinding struct {
	Blocking     bool
	IgnoredField bool
	Path         string
	Message      domi18n.Message
}

func runTransformSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	lookup xformutil.ProxyJumpLookup,
	baseErr error,
) (*yamlcodec.OptionLayerDTO, []xformutil.ProxyJumpRewriteIssue, []optTransformFinding, error) {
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

func runTransformNodeSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	lookup xformutil.ProxyJumpLookup,
	baseErr error,
) (*yamlcodec.OptionLayerDTO, option.ProxyRoute, []xformutil.ProxyJumpRewriteIssue, []optTransformFinding, error) {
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

func runComposeNodeProxyDTO(primaryDTO *yamlcodec.ProxyRouteDTO, optRoute option.ProxyRoute, baseErr error) (*yamlcodec.ProxyRouteDTO, bool, error) {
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

func collectDroppedNodeTargetSSHOptions(scope string, layer option.OptionLayer) []optTransformFinding {
	var out []optTransformFinding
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
		out = append(out, optTransformFinding{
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
) (option.OptionLayer, []xformutil.ProxyJumpRewriteIssue, []optTransformFinding) {
	if legacyOpts.IsEmpty() {
		return option.UnsetOptionLayer(), nil, nil
	}
	layer := option.UnsetOptionLayer()
	var proxyCmdEntry *legacyschema.LegacySSHOptionValue
	var issues []xformutil.ProxyJumpRewriteIssue
	var findings []optTransformFinding

	for _, key := range legacyOpts.Keys() {
		entry := legacyOpts.Entries[key]
		if entry.CanonicalKey == legacyschema.OptionProxyCommand {
			cp := entry
			proxyCmdEntry = &cp
			continue
		}
		var entryIssues []xformutil.ProxyJumpRewriteIssue
		var entryFindings []optTransformFinding
		layer, entryIssues, entryFindings = applyOptionEntry(layer, scope, entry, lookup)
		issues = append(issues, entryIssues...)
		findings = append(findings, entryFindings...)
	}

	// OpenSSH 同层 ProxyJump 优于 ProxyCommand；延后至字典序循环外施加，仅填被遮蔽槽位。
	if proxyCmdEntry != nil {
		var cmdIssues []xformutil.ProxyJumpRewriteIssue
		var cmdFindings []optTransformFinding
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
) (option.OptionLayer, []xformutil.ProxyJumpRewriteIssue, []optTransformFinding) {
	if entry.Canonicalize || legacyschema.IsCanonicalizeOption(entry.CanonicalKey) {
		return layer, nil, []optTransformFinding{{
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
	var findings []optTransformFinding
	for _, iss := range issues {
		findings = append(findings, optTransformFinding{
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
		findings = append(findings, optTransformFinding{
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
