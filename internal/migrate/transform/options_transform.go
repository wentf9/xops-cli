package transform

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

// transformSSHOptions 将旧版 57 项 OpenSSH 选项（含 5 项 canonicalize_* 与 4 项 TargetDirective：hostname/port/user/proxy_jump）
// 经 core/domain/option 真实解析器校验并编码至 v2 OptionLayerDTO，
// 同时对 proxy_jump 内的跳板主机名联动执行全图节点 ID/别名/端点重映射并检测歧义引用。
func transformSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	_ ConfigTransformOptions,
	lookup xformutil.ProxyJumpLookup,
	rep *reportBuilder,
) (*yamlcodec.OptionLayerDTO, []xformutil.ProxyJumpRewriteIssue, error) {
	if legacyOpts.IsEmpty() {
		return nil, nil, nil
	}
	layer := option.UnsetOptionLayer()
	var proxyCmdEntry *legacyschema.LegacySSHOptionValue
	var issues []xformutil.ProxyJumpRewriteIssue

	for _, key := range legacyOpts.Keys() {
		entry := legacyOpts.Entries[key]
		if entry.CanonicalKey == legacyschema.OptionProxyCommand {
			cp := entry
			proxyCmdEntry = &cp
			continue
		}
		var entryIssues []xformutil.ProxyJumpRewriteIssue
		layer, entryIssues = applyOptionEntry(layer, scope, entry, lookup, rep)
		issues = append(issues, entryIssues...)
	}

	// OpenSSH 语义中 ProxyJump 优先于同层 ProxyCommand；后施加 ProxyCommand 仅写入被遮蔽命令槽位。
	if proxyCmdEntry != nil {
		var cmdIssues []xformutil.ProxyJumpRewriteIssue
		layer, cmdIssues = applyOptionEntry(layer, scope, *proxyCmdEntry, lookup, rep)
		issues = append(issues, cmdIssues...)
	}
	if layer.IsUnset() {
		return nil, issues, nil
	}
	dto, err := yamlcodec.EncodeOptionLayerDTO(layer)
	if err != nil {
		return nil, issues, domi18n.WrapSentinel(ErrTransformFailed, err)
	}
	return dto, issues, nil
}

func applyOptionEntry(
	layer option.OptionLayer,
	scope string,
	entry legacyschema.LegacySSHOptionValue,
	lookup xformutil.ProxyJumpLookup,
	rep *reportBuilder,
) (option.OptionLayer, []xformutil.ProxyJumpRewriteIssue) {
	next, issues, err := xformutil.ApplyLegacySSHOptionWithLookup(layer, entry, lookup)
	for _, iss := range issues {
		rep.add(SeverityBlocking, IncompatInvalidReference, scope+"."+entry.CanonicalKey, i18n.NewMessage(
			i18n.KeyMigrateTransformAmbiguousRef,
			i18n.BoundStr("entity", scope),
			i18n.Str("kind", iss.Kind),
			i18n.BoundStr("target", iss.Hop),
		))
	}
	if err != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, scope+"."+entry.CanonicalKey, i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidSSHOption,
			i18n.BoundStr("option", entry.CanonicalKey),
			i18n.BoundStr("section", scope),
		))
		return layer, issues
	}
	return next, issues
}
