package transform

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

// transformSSHOptions 将旧版 57 项 OpenSSH 选项映射至 v2 OptionLayerDTO：
//   - 5 项 canonicalize_* 发射 IncompatCanonicalizeOption（默认 Blocking，AllowLossy || IgnoreCanonicalize 降为 Warning）；
//   - 其余 52 项（含 4 项 TargetDirective：hostname/port/user/proxy_jump）经 core/domain/option 真实解析器校验并编码，
//     同时对 proxy_jump 内的跳板主机名联动执行节点 ID/别名重映射。
func transformSSHOptions(
	scope string,
	legacyOpts *legacyschema.LegacySSHOptions,
	opts ConfigTransformOptions,
	remapNodeHost func(string) string,
	rep *reportBuilder,
) (*yamlcodec.OptionLayerDTO, error) {
	if legacyOpts.IsEmpty() {
		return nil, nil
	}
	layer := option.UnsetOptionLayer()
	var proxyCmdEntry *legacyschema.LegacySSHOptionValue

	for _, key := range legacyOpts.Keys() {
		entry := legacyOpts.Entries[key]
		if entry.Canonicalize {
			sev := consentSeverity(opts.AllowLossy || opts.IgnoreCanonicalize)
			rep.add(sev, IncompatCanonicalizeOption, scope+"."+entry.CanonicalKey, i18n.NewMessage(
				i18n.KeyMigrateTransformCanonicalizeIgnored,
				i18n.BoundStr("option", entry.CanonicalKey),
				i18n.BoundStr("scope", scope),
			))
			continue
		}
		if entry.CanonicalKey == legacyschema.OptionProxyCommand {
			cp := entry
			proxyCmdEntry = &cp
			continue
		}
		layer = applyOptionEntry(layer, scope, entry, remapNodeHost, rep)
	}

	// OpenSSH 语义中 ProxyJump 优先于同层 ProxyCommand；后施加 ProxyCommand 仅写入被遮蔽命令槽位。
	if proxyCmdEntry != nil {
		layer = applyOptionEntry(layer, scope, *proxyCmdEntry, remapNodeHost, rep)
	}
	if layer.IsUnset() {
		return nil, nil
	}
	dto, err := yamlcodec.EncodeOptionLayerDTO(layer)
	if err != nil {
		return nil, domi18n.WrapSentinel(ErrTransformFailed, err)
	}
	return dto, nil
}

func applyOptionEntry(
	layer option.OptionLayer,
	scope string,
	entry legacyschema.LegacySSHOptionValue,
	remapNodeHost func(string) string,
	rep *reportBuilder,
) option.OptionLayer {
	next, err := xformutil.ApplyLegacySSHOption(layer, entry, remapNodeHost)
	if err != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, scope+"."+entry.CanonicalKey, i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidSSHOption,
			i18n.BoundStr("option", entry.CanonicalKey),
			i18n.BoundStr("section", scope),
		))
		return layer
	}
	return next
}
