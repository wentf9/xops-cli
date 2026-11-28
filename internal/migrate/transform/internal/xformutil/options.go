package xformutil

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

// ApplyLegacySSHOption 将单条 v2 支持的旧版 OpenSSH 选项解析并合入 OptionLayer。
func ApplyLegacySSHOption(
	layer option.OptionLayer,
	entry legacyschema.LegacySSHOptionValue,
	remapNodeHost func(string) string,
) (option.OptionLayer, error) {
	if len(entry.Values) == 0 {
		return layer, nil
	}
	if entry.WasList {
		next, handled, err := applyListSSHOption(layer, entry)
		if handled {
			return next, err
		}
	}
	return applyScalarOrMultiSSHOption(layer, entry, remapNodeHost)
}

func applyListSSHOption(layer option.OptionLayer, entry legacyschema.LegacySSHOptionValue) (option.OptionLayer, bool, error) {
	switch entry.CanonicalKey {
	case legacyschema.OptionIdentityFile:
		pl, err := option.ParsePathListEntries(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithIdentityFiles(pl)), true, nil
	case legacyschema.OptionCertificateFile:
		pl, err := option.ParsePathListEntries(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithCertificateFiles(pl)), true, nil
	case legacyschema.OptionUserKnownHostsFile:
		kh, err := option.ParseKnownHostsList(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithUserKnownHostsFiles(kh)), true, nil
	case legacyschema.OptionGlobalKnownHostsFile:
		kh, err := option.ParseKnownHostsList(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithGlobalKnownHostsFiles(kh)), true, nil
	case legacyschema.OptionSendEnv:
		ef, err := option.ParseEnvFilterTokens(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithSendEnv(ef)), true, nil
	case legacyschema.OptionSetEnv:
		es, err := option.ParseEnvSetTokens(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithSetEnv(es)), true, nil
	default:
		return applyListAlgoOrForwardOption(layer, entry)
	}
}

func applyListAlgoOrForwardOption(layer option.OptionLayer, entry legacyschema.LegacySSHOptionValue) (option.OptionLayer, bool, error) {
	switch entry.CanonicalKey {
	case legacyschema.OptionLocalForward:
		lf, err := option.ParseLocalForwardList(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithLocalForwards(lf)), true, nil
	case legacyschema.OptionRemoteForward:
		rf, err := option.ParseRemoteForwardList(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithRemoteForwards(rf)), true, nil
	case legacyschema.OptionDynamicForward:
		df, err := option.ParseDynamicForwardList(entry.Values)
		if err != nil {
			return layer, true, err
		}
		return layer.Compose(option.UnsetOptionLayer().WithDynamicForwards(df)), true, nil
	case legacyschema.OptionCiphers,
		legacyschema.OptionMACs,
		legacyschema.OptionKexAlgorithms,
		legacyschema.OptionHostKeyAlgorithms,
		legacyschema.OptionPreferredAuthentications:
		parsed, err := option.ParseOptionKV(entry.CanonicalKey, strings.Join(entry.Values, ","))
		if err != nil {
			return layer, true, err
		}
		return layer.ApplyParsedOption(parsed), true, nil
	default:
		return layer, false, nil
	}
}

func applyScalarOrMultiSSHOption(
	layer option.OptionLayer,
	entry legacyschema.LegacySSHOptionValue,
	remapNodeHost func(string) string,
) (option.OptionLayer, error) {
	cur := layer
	for _, rawVal := range entry.Values {
		val := rawVal
		if entry.CanonicalKey == legacyschema.OptionProxyJump {
			val = RewriteProxyJumpHops(val, remapNodeHost)
		}
		parsed, err := option.ParseOptionKV(entry.CanonicalKey, val)
		if err != nil {
			return layer, err
		}
		cur = cur.ApplyParsedOption(parsed)
	}
	return cur, nil
}
