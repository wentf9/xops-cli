package assetfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ParseKeyPaths 校验并构造私钥认证所需的非空 KeyPathSpec 列表。
func ParseKeyPaths(rawPaths []string) (algebraic.NonEmpty[inventory.KeyPathSpec], error) {
	var zero algebraic.NonEmpty[inventory.KeyPathSpec]
	if len(rawPaths) == 0 {
		return zero, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "private_key"), i18n.Str("flag", "--key-path"))
	}
	keys := make([]inventory.KeyPathSpec, 0, len(rawPaths))
	for _, raw := range rawPaths {
		k, err := inventory.ParseKeyPathSpec(raw)
		if err != nil {
			return zero, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--key-path"), i18n.BoundStr("value", raw))
		}
		keys = append(keys, k)
	}
	neKeys, err := algebraic.NonEmptyFromSlice(keys)
	if err != nil {
		return zero, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return neKeys, nil
}

// ParseCertPaths 校验并解析可选证书路径列表。
func ParseCertPaths(rawPaths []string) ([]inventory.CertPathSpec, error) {
	var certs []inventory.CertPathSpec
	for _, raw := range rawPaths {
		c, err := inventory.ParseCertPathSpec(raw)
		if err != nil {
			return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--cert-path"), i18n.BoundStr("value", raw))
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// BuildPassphraseBinding 校验并构造私钥口令引用与公钥指纹的成对绑定（守 INV-F1）。
func BuildPassphraseBinding(passphraseRaw, keyFPRaw string) (algebraic.Option[inventory.KeyPassphraseBinding], error) {
	if strings.TrimSpace(passphraseRaw) == "" && strings.TrimSpace(keyFPRaw) == "" {
		return algebraic.None[inventory.KeyPassphraseBinding](), nil
	}
	ref, err := secret.ParseRef(passphraseRaw)
	if err != nil {
		return algebraic.None[inventory.KeyPassphraseBinding](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--passphrase-ref"), i18n.BoundStr("value", passphraseRaw))
	}
	fp, err := inventory.ParseKeyFingerprint(keyFPRaw)
	if err != nil {
		return algebraic.None[inventory.KeyPassphraseBinding](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--key-fingerprint"), i18n.BoundStr("value", keyFPRaw))
	}
	pb, err := inventory.NewKeyPassphraseBinding(ref, fp)
	if err != nil {
		return algebraic.None[inventory.KeyPassphraseBinding](), domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return algebraic.Some(pb), nil
}

// BuildNodeProxyRoute 校验互斥的 --jump 与 --proxy-command 并构造不可变 option.ProxyRoute。
func BuildNodeProxyRoute(jumpRaw, proxyCmdRaw string) (option.ProxyRoute, error) {
	hasJump, hasCmd := strings.TrimSpace(jumpRaw) != "", strings.TrimSpace(proxyCmdRaw) != ""
	if hasJump && hasCmd {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--jump"), i18n.Str("flag_b", "--proxy-command"))
	}
	if hasJump {
		p, err := option.ParseOptionKV("ProxyJump", jumpRaw)
		if err != nil {
			return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--jump"), i18n.BoundStr("value", jumpRaw))
		}
		return p.Layer().Proxy(), nil
	}
	if hasCmd {
		p, err := option.ParseOptionKV("ProxyCommand", proxyCmdRaw)
		if err != nil {
			return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--proxy-command"), i18n.BoundStr("value", proxyCmdRaw))
		}
		return p.Layer().Proxy(), nil
	}
	return option.NewProxyUnset(), nil
}

// BuildOptionalNodeProfile 解析节点可选远端执行方言、解释器与登录模式。
func BuildOptionalNodeProfile(dialectRaw, interpRaw, loginRaw string) (algebraic.Option[execution.LaunchProfile], error) {
	var dOpt algebraic.Option[execution.LaunchDialect]
	if strings.TrimSpace(dialectRaw) != "" {
		d, err := execution.ParseLaunchDialect(dialectRaw)
		if err != nil {
			return algebraic.None[execution.LaunchProfile](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dialect"), i18n.BoundStr("value", dialectRaw))
		}
		dOpt = algebraic.Some(d)
	}
	var interp execution.Interpreter
	if strings.TrimSpace(interpRaw) != "" {
		var err error
		interp, err = execution.ParseInterpreter(interpRaw)
		if err != nil {
			return algebraic.None[execution.LaunchProfile](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--interpreter"), i18n.BoundStr("value", interpRaw))
		}
	}
	var login execution.LoginMode
	if strings.TrimSpace(loginRaw) != "" {
		var err error
		login, err = execution.ParseLoginMode(loginRaw)
		if err != nil {
			return algebraic.None[execution.LaunchProfile](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--login"), i18n.BoundStr("value", loginRaw))
		}
	}
	return clikit.BuildOptionalLaunchProfile(dOpt, interp, login)
}

// BuildSecretRefCheckReq 校验互斥的 --ref 与 --store 参数并构造凭据引用检查请求。
func BuildSecretRefCheckReq(refRaw, storeID string) (engine.SecretRefCheckRequest, error) {
	hasRef, hasStore := strings.TrimSpace(refRaw) != "", strings.TrimSpace(storeID) != ""
	if hasRef == hasStore {
		return engine.SecretRefCheckRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExactlyOneFlagRequired, i18n.Str("flag_a", "--ref"), i18n.Str("flag_b", "--store"))
	}
	var req engine.SecretRefCheckRequest
	if hasRef {
		ref, err := secret.ParseRef(refRaw)
		if err != nil {
			return engine.SecretRefCheckRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--ref"), i18n.BoundStr("value", refRaw))
		}
		req.Ref = ref
	} else {
		req.StoreID = strings.TrimSpace(storeID)
	}
	return req, nil
}
