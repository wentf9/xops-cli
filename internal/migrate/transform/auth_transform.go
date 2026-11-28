package transform

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

const defaultOTPPromptPattern = "(?i)(verification|otp|one[- ]time|token|passcode|authenticator|2fa|code)"

func transformIdentities(
	ctx context.Context,
	legacyIdents map[string]legacyschema.LegacyIdentity,
	opts ConfigTransformOptions,
	remapper *remapState,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (map[string]yamlcodec.IdentityDTO, error) {
	if len(legacyIdents) == 0 {
		return nil, nil
	}
	out := make(map[string]yamlcodec.IdentityDTO, len(legacyIdents))
	for _, oldID := range slices.Sorted(maps.Keys(legacyIdents)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := legacyIdents[oldID]
		newID := remapper.identMap[oldID]
		if _, err := option.ParseUsername(id.User); err != nil {
			rep.add(SeverityBlocking, IncompatInvalidReference, "identities."+oldID+".user", i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", id.User),
				i18n.Str("field", "user"),
				i18n.BoundStr("section", "identities."+oldID),
			))
		}
		authDTO, err := transformIdentityAuth(ctx, oldID, newID, id, opts, remapper, vaultState, rep)
		if err != nil {
			return nil, err
		}
		out[newID] = yamlcodec.IdentityDTO{User: id.User, Auth: authDTO}
	}
	return out, nil
}

func transformIdentityAuth(
	ctx context.Context,
	oldID, newID string,
	id legacyschema.LegacyIdentity,
	opts ConfigTransformOptions,
	remapper *remapState,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (yamlcodec.AuthMethodDTO, error) {
	switch id.AuthType {
	case legacyschema.AuthTypeKey:
		return buildPrivateKeyAuthDTO(ctx, oldID, newID, id, opts, vaultState, rep)
	case legacyschema.AuthTypePassword:
		return buildPasswordAuthDTO(oldID, id, vaultState)
	case legacyschema.AuthTypeAgent:
		return yamlcodec.AuthMethodDTO{Kind: "agent"}, nil
	case legacyschema.AuthTypeOTP:
		return buildOTPAuthDTO(oldID, id, vaultState, rep)
	case legacyschema.AuthTypeKeyboardInteractive:
		return buildKbdInteractiveAuthDTO(oldID, id, remapper, vaultState, rep)
	case legacyschema.AuthTypeAuto, legacyschema.AuthTypeInvalid:
		return buildAutoCompositeAuthDTO(ctx, oldID, newID, id, opts, remapper, vaultState, rep)
	default:
		rep.add(SeverityBlocking, IncompatInvalidReference, "identities."+oldID+".auth_type", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", string(id.AuthType)),
			i18n.Str("field", "auth_type"),
			i18n.BoundStr("section", "identities."+oldID),
		))
		return yamlcodec.AuthMethodDTO{Kind: "agent"}, nil
	}
}

func buildPasswordAuthDTO(
	oldID string,
	id legacyschema.LegacyIdentity,
	vaultState *vaultTransformState,
) (yamlcodec.AuthMethodDTO, error) {
	ref, err := vaultState.resolveSecretRef(id.LoginPasswordRef, SecretPurposeLoginPassword, "identities."+oldID+".login_password_ref")
	if err != nil {
		return yamlcodec.AuthMethodDTO{}, err
	}
	return yamlcodec.AuthMethodDTO{Kind: "password", PasswordRef: ref}, nil
}

func buildPrivateKeyAuthDTO(
	ctx context.Context,
	oldID, newID string,
	id legacyschema.LegacyIdentity,
	opts ConfigTransformOptions,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (yamlcodec.AuthMethodDTO, error) {
	keyPath := strings.TrimSpace(id.KeyPath)
	if keyPath == "" {
		rep.add(SeverityBlocking, IncompatInvalidReference, "identities."+oldID+".key_path", i18n.NewMessage(
			domi18n.KeyCommonFieldRequired,
			i18n.Str("field", "key_path"),
		))
		return yamlcodec.AuthMethodDTO{Kind: "private_key"}, nil
	}
	if opts.SourcePathResolver != nil && xformutil.IsRelativeKeyPath(keyPath) {
		resolved, rErr := opts.SourcePathResolver(keyPath)
		if rErr != nil {
			rep.add(SeverityBlocking, IncompatInvalidReference, "identities."+oldID+".key_path", i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", keyPath),
				i18n.Str("field", "key_path"),
				i18n.BoundStr("section", "identities."+oldID),
			))
		} else if strings.TrimSpace(resolved) != "" {
			keyPath = strings.TrimSpace(resolved)
		}
	}
	dto := yamlcodec.AuthMethodDTO{Kind: "private_key", KeyPaths: []string{keyPath}}
	if id.PassphraseRef == nil || id.PassphraseRef.IsEmpty() {
		// v2 禁止无 passphrase_ref 时单独携带 key_fingerprint（INV-F1 成对不变量）。
		return dto, nil
	}
	res, err := resolveKeyFingerprint(ctx, oldID, newID, keyPath, id.KeyFingerprint, *id.PassphraseRef, opts, rep)
	if err != nil {
		return yamlcodec.AuthMethodDTO{}, err
	}
	if res.stripPassphrase {
		return dto, nil
	}
	ref, err := vaultState.resolveSecretRef(id.PassphraseRef, SecretPurposeKeyPassphrase, "identities."+oldID+".passphrase_ref")
	if err != nil {
		return yamlcodec.AuthMethodDTO{}, err
	}
	dto.PassphraseRef = ref
	if res.hasFingerprint {
		dto.KeyFingerprint = res.fingerprint.String()
	}
	return dto, nil
}

func buildOTPAuthDTO(
	oldID string,
	id legacyschema.LegacyIdentity,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (yamlcodec.AuthMethodDTO, error) {
	rule, ok, err := buildOTPChallengeRule(oldID, "otp", "", "", id.OTP, vaultState, rep)
	if err != nil {
		return yamlcodec.AuthMethodDTO{}, err
	}
	if !ok {
		return yamlcodec.AuthMethodDTO{Kind: "keyboard_interactive"}, nil
	}
	return yamlcodec.AuthMethodDTO{Kind: "keyboard_interactive", Rules: []yamlcodec.ChallengeRuleDTO{rule}}, nil
}

func buildOTPChallengeRule(
	oldID, name, promptPat, instrPat string,
	otp *legacyschema.LegacyOTPConfig,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (yamlcodec.ChallengeRuleDTO, bool, error) {
	path := "identities." + oldID + ".otp"
	if otp == nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
			i18n.KeyMigrateTransformInvalidRef,
			i18n.BoundStr("entity", "identities."+oldID),
			i18n.Str("kind", "otp"),
			i18n.Str("target", "otp"),
		))
		return yamlcodec.ChallengeRuleDTO{}, false, nil
	}
	pat := strings.TrimSpace(promptPat)
	if pat == "" {
		pat = strings.TrimSpace(otp.PromptPattern)
	}
	if pat == "" {
		pat = defaultOTPPromptPattern
	}
	if otp.TOTPSecretRef != nil && !otp.TOTPSecretRef.IsEmpty() {
		ref, err := vaultState.resolveSecretRef(otp.TOTPSecretRef, SecretPurposeTOTP, path+".totp_secret_ref")
		if err != nil {
			return yamlcodec.ChallengeRuleDTO{}, false, err
		}
		return yamlcodec.ChallengeRuleDTO{
			Kind: "totp", Name: name, PromptPattern: pat, InstructionPattern: instrPat, TOTPSecretRef: ref,
		}, true, nil
	}
	if strings.TrimSpace(otp.Command) != "" {
		return yamlcodec.ChallengeRuleDTO{
			Kind: "command", Name: name, PromptPattern: pat, InstructionPattern: instrPat,
			Command: otp.Command, Args: slices.Clone(otp.Args), Timeout: xformutil.PositiveDurationPtr(otp.Timeout),
		}, true, nil
	}
	rep.add(SeverityBlocking, IncompatInvalidReference, path, i18n.NewMessage(
		i18n.KeyMigrateSchemaInvalidField,
		i18n.Str("field", "otp"),
		i18n.BoundStr("section", "identities."+oldID),
	))
	return yamlcodec.ChallengeRuleDTO{}, false, nil
}

func buildKbdInteractiveAuthDTO(
	oldID string,
	id legacyschema.LegacyIdentity,
	remapper *remapState,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (yamlcodec.AuthMethodDTO, error) {
	if id.KeyboardInteractive == nil || len(id.KeyboardInteractive.Rules) == 0 {
		rep.add(SeverityBlocking, IncompatInvalidReference, "identities."+oldID+".keyboard_interactive", i18n.NewMessage(
			domi18n.KeyCommonFieldRequired,
			i18n.Str("field", "rules"),
		))
		return yamlcodec.AuthMethodDTO{Kind: "keyboard_interactive"}, nil
	}
	hasRawLoginPass := id.LoginPasswordRef != nil && !id.LoginPasswordRef.IsEmpty()
	var loginPassRef *yamlcodec.SecretRefDTO
	if hasRawLoginPass {
		var err error
		loginPassRef, err = vaultState.resolveSecretRef(id.LoginPasswordRef, SecretPurposeLoginPassword, "identities."+oldID+".login_password_ref")
		if err != nil {
			return yamlcodec.AuthMethodDTO{}, err
		}
	}
	usedNames := make(map[string]bool, len(id.KeyboardInteractive.Rules))
	rules := make([]yamlcodec.ChallengeRuleDTO, 0, len(id.KeyboardInteractive.Rules))
	for i, r := range id.KeyboardInteractive.Rules {
		dto, ok, err := convertChallengeRule(oldID, i, r, id.OTP, loginPassRef, hasRawLoginPass, usedNames, remapper, vaultState, rep)
		if err != nil {
			return yamlcodec.AuthMethodDTO{}, err
		}
		if ok {
			rules = append(rules, dto)
		}
	}
	if len(rules) == 0 {
		rep.add(SeverityBlocking, IncompatInvalidReference, "identities."+oldID+".keyboard_interactive.rules", i18n.NewMessage(
			domi18n.KeyCommonFieldEmpty,
			i18n.Str("field", "rules"),
		))
	}
	return yamlcodec.AuthMethodDTO{Kind: "keyboard_interactive", Rules: rules}, nil
}

func convertChallengeRule(
	oldID string, idx int, r legacyschema.LegacyChallengeRule, otp *legacyschema.LegacyOTPConfig,
	loginPassRef *yamlcodec.SecretRefDTO, hasRawLoginPass bool, usedNames map[string]bool,
	remapper *remapState, vaultState *vaultTransformState, rep *reportBuilder,
) (yamlcodec.ChallengeRuleDTO, bool, error) {
	path := "identities." + oldID + ".keyboard_interactive.rules[" + strconv.Itoa(idx) + "]"
	name, err := remapper.remapRuleName(path+".name", r.Name, usedNames)
	if err != nil {
		return yamlcodec.ChallengeRuleDTO{}, false, err
	}
	pat := strings.TrimSpace(r.PromptPattern)
	if pat == "" {
		pat = ".*"
	}
	switch r.Source {
	case legacyschema.ChallengeSourceLoginPassword:
		return convertLoginPasswordChallengeRule(path, idx, name, pat, r.InstructionPattern, loginPassRef, hasRawLoginPass, usedNames, remapper, rep)
	case legacyschema.ChallengeSourceSecret:
		return convertSecretChallengeRule(path, idx, name, pat, r, usedNames, remapper, vaultState, rep)
	case legacyschema.ChallengeSourceCommand:
		if strings.TrimSpace(r.Command) == "" {
			rep.add(SeverityBlocking, IncompatInvalidReference, path+".command", i18n.NewMessage(domi18n.KeyCommonFieldRequired, i18n.Str("field", "command")))
			return yamlcodec.ChallengeRuleDTO{}, false, nil
		}
		return yamlcodec.ChallengeRuleDTO{
			Kind: "command", Name: name, PromptPattern: pat, InstructionPattern: r.InstructionPattern,
			Command: r.Command, Args: slices.Clone(r.Args), Timeout: xformutil.PositiveDurationPtr(r.Timeout),
		}, true, nil
	case legacyschema.ChallengeSourceOTP:
		return buildOTPChallengeRule(oldID, name, pat, r.InstructionPattern, otp, vaultState, rep)
	default:
		rep.add(SeverityBlocking, IncompatInvalidReference, path+".source", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", string(r.Source)), i18n.Str("field", "source"), i18n.BoundStr("section", path),
		))
		return yamlcodec.ChallengeRuleDTO{}, false, nil
	}
}

func convertLoginPasswordChallengeRule(
	path string, idx int, name, pat, instrPat string,
	loginPassRef *yamlcodec.SecretRefDTO, hasRawLoginPass bool,
	usedNames map[string]bool, remapper *remapState, rep *reportBuilder,
) (yamlcodec.ChallengeRuleDTO, bool, error) {
	if loginPassRef == nil {
		if !hasRawLoginPass {
			rep.add(SeverityBlocking, IncompatInvalidReference, path+".source", i18n.NewMessage(domi18n.KeyCommonFieldRequired, i18n.Str("field", "login_password_ref")))
		}
		return yamlcodec.ChallengeRuleDTO{}, false, nil
	}
	name, err := ensureRequiredRuleName(path, idx, name, usedNames, remapper)
	if err != nil {
		return yamlcodec.ChallengeRuleDTO{}, false, err
	}
	// v2 纯 keyboard_interactive 不会携带外部 AuthPassword，直接投影为 secret_ref 绑定已解析登录口令，不放宽成 composite。
	return yamlcodec.ChallengeRuleDTO{
		Kind: "secret_ref", Name: name, PromptPattern: pat, InstructionPattern: instrPat,
		SecretRef: &yamlcodec.SecretRefDTO{Store: loginPassRef.Store, Item: loginPassRef.Item},
	}, true, nil
}

func convertSecretChallengeRule(
	path string, idx int, name, pat string, r legacyschema.LegacyChallengeRule,
	usedNames map[string]bool, remapper *remapState, vaultState *vaultTransformState, rep *reportBuilder,
) (yamlcodec.ChallengeRuleDTO, bool, error) {
	if r.SecretRef == nil || r.SecretRef.IsEmpty() {
		rep.add(SeverityBlocking, IncompatInvalidReference, path+".secret_ref", i18n.NewMessage(domi18n.KeyCommonFieldRequired, i18n.Str("field", "secret_ref")))
		return yamlcodec.ChallengeRuleDTO{}, false, nil
	}
	name, err := ensureRequiredRuleName(path, idx, name, usedNames, remapper)
	if err != nil {
		return yamlcodec.ChallengeRuleDTO{}, false, err
	}
	ref, rErr := vaultState.resolveSecretRef(r.SecretRef, SecretPurposeChallengeSecret, path+".secret_ref")
	if rErr != nil || ref == nil {
		return yamlcodec.ChallengeRuleDTO{}, false, rErr
	}
	return yamlcodec.ChallengeRuleDTO{
		Kind: "secret_ref", Name: name, PromptPattern: pat, InstructionPattern: r.InstructionPattern, SecretRef: ref,
	}, true, nil
}

func ensureRequiredRuleName(path string, idx int, name string, usedNames map[string]bool, remapper *remapState) (string, error) {
	if name != "" {
		return name, nil
	}
	return remapper.remapRuleName(path+".name", "rule-"+strconv.Itoa(idx+1), usedNames)
}

func buildAutoCompositeAuthDTO(
	ctx context.Context,
	oldID, newID string,
	id legacyschema.LegacyIdentity,
	opts ConfigTransformOptions,
	remapper *remapState,
	vaultState *vaultTransformState,
	rep *reportBuilder,
) (yamlcodec.AuthMethodDTO, error) {
	var methods []yamlcodec.AuthMethodDTO
	if strings.TrimSpace(id.KeyPath) != "" {
		pk, err := buildPrivateKeyAuthDTO(ctx, oldID, newID, id, opts, vaultState, rep)
		if err != nil {
			return yamlcodec.AuthMethodDTO{}, err
		}
		methods = append(methods, pk)
	}
	methods = append(methods, yamlcodec.AuthMethodDTO{Kind: "agent"})
	if id.KeyboardInteractive != nil && len(id.KeyboardInteractive.Rules) > 0 {
		ki, err := buildKbdInteractiveAuthDTO(oldID, id, remapper, vaultState, rep)
		if err != nil {
			return yamlcodec.AuthMethodDTO{}, err
		}
		if len(ki.Rules) > 0 {
			methods = append(methods, ki)
		}
	} else if id.OTP != nil {
		otpDTO, err := buildOTPAuthDTO(oldID, id, vaultState, rep)
		if err != nil {
			return yamlcodec.AuthMethodDTO{}, err
		}
		if len(otpDTO.Rules) > 0 {
			methods = append(methods, otpDTO)
		}
	}
	pw, err := buildPasswordAuthDTO(oldID, id, vaultState)
	if err != nil {
		return yamlcodec.AuthMethodDTO{}, err
	}
	methods = append(methods, pw)
	return yamlcodec.AuthMethodDTO{Kind: "composite", Methods: methods}, nil
}
