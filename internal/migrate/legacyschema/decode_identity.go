package legacyschema

import (
	"strconv"

	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

func decodeIdentitiesSection(val *yaml.Node, unknowns *[]UnknownField) (map[string]LegacyIdentity, error) {
	if isNullNode(val) {
		return nil, nil
	}
	ids := make(map[string]LegacyIdentity)
	err := iterMapping(val, "identities", ErrInvalidLegacyConfig, func(idName string, iNode *yaml.Node, _ int) error {
		id, iErr := decodeIdentityItem(idName, iNode, unknowns)
		if iErr != nil {
			return iErr
		}
		ids[idName] = id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func isForbiddenIdentityPlaintextField(key string) bool {
	switch key {
	case "password", "passphrase", "totp_secret", "otp_secret", "answer", "secret":
		return true
	default:
		return false
	}
}

func decodeIdentityItem(idName string, node *yaml.Node, unknowns *[]UnknownField) (LegacyIdentity, error) {
	section := "identities." + idName
	if isNullNode(node) {
		return LegacyIdentity{}, nil
	}
	var out LegacyIdentity
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		return applyIdentityField(&out, key, val, line, section, unknowns)
	})
	if err != nil {
		return LegacyIdentity{}, err
	}
	return out, nil
}

func applyIdentityField(out *LegacyIdentity, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	if isForbiddenIdentityPlaintextField(key) {
		return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaPlaintextForbidden,
			i18n.BoundStr("field", key), i18n.BoundStr("section", section))
	}
	switch key {
	case "user":
		return decodeStringField(val, section, "user", ErrInvalidLegacyConfig, &out.User)
	case "auth_type":
		s, err := decodeStringScalar(val, section, "auth_type", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		if s != "" && !LegacyAuthType(s).IsValid() {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", s), i18n.Str("field", "auth_type"), i18n.BoundStr("section", section))
		}
		out.AuthType = LegacyAuthType(s)
		return nil
	case "key_path":
		return decodeStringField(val, section, "key_path", ErrInvalidLegacyConfig, &out.KeyPath)
	case "key_fingerprint":
		return decodeStringField(val, section, "key_fingerprint", ErrInvalidLegacyConfig, &out.KeyFingerprint)
	default:
		return applyIdentityRefAndAuthSubFields(out, key, val, line, section, unknowns)
	}
}

func applyIdentityRefAndAuthSubFields(out *LegacyIdentity, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "login_password_ref":
		ref, err := decodeSecretRefNode(val, section+".login_password_ref", unknowns)
		if err != nil {
			return err
		}
		out.LoginPasswordRef = ref
	case "passphrase_ref":
		ref, err := decodeSecretRefNode(val, section+".passphrase_ref", unknowns)
		if err != nil {
			return err
		}
		out.PassphraseRef = ref
	case "otp":
		otp, err := decodeOTPNode(val, section+".otp", unknowns)
		if err != nil {
			return err
		}
		out.OTP = otp
	case "keyboard_interactive":
		ki, err := decodeKeyboardInteractiveNode(val, section+".keyboard_interactive", unknowns)
		if err != nil {
			return err
		}
		out.KeyboardInteractive = ki
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
	}
	return nil
}

func decodeOTPNode(node *yaml.Node, section string, unknowns *[]UnknownField) (*LegacyOTPConfig, error) {
	if isNullNode(node) {
		return nil, nil
	}
	var out LegacyOTPConfig
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		if isForbiddenIdentityPlaintextField(key) {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaPlaintextForbidden,
				i18n.BoundStr("field", key), i18n.BoundStr("section", section))
		}
		return applyOTPField(&out, key, val, line, section, unknowns)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func applyOTPField(out *LegacyOTPConfig, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "totp_secret_ref":
		ref, err := decodeSecretRefNode(val, section+".totp_secret_ref", unknowns)
		if err != nil {
			return err
		}
		out.TOTPSecretRef = ref
		return nil
	case "command":
		return decodeStringField(val, section, "command", ErrInvalidLegacyConfig, &out.Command)
	case "args":
		return decodeStringSliceField(val, section, "args", ErrInvalidLegacyConfig, &out.Args)
	case "timeout":
		return decodeDurationField(val, section, "timeout", ErrInvalidLegacyConfig, false, &out.Timeout)
	case "prompt_pattern":
		return decodeStringField(val, section, "prompt_pattern", ErrInvalidLegacyConfig, &out.PromptPattern)
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
		return nil
	}
}

func decodeKeyboardInteractiveNode(node *yaml.Node, section string, unknowns *[]UnknownField) (*LegacyKeyboardInteractiveConfig, error) {
	if isNullNode(node) {
		return nil, nil
	}
	var out LegacyKeyboardInteractiveConfig
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		if key != "rules" {
			*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
			return nil
		}
		rules, rErr := decodeChallengeRules(val, section+".rules", unknowns)
		if rErr != nil {
			return rErr
		}
		out.Rules = rules
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func decodeChallengeRules(val *yaml.Node, section string, unknowns *[]UnknownField) ([]LegacyChallengeRule, error) {
	if isNullNode(val) {
		return nil, nil
	}
	if val.Kind != yaml.SequenceNode {
		return nil, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "rules"), i18n.BoundStr("section", section))
	}
	rules := make([]LegacyChallengeRule, 0, len(val.Content))
	for i, elem := range val.Content {
		ruleSec := section + "[" + strconv.Itoa(i) + "]"
		r, err := decodeChallengeRuleItem(elem, ruleSec, unknowns)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func decodeChallengeRuleItem(node *yaml.Node, section string, unknowns *[]UnknownField) (LegacyChallengeRule, error) {
	var r LegacyChallengeRule
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		if isForbiddenIdentityPlaintextField(key) {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaPlaintextForbidden,
				i18n.BoundStr("field", key), i18n.BoundStr("section", section))
		}
		return applyChallengeRuleField(&r, key, val, line, section, unknowns)
	})
	if err != nil {
		return LegacyChallengeRule{}, err
	}
	return r, nil
}

func applyChallengeRuleField(r *LegacyChallengeRule, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "name":
		return decodeStringField(val, section, "name", ErrInvalidLegacyConfig, &r.Name)
	case "prompt_pattern":
		return decodeStringField(val, section, "prompt_pattern", ErrInvalidLegacyConfig, &r.PromptPattern)
	case "instruction_pattern":
		return decodeStringField(val, section, "instruction_pattern", ErrInvalidLegacyConfig, &r.InstructionPattern)
	case "source":
		s, err := decodeStringScalar(val, section, "source", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		if s != "" && !LegacyChallengeSource(s).IsValid() {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", s), i18n.Str("field", "source"), i18n.BoundStr("section", section))
		}
		r.Source = LegacyChallengeSource(s)
		return nil
	case "secret_ref":
		ref, err := decodeSecretRefNode(val, section+".secret_ref", unknowns)
		if err != nil {
			return err
		}
		r.SecretRef = ref
		return nil
	case "command":
		return decodeStringField(val, section, "command", ErrInvalidLegacyConfig, &r.Command)
	case "args":
		return decodeStringSliceField(val, section, "args", ErrInvalidLegacyConfig, &r.Args)
	case "timeout":
		return decodeDurationField(val, section, "timeout", ErrInvalidLegacyConfig, false, &r.Timeout)
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
		return nil
	}
}
