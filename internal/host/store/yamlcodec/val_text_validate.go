package yamlcodec

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func isIn(raw string, allowed ...string) bool {
	return slices.Contains(allowed, strings.ToLower(strings.TrimSpace(raw)))
}

func isEmptyOrIn(raw string, allowed ...string) bool {
	return strings.TrimSpace(raw) == "" || isIn(raw, allowed...)
}

func hasForbiddenControl(raw string) bool {
	return security.HasForbiddenStrictText(raw)
}

func isBlankOrControl(raw string) bool {
	return raw != "" && (strings.TrimSpace(raw) == "" || hasForbiddenControl(raw))
}

func isValidEnvVarName(raw string) bool {
	return security.IsValidEnvVarName(raw)
}

func validatePositiveDurationPtr(field string, d *algebraic.Duration) error {
	if d != nil && !d.IsPositive() {
		return i18n.E(i18n.KeyHostDurationMustBePositive, i18n.BoundStr("field", field))
	}
	return nil
}

func validateOptionalNonBlankText(field, raw string) error {
	if raw == "" {
		return nil
	}
	if strings.TrimSpace(raw) == "" || hasForbiddenControl(raw) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return nil
}

func validateNonBlankTextList(field string, items []string) error {
	for _, it := range items {
		if strings.TrimSpace(it) == "" || hasForbiddenControl(it) {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", it))
		}
	}
	return nil
}

func validateListenAddr(field, raw string) error {
	if raw == "" {
		return nil
	}
	t := strings.TrimSpace(raw)
	if t == "" || hasForbiddenControl(raw) || netaddr.ValidateListenAddr(t) != nil {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return nil
}

func validateHTTPOriginURL(field, raw string) error {
	if raw == "" {
		return nil
	}
	if netaddr.ValidateHTTPOriginURL(raw) != nil {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return nil
}
