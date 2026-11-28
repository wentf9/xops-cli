package xformutil

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

// ActiveSecretRefRecord 描述旧配置中某实体实际会消费的一条完整凭据引用及其配置路径，
// 供两阶段预留阶段按目标仓提前建立确定性 secret.Item 分配表。
type ActiveSecretRefRecord struct {
	StoreID   string
	ItemID    string
	OwnerPath string
}

// CollectActiveLegacySecretRefs 确定性扫描旧配置中全部活跃的完整 LegacySecretRef 引用，
// 按 Identities（字典序）与 Nodes（字典序）返回有序列表，供两阶段预留使用。
func CollectActiveLegacySecretRefs(cfg legacyschema.LegacyConfig) []ActiveSecretRefRecord {
	var out []ActiveSecretRefRecord
	for _, oldID := range slices.Sorted(maps.Keys(cfg.Identities)) {
		out = appendIdentitySecretRefs(out, oldID, cfg.Identities[oldID])
	}
	for _, oldID := range slices.Sorted(maps.Keys(cfg.Nodes)) {
		ref := cfg.Nodes[oldID].PrivilegePasswordRef
		out = appendCompleteSecretRef(out, ref, "nodes."+oldID+".privilege_password_ref")
	}
	return out
}

func appendIdentitySecretRefs(dst []ActiveSecretRefRecord, oldID string, id legacyschema.LegacyIdentity) []ActiveSecretRefRecord {
	prefix := "identities." + oldID
	switch id.AuthType {
	case legacyschema.AuthTypeKey:
		return appendCompleteSecretRef(dst, id.PassphraseRef, prefix+".passphrase_ref")
	case legacyschema.AuthTypePassword:
		return appendCompleteSecretRef(dst, id.LoginPasswordRef, prefix+".login_password_ref")
	case legacyschema.AuthTypeOTP:
		return appendOTPSecretRef(dst, id.OTP, prefix+".otp.totp_secret_ref")
	case legacyschema.AuthTypeKeyboardInteractive:
		dst = appendCompleteSecretRef(dst, id.LoginPasswordRef, prefix+".login_password_ref")
		return appendKISecretRefs(dst, prefix, id.KeyboardInteractive, id.OTP)
	case legacyschema.AuthTypeAuto, legacyschema.AuthTypeInvalid:
		return appendAutoIdentitySecretRefs(dst, prefix, id)
	default:
		return dst
	}
}

func appendAutoIdentitySecretRefs(dst []ActiveSecretRefRecord, prefix string, id legacyschema.LegacyIdentity) []ActiveSecretRefRecord {
	if strings.TrimSpace(id.KeyPath) != "" {
		dst = appendCompleteSecretRef(dst, id.PassphraseRef, prefix+".passphrase_ref")
	}
	if id.KeyboardInteractive != nil && len(id.KeyboardInteractive.Rules) > 0 {
		dst = appendKISecretRefs(dst, prefix, id.KeyboardInteractive, id.OTP)
	} else {
		dst = appendOTPSecretRef(dst, id.OTP, prefix+".otp.totp_secret_ref")
	}
	return appendCompleteSecretRef(dst, id.LoginPasswordRef, prefix+".login_password_ref")
}

func appendKISecretRefs(
	dst []ActiveSecretRefRecord,
	prefix string,
	ki *legacyschema.LegacyKeyboardInteractiveConfig,
	otp *legacyschema.LegacyOTPConfig,
) []ActiveSecretRefRecord {
	if ki == nil {
		return dst
	}
	hasOTPRule := false
	for i, r := range ki.Rules {
		switch r.Source {
		case legacyschema.ChallengeSourceSecret:
			dst = appendCompleteSecretRef(dst, r.SecretRef, prefix+".keyboard_interactive.rules["+strconv.Itoa(i)+"].secret_ref")
		case legacyschema.ChallengeSourceOTP:
			hasOTPRule = true
		}
	}
	if hasOTPRule {
		dst = appendOTPSecretRef(dst, otp, prefix+".otp.totp_secret_ref")
	}
	return dst
}

func appendOTPSecretRef(dst []ActiveSecretRefRecord, otp *legacyschema.LegacyOTPConfig, ownerPath string) []ActiveSecretRefRecord {
	if otp == nil {
		return dst
	}
	return appendCompleteSecretRef(dst, otp.TOTPSecretRef, ownerPath)
}

func appendCompleteSecretRef(dst []ActiveSecretRefRecord, ref *legacyschema.LegacySecretRef, ownerPath string) []ActiveSecretRefRecord {
	if ref == nil || !ref.IsComplete() {
		return dst
	}
	return append(dst, ActiveSecretRefRecord{
		StoreID:   ref.StoreID,
		ItemID:    ref.ItemID,
		OwnerPath: ownerPath,
	})
}
