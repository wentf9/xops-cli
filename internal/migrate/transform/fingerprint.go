package transform

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

type fingerprintResolution struct {
	fingerprint     inventory.KeyFingerprint
	hasFingerprint  bool
	stripPassphrase bool
}

func resolveKeyFingerprint(
	ctx context.Context,
	oldID, newID, keyPath, rawFP string,
	passphraseRef legacyschema.LegacySecretRef,
	opts ConfigTransformOptions,
	rep *reportBuilder,
) (fingerprintResolution, error) {
	path := "identities." + oldID + ".key_fingerprint"

	if trimmed := strings.TrimSpace(rawFP); trimmed != "" {
		if fp, err := inventory.ParseKeyFingerprint(trimmed); err == nil {
			return fingerprintResolution{fingerprint: fp, hasFingerprint: true}, nil
		}
	}
	if fp, ok := xformutil.LookupManualFingerprint(opts.ManualFingerprints, oldID, newID).Get(); ok {
		recordDerivedFingerprint(rep, path, oldID, fp, "manual")
		return fingerprintResolution{fingerprint: fp, hasFingerprint: true}, nil
	}
	if res, ok, err := tryDeriveFromPubKey(ctx, oldID, keyPath, path, opts.PubKeyReader, rep); err != nil {
		return fingerprintResolution{}, err
	} else if ok {
		return res, nil
	}
	if res, ok, err := tryDeriveFromEncryptedKey(ctx, oldID, keyPath, path, passphraseRef, opts.EncryptedKeyFingerprintResolver, rep); err != nil {
		return fingerprintResolution{}, err
	} else if ok {
		return res, nil
	}
	strip := opts.AllowLossy || opts.StripUnresolvedPassphraseRef
	rep.add(consentSeverity(strip), IncompatMissingFingerprint, path, i18n.NewMessage(
		i18n.KeyMigrateTransformMissingFingerprint,
		i18n.BoundStr("identity", oldID),
	))
	return fingerprintResolution{stripPassphrase: strip}, nil
}

func tryDeriveFromPubKey(
	ctx context.Context,
	oldID, keyPath, path string,
	reader func(ctx context.Context, keyPath string) ([]byte, error),
	rep *reportBuilder,
) (fingerprintResolution, bool, error) {
	if reader == nil || strings.TrimSpace(keyPath) == "" {
		return fingerprintResolution{}, false, nil
	}
	if err := ctx.Err(); err != nil {
		return fingerprintResolution{}, false, err
	}
	pubBytes, readErr := reader(ctx, keyPath)
	if err := ctx.Err(); err != nil {
		return fingerprintResolution{}, false, err
	}
	if readErr != nil || len(pubBytes) == 0 {
		return fingerprintResolution{}, false, nil
	}
	fp, fpErr := xformutil.ParseAuthorizedKeyFingerprint(pubBytes)
	if fpErr != nil {
		return fingerprintResolution{}, false, nil
	}
	recordDerivedFingerprint(rep, path, oldID, fp, "pubkey")
	return fingerprintResolution{fingerprint: fp, hasFingerprint: true}, true, nil
}

func tryDeriveFromEncryptedKey(
	ctx context.Context,
	oldID, keyPath, path string,
	passphraseRef legacyschema.LegacySecretRef,
	resolver func(ctx context.Context, identityID, keyPath string, passphraseRef legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error),
	rep *reportBuilder,
) (fingerprintResolution, bool, error) {
	if resolver == nil || strings.TrimSpace(keyPath) == "" {
		return fingerprintResolution{}, false, nil
	}
	if err := ctx.Err(); err != nil {
		return fingerprintResolution{}, false, err
	}
	fp, ok, resErr := resolver(ctx, oldID, keyPath, passphraseRef)
	if err := ctx.Err(); err != nil {
		return fingerprintResolution{}, false, err
	}
	if resErr != nil || !ok || !fp.IsValid() {
		return fingerprintResolution{}, false, nil
	}
	recordDerivedFingerprint(rep, path, oldID, fp, "encrypted_key")
	return fingerprintResolution{fingerprint: fp, hasFingerprint: true}, true, nil
}

func recordDerivedFingerprint(rep *reportBuilder, path, oldID string, fp inventory.KeyFingerprint, source string) {
	rep.add(SeverityInfo, IncompatFingerprintDerived, path, i18n.NewMessage(
		i18n.KeyMigrateTransformFingerprintDerived,
		i18n.BoundStr("fingerprint", fp.String()),
		i18n.BoundStr("identity", oldID),
		i18n.Str("source", source),
	))
}
