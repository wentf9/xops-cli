package legacyschema

import (
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

func decodeCredentialSection(val *yaml.Node, unknowns *[]UnknownField) (LegacyCredentialConfig, error) {
	if isNullNode(val) {
		return LegacyCredentialConfig{}, nil
	}
	var cfg LegacyCredentialConfig
	err := iterMapping(val, "credential", ErrInvalidLegacyConfig, func(key string, v *yaml.Node, line int) error {
		return applyCredentialField(&cfg, key, v, line, unknowns)
	})
	if err != nil {
		return LegacyCredentialConfig{}, err
	}
	return cfg, nil
}

func applyCredentialField(cfg *LegacyCredentialConfig, key string, v *yaml.Node, line int, unknowns *[]UnknownField) error {
	switch key {
	case "default_store":
		return decodeStringField(v, "credential", "default_store", ErrInvalidLegacyConfig, &cfg.DefaultStore)
	case "remember_prompted":
		s, err := decodeStringScalar(v, "credential", "remember_prompted", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		switch s {
		case "", "ask", "always", "never":
			cfg.RememberPrompted = s
			return nil
		default:
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", s), i18n.Str("field", "remember_prompted"), i18n.Str("section", "credential"))
		}
	case "stores":
		stores, err := decodeStoresMap(v, unknowns)
		if err != nil {
			return err
		}
		cfg.Stores = stores
		return nil
	default:
		*unknowns = append(*unknowns, UnknownField{Section: "credential", Field: key, Line: line})
		return nil
	}
}

func decodeStoresMap(val *yaml.Node, unknowns *[]UnknownField) (map[string]LegacyStoreConfig, error) {
	if isNullNode(val) {
		return nil, nil
	}
	stores := make(map[string]LegacyStoreConfig)
	err := iterMapping(val, "credential.stores", ErrInvalidLegacyConfig, func(storeID string, sNode *yaml.Node, _ int) error {
		sc, sErr := decodeStoreConfig(storeID, sNode, unknowns)
		if sErr != nil {
			return sErr
		}
		stores[storeID] = sc
		return nil
	})
	if err != nil {
		return nil, err
	}
	return stores, nil
}

func decodeStoreConfig(storeID string, node *yaml.Node, unknowns *[]UnknownField) (LegacyStoreConfig, error) {
	section := "credential.stores." + storeID
	var sc LegacyStoreConfig
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		return applyStoreField(&sc, key, val, line, section, unknowns)
	})
	if err != nil {
		return LegacyStoreConfig{}, err
	}
	if !sc.Type.IsValid() {
		return LegacyStoreConfig{}, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", string(sc.Type)), i18n.Str("field", "type"), i18n.BoundStr("section", section))
	}
	if sc.Type == StoreTypeEncryptedFile {
		if d, ok := sc.Timeout.Get(); ok && !d.IsPositive() {
			return LegacyStoreConfig{}, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidDuration,
				i18n.BoundStr("value", d.String()), i18n.Str("field", "timeout"), i18n.BoundStr("section", section))
		}
	}
	return sc, nil
}

func storeStringFieldPtr(sc *LegacyStoreConfig, key string) *string {
	switch key {
	case "path":
		return &sc.Path
	case "key_file":
		return &sc.KeyFile
	case "prefix":
		return &sc.Prefix
	case "command":
		return &sc.Command
	default:
		return nil
	}
}

func applyStoreField(sc *LegacyStoreConfig, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	if dst := storeStringFieldPtr(sc, key); dst != nil {
		return decodeStringField(val, section, key, ErrInvalidLegacyConfig, dst)
	}
	switch key {
	case "type":
		s, err := decodeStringScalar(val, section, "type", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		sc.Type = LegacyStoreType(s)
		return nil
	case "unlock":
		s, err := decodeStringScalar(val, section, "unlock", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		if s != "" && !LegacyUnlockMode(s).IsValid() {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", s), i18n.Str("field", "unlock"), i18n.BoundStr("section", section))
		}
		sc.Unlock = LegacyUnlockMode(s)
		return nil
	case "args":
		return decodeStringSliceField(val, section, "args", ErrInvalidLegacyConfig, &sc.Args)
	default:
		return applyStoreTimingAndFlags(sc, key, val, line, section, unknowns)
	}
}

func applyStoreTimingAndFlags(sc *LegacyStoreConfig, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "timeout":
		return decodeDurationField(val, section, "timeout", ErrInvalidLegacyConfig, false, &sc.Timeout)
	case "cache_ttl":
		return decodeDurationField(val, section, "cache_ttl", ErrInvalidLegacyConfig, false, &sc.CacheTTL)
	case "unlock_idle_ttl":
		return decodeDurationField(val, section, "unlock_idle_ttl", ErrInvalidLegacyConfig, true, &sc.UnlockIdleTTL)
	case "prompt_timeout":
		return decodeDurationField(val, section, "prompt_timeout", ErrInvalidLegacyConfig, true, &sc.PromptTimeout)
	case "unlock_timeout":
		return decodeDurationField(val, section, "unlock_timeout", ErrInvalidLegacyConfig, true, &sc.UnlockTimeout)
	case "read_only":
		return decodeBoolField(val, section, "read_only", ErrInvalidLegacyConfig, &sc.ReadOnly)
	case "non_interactive":
		return decodeBoolField(val, section, "non_interactive", ErrInvalidLegacyConfig, &sc.NonInteractive)
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
		return nil
	}
}

func decodeSecretRefNode(node *yaml.Node, section string, unknowns *[]UnknownField) (*LegacySecretRef, error) {
	if isNullNode(node) {
		return nil, nil
	}
	var ref LegacySecretRef
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		switch key {
		case "store_id":
			return decodeStringField(val, section, "store_id", ErrInvalidLegacyConfig, &ref.StoreID)
		case "item_id":
			return decodeStringField(val, section, "item_id", ErrInvalidLegacyConfig, &ref.ItemID)
		default:
			*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
			return nil
		}
	})
	if err != nil {
		return nil, err
	}
	if (ref.StoreID == "") != (ref.ItemID == "") {
		return nil, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "secret_ref"), i18n.BoundStr("section", section))
	}
	return &ref, nil
}
