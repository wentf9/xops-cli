package legacyschema

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// DecodeLegacyConfigYAML 严格解码旧版 xops_config.yaml（仅接受旧 Schema v2：schema_version == 2）：
//   - 空输入、畸形 YAML、多文档、锚点/别名、重复键均 fail-closed 返回包装 ErrInvalidLegacyConfig 的错误；
//   - 缺失 schema_version 或 schema_version < 2 严格按旧版 Schema v1 拒载，返回包装 ErrLegacySchemaV1Unsupported 的错误；
//   - schema_version > 2 返回包装 ErrUnsupportedSchemaVersion 的错误；
//   - 任何历史明文机密字段（password/passphrase/su_pwd/totp_secret/otp_secret/answer/secret/token/bearer_token）
//     均即刻 fail-closed 拒载；
//   - 非明文未知字段记录于 LegacyConfig.UnknownFields，避免迁移阶段静默丢弃数据。
func DecodeLegacyConfigYAML(raw []byte) (LegacyConfig, error) {
	root, err := decodeSingleRootMapping(raw, ErrInvalidLegacyConfig, "root")
	if err != nil {
		return LegacyConfig{}, err
	}
	schemaVersion, err := inspectTopLevelSchemaVersion(root)
	if err != nil {
		return LegacyConfig{}, err
	}

	var cfg LegacyConfig
	var unknowns []UnknownField
	cfg.SchemaVersion = schemaVersion

	err = iterMapping(root, "root", ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		return decodeConfigTopField(&cfg, &unknowns, key, val, line)
	})
	if err != nil {
		return LegacyConfig{}, err
	}
	cfg.UnknownFields = sortUnknownFields(unknowns)
	return cfg, nil
}

// inspectTopLevelSchemaVersion 先于各业务段校验顶层 schema_version，
// 确保无 schema_version 或 schema_version < 2 的旧 Schema v1 文件（即便含明文字段）
// 稳定返回 ErrLegacySchemaV1Unsupported 而非被下游字段校验掩盖。
func inspectTopLevelSchemaVersion(root *yaml.Node) (int, error) {
	var hasVersion bool
	var version int
	err := iterMapping(root, "root", ErrInvalidLegacyConfig, func(key string, val *yaml.Node, _ int) error {
		if key != "schema_version" {
			return nil
		}
		v, decErr := decodeIntScalar(val, "root", "schema_version", ErrInvalidLegacyConfig)
		if decErr != nil {
			return decErr
		}
		version = v
		hasVersion = true
		return nil
	})
	if err != nil {
		return 0, err
	}
	if err := validateLegacySchemaVersion(hasVersion, version); err != nil {
		return 0, err
	}
	return version, nil
}

func validateLegacySchemaVersion(hasVersion bool, version int) error {
	if !hasVersion {
		return i18n.EF(ErrLegacySchemaV1Unsupported, i18n.KeyMigrateSchemaV1MissingVersion)
	}
	if version == LegacySchemaVersionV2 {
		return nil
	}
	detail := i18n.EF(ErrUnsupportedSchemaVersion, i18n.KeyMigrateSchemaUnsupportedVersionDetail, i18n.Int("version", version))
	if version < LegacySchemaVersionV2 {
		return domi18n.WrapSentinel(ErrLegacySchemaV1Unsupported, detail)
	}
	return detail
}

func decodeConfigTopField(cfg *LegacyConfig, unknowns *[]UnknownField, key string, val *yaml.Node, line int) error {
	switch key {
	case "schema_version":
		return nil
	case "credential":
		cred, err := decodeCredentialSection(val, unknowns)
		if err != nil {
			return err
		}
		cfg.Credential = cred
	case "identities":
		ids, err := decodeIdentitiesSection(val, unknowns)
		if err != nil {
			return err
		}
		cfg.Identities = ids
	case "hosts":
		hosts, err := decodeHostsSection(val, unknowns)
		if err != nil {
			return err
		}
		cfg.Hosts = hosts
	case "nodes":
		nodes, err := decodeNodesSection(val, unknowns)
		if err != nil {
			return err
		}
		cfg.Nodes = nodes
	default:
		return decodeConfigOptionalTopField(cfg, unknowns, key, val, line)
	}
	return nil
}

func decodeConfigOptionalTopField(cfg *LegacyConfig, unknowns *[]UnknownField, key string, val *yaml.Node, line int) error {
	switch key {
	case "guardrail":
		g, err := decodeGuardrailSection(val, unknowns)
		if err != nil {
			return err
		}
		cfg.Guardrail = g
	case "mcp":
		m, err := decodeMCPSection(val, unknowns)
		if err != nil {
			return err
		}
		cfg.MCP = m
	case "password_prompt_pattern":
		s, err := decodeStringScalar(val, "root", "password_prompt_pattern", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		cfg.PasswordPromptPattern = s
	case "execution":
		execCfg, err := decodeExecutionNode(val, "execution", ErrInvalidLegacyConfig, unknowns)
		if err != nil {
			return err
		}
		cfg.Execution = execCfg
	case "ssh_options":
		opts, err := decodeSSHOptionsNode(val, "ssh_options", unknowns)
		if err != nil {
			return err
		}
		cfg.SSHOptions = opts
	default:
		*unknowns = append(*unknowns, UnknownField{Section: "root", Field: key, Line: line})
	}
	return nil
}

func decodeHostsSection(val *yaml.Node, unknowns *[]UnknownField) (map[string]LegacyHost, error) {
	if isNullNode(val) {
		return nil, nil
	}
	hosts := make(map[string]LegacyHost)
	err := iterMapping(val, "hosts", ErrInvalidLegacyConfig, func(hostID string, hNode *yaml.Node, _ int) error {
		host, hErr := decodeHostItem(hostID, hNode, unknowns)
		if hErr != nil {
			return hErr
		}
		hosts[hostID] = host
		return nil
	})
	if err != nil {
		return nil, err
	}
	return hosts, nil
}

func decodeHostItem(hostID string, node *yaml.Node, unknowns *[]UnknownField) (LegacyHost, error) {
	section := "hosts." + hostID
	if isNullNode(node) {
		return LegacyHost{}, nil
	}
	var host LegacyHost
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		return applyHostField(&host, hostID, key, val, line, section, unknowns)
	})
	if err != nil {
		return LegacyHost{}, err
	}
	return host, nil
}

func applyHostField(host *LegacyHost, hostID, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "alias":
		return decodeAliasSliceField(val, section, "alias", ErrInvalidLegacyConfig, &host.Alias)
	case "address":
		return decodeStringField(val, section, "address", ErrInvalidLegacyConfig, &host.Address)
	case "port":
		if isNullNode(val) {
			return nil
		}
		port, err := decodePortScalar(val, hostID)
		if err != nil {
			return err
		}
		host.Port = port
		host.HasPort = true
		return nil
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
		return nil
	}
}

func decodeNodesSection(val *yaml.Node, unknowns *[]UnknownField) (map[string]LegacyNode, error) {
	if isNullNode(val) {
		return nil, nil
	}
	nodes := make(map[string]LegacyNode)
	err := iterMapping(val, "nodes", ErrInvalidLegacyConfig, func(nodeID string, nNode *yaml.Node, _ int) error {
		node, nErr := decodeNodeItem(nodeID, nNode, unknowns)
		if nErr != nil {
			return nErr
		}
		nodes[nodeID] = node
		return nil
	})
	if err != nil {
		return nil, err
	}
	return nodes, nil
}

func decodeNodeItem(nodeID string, node *yaml.Node, unknowns *[]UnknownField) (LegacyNode, error) {
	section := "nodes." + nodeID
	if isNullNode(node) {
		return LegacyNode{}, nil
	}
	var out LegacyNode
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(key string, val *yaml.Node, line int) error {
		return applyNodeField(&out, key, val, line, section, unknowns)
	})
	if err != nil {
		return LegacyNode{}, err
	}
	return out, nil
}

func applyNodeField(out *LegacyNode, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	if key == "su_pwd" {
		return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaPlaintextForbidden,
			i18n.Str("field", "su_pwd"), i18n.BoundStr("section", section))
	}
	switch key {
	case "alias":
		return decodeAliasSliceField(val, section, "alias", ErrInvalidLegacyConfig, &out.Alias)
	case "tags":
		return decodeStringSliceField(val, section, "tags", ErrInvalidLegacyConfig, &out.Tags)
	case "host_ref":
		return decodeStringField(val, section, "host_ref", ErrInvalidLegacyConfig, &out.HostRef)
	case "identity_ref":
		return decodeStringField(val, section, "identity_ref", ErrInvalidLegacyConfig, &out.IdentityRef)
	case "proxy_jump":
		return decodeStringField(val, section, "proxy_jump", ErrInvalidLegacyConfig, &out.ProxyJump)
	default:
		return applyNodePrivilegedAndOptField(out, key, val, line, section, unknowns)
	}
}

func applyNodePrivilegedAndOptField(out *LegacyNode, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "sudo_mode":
		s, err := decodeStringScalar(val, section, "sudo_mode", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		if s != "" && !LegacySudoMode(s).IsValid() {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", s), i18n.Str("field", "sudo_mode"), i18n.BoundStr("section", section))
		}
		out.SudoMode = LegacySudoMode(s)
	case "privilege_password_ref":
		ref, err := decodeSecretRefNode(val, section+".privilege_password_ref", unknowns)
		if err != nil {
			return err
		}
		out.PrivilegePasswordRef = ref
	case "password_prompt_pattern":
		s, err := decodeStringScalar(val, section, "password_prompt_pattern", ErrInvalidLegacyConfig)
		if err != nil {
			return err
		}
		out.PasswordPromptPattern = s
	case "execution":
		execCfg, err := decodeExecutionNode(val, section+".execution", ErrInvalidLegacyConfig, unknowns)
		if err != nil {
			return err
		}
		out.Execution = execCfg
	case "ssh_options":
		opts, err := decodeSSHOptionsNode(val, section+".ssh_options", unknowns)
		if err != nil {
			return err
		}
		out.SSHOptions = opts
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
	}
	return nil
}

func decodeSSHOptionsNode(node *yaml.Node, section string, unknowns *[]UnknownField) (*LegacySSHOptions, error) {
	if isNullNode(node) {
		return nil, nil
	}
	entries := make(map[string]LegacySSHOptionValue)
	err := iterMapping(node, section, ErrInvalidLegacyConfig, func(rawKey string, val *yaml.Node, line int) error {
		spec, ok := LookupLegacySSHOption(rawKey)
		if !ok {
			*unknowns = append(*unknowns, UnknownField{Section: section, Field: rawKey, Line: line})
			return nil
		}
		if _, dup := entries[spec.CanonicalKey]; dup {
			return i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaDuplicateSSHOption,
				i18n.BoundStr("option", rawKey), i18n.BoundStr("section", section))
		}
		values, wasList, parseErr := extractSSHOptionValues(spec, rawKey, val, section)
		if parseErr != nil {
			return parseErr
		}
		entries[spec.CanonicalKey] = LegacySSHOptionValue{
			RawKey:          rawKey,
			CanonicalKey:    spec.CanonicalKey,
			Values:          values,
			WasList:         wasList,
			SupportedInV2:   spec.SupportedInV2,
			Canonicalize:    spec.Canonicalize,
			TargetDirective: spec.TargetDirective,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &LegacySSHOptions{Entries: entries}, nil
}

func extractSSHOptionValues(spec SSHOptionSpec, rawKey string, val *yaml.Node, section string) ([]string, bool, error) {
	if isNullNode(val) {
		return nil, false, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidSSHOption,
			i18n.BoundStr("option", rawKey), i18n.BoundStr("section", section))
	}
	switch val.Kind {
	case yaml.ScalarNode:
		return []string{val.Value}, false, nil
	case yaml.SequenceNode:
		if !spec.AllowList && !spec.MultiValue {
			return nil, false, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidSSHOption,
				i18n.BoundStr("option", rawKey), i18n.BoundStr("section", section))
		}
		return extractSSHOptionSeqItems(spec, rawKey, val, section)
	default:
		return nil, false, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidSSHOption,
			i18n.BoundStr("option", rawKey), i18n.BoundStr("section", section))
	}
}

func extractSSHOptionSeqItems(spec SSHOptionSpec, rawKey string, val *yaml.Node, section string) ([]string, bool, error) {
	items := make([]string, 0, len(val.Content))
	for _, elem := range val.Content {
		if elem == nil || elem.Kind != yaml.ScalarNode || elem.ShortTag() == yamlNullTag {
			return nil, false, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidSSHOption,
				i18n.BoundStr("option", rawKey), i18n.BoundStr("section", section))
		}
		if spec.MultiValue && strings.TrimSpace(elem.Value) == "" {
			return nil, false, i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidSSHOption,
				i18n.BoundStr("option", rawKey), i18n.BoundStr("section", section))
		}
		items = append(items, elem.Value)
	}
	return items, true, nil
}
