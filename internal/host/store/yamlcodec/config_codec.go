package yamlcodec

import (
	"bytes"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec/internal/ymlval"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// ConfigDocument、InventoryConfigDTO 与 SecretRefDTO 定义 XOps v2 YAML vNext（version: 2）
// 顶层持久化文档外壳与跨段共享的凭据引用模型（ADR-006 / RFC §4.2）；零 v1 迁移与兼容字段。
type (
	//xops:dto
	ConfigDocument struct {
		Version    int                `yaml:"version"`
		Revision   uint64             `yaml:"revision,omitempty"`
		Vault      *VaultConfigDTO    `yaml:"vault,omitempty"`
		Policy     *PolicyConfigDTO   `yaml:"policy,omitempty"`
		DNS        *DNSConfigDTO      `yaml:"dns,omitempty"`         // 顶层统一 DNS 解析配置（自定义服务器/分流路由/搜索域）
		AdHocRules []AdHocRuleDTO     `yaml:"adhoc_rules,omitempty"` // 顶层只读 AdHoc 匹配规则（仅 CLI 末跳生效，MCP 物理禁用）
		Options    *OptionLayerDTO    `yaml:"options,omitempty"`     // 顶层全局 Global OpenSSH 选项层（52 项，4 槽策略折叠 Global 槽位）
		Execution  *LaunchProfileDTO  `yaml:"execution,omitempty"`   // 顶层全局默认执行配置（7 级继承链 Global 槽位）
		MCP        *MCPConfigDTO      `yaml:"mcp,omitempty"`         // 持久化 MCP Server 运行与 Bearer 鉴权配置
		Inventory  InventoryConfigDTO `yaml:"inventory"`
	}
	//xops:dto
	InventoryConfigDTO struct {
		DefaultIdentity string                 `yaml:"default_identity,omitempty"`
		KnownStores     []string               `yaml:"known_stores,omitempty"`
		Profiles        map[string]ProfileDTO  `yaml:"profiles,omitempty"`
		Hosts           map[string]HostDTO     `yaml:"hosts,omitempty"`
		Identities      map[string]IdentityDTO `yaml:"identities,omitempty"`
		Nodes           map[string]NodeDTO     `yaml:"nodes,omitempty"`
	}
	//xops:dto
	SecretRefDTO struct {
		Store string `yaml:"store"`
		Item  string `yaml:"item"`
	}
)

// DecodeConfigDocumentYAML 严格以 KnownFields(true) 解码 YAML vNext version: 2 文档并校验全部全图不变量。
// 任何非 version: 2（含 v1）、未知字段、多文档尾随数据或图不变量违例均严格失败关闭并返回包装 ports.ErrCorruptData 的错误。
func DecodeConfigDocumentYAML(raw []byte) (doc ConfigDocument, graph inventory.Graph, err error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return doc, graph, i18n.EF(ports.ErrCorruptData, i18n.KeyHostYAMLEmptyConfig)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err = dec.Decode(&doc); err != nil {
		return ConfigDocument{}, graph, i18n.WrapS(ports.ErrCorruptData, err, i18n.KeyHostYAMLDecodeFailed)
	}
	if err = ymlval.RejectTrailingYAMLDocs(dec); err != nil {
		return ConfigDocument{}, graph, err
	}
	if doc.Version != SchemaVersionV2 {
		return ConfigDocument{}, graph, domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrUnsupportedSchemaVersion, i18n.KeyHostYAMLInvalidVersion, i18n.Int("version", doc.Version)))
	}
	if err = validateTopSections(doc.Vault, doc.Policy, doc.DNS, doc.AdHocRules, doc.Options, doc.Execution, doc.MCP); err != nil {
		return ConfigDocument{}, graph, domi18n.WrapSentinel(ports.ErrCorruptData, err)
	}
	if graph, err = decodeInventoryGraph(doc.Inventory, doc.Vault); err != nil {
		return ConfigDocument{}, ymlval.ZeroVal[inventory.Graph](), domi18n.WrapSentinel(ports.ErrCorruptData, err)
	}
	return doc, graph, nil
}

// EncodeConfigDocumentYAML 将 version: 2 文档确定性编码为规范 2 空格缩进 YAML 字节流。
func EncodeConfigDocumentYAML(doc ConfigDocument) ([]byte, error) {
	if doc.Version != SchemaVersionV2 {
		return nil, i18n.EF(ErrUnsupportedSchemaVersion, i18n.KeyHostYAMLInvalidVersion, i18n.Int("version", doc.Version))
	}
	if err := validateTopSections(doc.Vault, doc.Policy, doc.DNS, doc.AdHocRules, doc.Options, doc.Execution, doc.MCP); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	encErr := enc.Encode(&doc)
	closeErr := enc.Close()
	if err := errors.Join(encErr, closeErr); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeInventoryGraphDTO 将不可变 inventory.Graph 无损编码为 YAML vNext InventoryConfigDTO
// （完整保留 DefaultIdentity、Profiles、KnownStores 以及 Host/Identity/Node 的 SyncSource 与可选 IdentityRef）。
func EncodeInventoryGraphDTO(g inventory.Graph) (InventoryConfigDTO, error) {
	if !g.IsValid() {
		return InventoryConfigDTO{}, inventory.ErrInvalidGraph
	}
	dto := InventoryConfigDTO{
		DefaultIdentity: ymlval.OptStr(g.DefaultIdentity()),
		KnownStores:     g.KnownStores(),
	}
	var err error
	if dto.Profiles, err = ymlval.EncodeMapValues(g.Profiles(), func(p inventory.Profile) string { return p.ID().String() }, encodeProfileDTO); err != nil {
		return InventoryConfigDTO{}, err
	}
	if hosts := g.Hosts(); len(hosts) > 0 {
		dto.Hosts = make(map[string]HostDTO, len(hosts))
		for _, h := range hosts {
			dto.Hosts[h.ID().String()] = encodeHostDTO(h)
		}
	}
	if dto.Identities, err = ymlval.EncodeMapValues(g.Identities(), func(id inventory.Identity) string { return id.ID().String() }, encodeIdentityDTO); err != nil {
		return InventoryConfigDTO{}, err
	}
	if dto.Nodes, err = ymlval.EncodeMapValues(g.Nodes(), func(n inventory.Node) string { return n.ID().String() }, encodeNodeDTO); err != nil {
		return InventoryConfigDTO{}, err
	}
	return dto, nil
}

func validateTopSections(
	v *VaultConfigDTO,
	p *PolicyConfigDTO,
	d *DNSConfigDTO,
	adHoc []AdHocRuleDTO,
	opts *OptionLayerDTO,
	exec *LaunchProfileDTO,
	mcp *MCPConfigDTO,
) error {
	var dnsErr, adHocErr, optErr, execErr error
	if d != nil {
		_, dnsErr = DecodeDNSConfigDTO(d)
	}
	if len(adHoc) > 0 {
		_, adHocErr = DecodeAdHocRulesDTO(adHoc)
	}
	if opts != nil {
		_, optErr = DecodeOptionLayerDTO(opts)
	}
	if exec != nil {
		_, execErr = DecodeLaunchProfileDTO(exec)
	}
	return errors.Join(validateVaultConfigDTO(v), validatePolicyConfigDTO(p), dnsErr, adHocErr, optErr, execErr, validateMCPConfigDTO(mcp))
}

func encodeSecretRefDTO(ref secret.Ref) *SecretRefDTO {
	return &SecretRefDTO{Store: ref.Store(), Item: ref.Item()}
}

func decodeSecretRefDTO(dto *SecretRefDTO) (secret.Ref, error) {
	if dto == nil {
		return ymlval.ZeroVal[secret.Ref](), secret.ErrInvalidRef
	}
	return secret.NewRef(dto.Store, dto.Item)
}

func decodeOptionalSecretRefDTO(dto *SecretRefDTO) (algebraic.Option[secret.Ref], error) {
	if dto == nil {
		return algebraic.None[secret.Ref](), nil
	}
	ref, err := decodeSecretRefDTO(dto)
	if err != nil {
		return algebraic.None[secret.Ref](), err
	}
	return algebraic.Some(ref), nil
}
