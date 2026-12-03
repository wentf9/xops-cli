package store

import (
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
)

// 以下类型别名与转发表暴露 internal/host/store/yamlcodec 的完整 YAML vNext version: 2 编解码契约，
// 保持 store 包既有公开接口稳定且不增加跨包适配噪音。
type (
	ConfigDocument     = yamlcodec.ConfigDocument
	VaultConfigDTO     = yamlcodec.VaultConfigDTO
	VaultStoreDTO      = yamlcodec.VaultStoreDTO
	PolicyConfigDTO    = yamlcodec.PolicyConfigDTO
	DNSConfigDTO       = yamlcodec.DNSConfigDTO
	DNSRouteDTO        = yamlcodec.DNSRouteDTO
	AdHocRuleDTO       = yamlcodec.AdHocRuleDTO
	ProfileDTO         = yamlcodec.ProfileDTO
	SyncSourceDTO      = yamlcodec.SyncSourceDTO
	NodeOverrideDTO    = yamlcodec.NodeOverrideDTO
	GuardrailConfigDTO = yamlcodec.GuardrailConfigDTO
	MCPConfigDTO       = yamlcodec.MCPConfigDTO
	MCPAuthDTO         = yamlcodec.MCPAuthDTO
	InventoryConfigDTO = yamlcodec.InventoryConfigDTO
	SecretRefDTO       = yamlcodec.SecretRefDTO
	HostDTO            = yamlcodec.HostDTO
	LaunchProfileDTO   = yamlcodec.LaunchProfileDTO
	PrivilegePolicyDTO = yamlcodec.PrivilegePolicyDTO
	NodeOriginDTO      = yamlcodec.NodeOriginDTO
	NodeDTO            = yamlcodec.NodeDTO
	IdentityDTO        = yamlcodec.IdentityDTO
	AuthMethodDTO      = yamlcodec.AuthMethodDTO
	ChallengeRuleDTO   = yamlcodec.ChallengeRuleDTO
	ProxyRouteDTO      = yamlcodec.ProxyRouteDTO
	ControlPolicyDTO   = yamlcodec.ControlPolicyDTO
	AlgoPolicyDTO      = yamlcodec.AlgoPolicyDTO
	PathListDTO        = yamlcodec.PathListDTO
	KnownHostsListDTO  = yamlcodec.KnownHostsListDTO
	EnvFilterDTO       = yamlcodec.EnvFilterDTO
	EnvAssignmentDTO   = yamlcodec.EnvAssignmentDTO
	OptionLayerDTO     = yamlcodec.OptionLayerDTO
)

// DecodeConfigDocumentYAML 严格以 KnownFields(true) 解码 YAML vNext version: 2 文档并校验全部全图不变量。
func DecodeConfigDocumentYAML(raw []byte) (ConfigDocument, inventory.Graph, error) {
	doc, graph, err := yamlcodec.DecodeConfigDocumentYAML(raw)
	if errors.Is(err, yamlcodec.ErrUnsupportedSchemaVersion) {
		return doc, graph, domi18n.WrapSentinel(ErrUnsupportedSchemaVersion, err, yamlcodec.ErrUnsupportedSchemaVersion)
	}
	return doc, graph, err
}

// EncodeConfigDocumentYAML 将 version: 2 文档确定性编码为规范 2 空格缩进 YAML 字节流。
func EncodeConfigDocumentYAML(doc ConfigDocument) ([]byte, error) {
	out, err := yamlcodec.EncodeConfigDocumentYAML(doc)
	if errors.Is(err, yamlcodec.ErrUnsupportedSchemaVersion) {
		return nil, domi18n.WrapSentinel(ErrUnsupportedSchemaVersion, err, yamlcodec.ErrUnsupportedSchemaVersion)
	}
	return out, err
}

// EncodeInventoryGraphDTO 将不可变 inventory.Graph 无损编码为 YAML vNext InventoryConfigDTO。
func EncodeInventoryGraphDTO(g inventory.Graph) (InventoryConfigDTO, error) {
	return yamlcodec.EncodeInventoryGraphDTO(g)
}

// DecodeOptionLayerDTO 将 YAML vNext OptionLayerDTO 解码为不可变 option.OptionLayer（供顶层 Global 全局选项装配）。
func DecodeOptionLayerDTO(dto *OptionLayerDTO) (option.OptionLayer, error) {
	return yamlcodec.DecodeOptionLayerDTO(dto)
}

// EncodeOptionLayerDTO 将不可变 option.OptionLayer 无损编码为 YAML vNext OptionLayerDTO。
func EncodeOptionLayerDTO(layer option.OptionLayer) (*OptionLayerDTO, error) {
	return yamlcodec.EncodeOptionLayerDTO(layer)
}

// DecodeNodeOverridesDTO 将 YAML node_overrides 映射解码为不可变 security.NodeOverrides 格集合。
func DecodeNodeOverridesDTO(entries map[string]NodeOverrideDTO) (security.NodeOverrides, error) {
	return yamlcodec.DecodeNodeOverridesDTO(entries)
}

// EncodeNodeOverridesDTO 将不可变 security.NodeOverrides 无损编码为 YAML DTO 映射。
func EncodeNodeOverridesDTO(ov security.NodeOverrides) (map[string]NodeOverrideDTO, error) {
	return yamlcodec.EncodeNodeOverridesDTO(ov)
}

// DecodeLaunchProfileDTO 将 YAML LaunchProfileDTO 解码为可选不可变 execution.LaunchProfile（供顶层 execution 装配）。
func DecodeLaunchProfileDTO(dto *LaunchProfileDTO) (algebraic.Option[execution.LaunchProfile], error) {
	return yamlcodec.DecodeLaunchProfileDTO(dto)
}

// EncodeLaunchProfileDTO 将可选不可变 execution.LaunchProfile 无损编码为 YAML DTO。
func EncodeLaunchProfileDTO(opt algebraic.Option[execution.LaunchProfile]) *LaunchProfileDTO {
	return yamlcodec.EncodeLaunchProfileDTO(opt)
}

// DecodePrivilegePolicyDTO 将 YAML PrivilegePolicyDTO 解码为可选不可变 inventory.PrivilegePolicy。
func DecodePrivilegePolicyDTO(dto *PrivilegePolicyDTO) (algebraic.Option[inventory.PrivilegePolicy], error) {
	return yamlcodec.DecodePrivilegePolicyDTO(dto)
}

// EncodePrivilegePolicyDTO 将可选不可变 inventory.PrivilegePolicy 无损编码为 YAML DTO。
func EncodePrivilegePolicyDTO(opt algebraic.Option[inventory.PrivilegePolicy]) *PrivilegePolicyDTO {
	return yamlcodec.EncodePrivilegePolicyDTO(opt)
}

// DecodeDNSConfigDTO 将可选 YAML DNSConfigDTO 解码为不可变 core/domain/dns.Config。
func DecodeDNSConfigDTO(dto *DNSConfigDTO) (domdns.Config, error) {
	return yamlcodec.DecodeDNSConfigDTO(dto)
}

// EncodeDNSConfigDTO 将不可变 core/domain/dns.Config 无损编码为 YAML DNSConfigDTO。
func EncodeDNSConfigDTO(cfg domdns.Config) (*DNSConfigDTO, error) {
	return yamlcodec.EncodeDNSConfigDTO(cfg)
}

// DecodeAdHocRulesDTO 将顶层 YAML adhoc_rules 列表按声明顺序解码为不可变 inventory.AdHocRuleSet。
func DecodeAdHocRulesDTO(dtos []AdHocRuleDTO) (inventory.AdHocRuleSet, error) {
	return yamlcodec.DecodeAdHocRulesDTO(dtos)
}

// EncodeAdHocRulesDTO 将不可变 inventory.AdHocRuleSet 无损编码为 YAML AdHocRuleDTO 列表。
func EncodeAdHocRulesDTO(rs inventory.AdHocRuleSet) ([]AdHocRuleDTO, error) {
	return yamlcodec.EncodeAdHocRulesDTO(rs)
}
