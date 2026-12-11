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

func DecodeConfigDocumentYAML(raw []byte) (ConfigDocument, inventory.Graph, error) {
	doc, graph, err := yamlcodec.DecodeConfigDocumentYAML(raw)
	if errors.Is(err, yamlcodec.ErrUnsupportedSchemaVersion) {
		return doc, graph, domi18n.WrapSentinel(ErrUnsupportedSchemaVersion, err, yamlcodec.ErrUnsupportedSchemaVersion)
	}
	return doc, graph, err
}

func EncodeConfigDocumentYAML(doc ConfigDocument) ([]byte, error) {
	out, err := yamlcodec.EncodeConfigDocumentYAML(doc)
	if errors.Is(err, yamlcodec.ErrUnsupportedSchemaVersion) {
		return nil, domi18n.WrapSentinel(ErrUnsupportedSchemaVersion, err, yamlcodec.ErrUnsupportedSchemaVersion)
	}
	return out, err
}

func EncodeInventoryGraphDTO(g inventory.Graph) (InventoryConfigDTO, error) {
	return yamlcodec.EncodeInventoryGraphDTO(g)
}

func DecodeOptionLayerDTO(dto *OptionLayerDTO) (option.OptionLayer, error) {
	return yamlcodec.DecodeOptionLayerDTO(dto)
}

func EncodeOptionLayerDTO(layer option.OptionLayer) (*OptionLayerDTO, error) {
	return yamlcodec.EncodeOptionLayerDTO(layer)
}

func DecodeNodeOverridesDTO(entries map[string]NodeOverrideDTO) (security.NodeOverrides, error) {
	return yamlcodec.DecodeNodeOverridesDTO(entries)
}

func EncodeNodeOverridesDTO(ov security.NodeOverrides) (map[string]NodeOverrideDTO, error) {
	return yamlcodec.EncodeNodeOverridesDTO(ov)
}

func DecodeLaunchProfileDTO(dto *LaunchProfileDTO) (algebraic.Option[execution.LaunchProfile], error) {
	return yamlcodec.DecodeLaunchProfileDTO(dto)
}

func EncodeLaunchProfileDTO(opt algebraic.Option[execution.LaunchProfile]) *LaunchProfileDTO {
	return yamlcodec.EncodeLaunchProfileDTO(opt)
}

func DecodePrivilegePolicyDTO(dto *PrivilegePolicyDTO) (algebraic.Option[inventory.PrivilegePolicy], error) {
	return yamlcodec.DecodePrivilegePolicyDTO(dto)
}

func EncodePrivilegePolicyDTO(opt algebraic.Option[inventory.PrivilegePolicy]) *PrivilegePolicyDTO {
	return yamlcodec.EncodePrivilegePolicyDTO(opt)
}

func DecodeDNSConfigDTO(dto *DNSConfigDTO) (domdns.Config, error) {
	return yamlcodec.DecodeDNSConfigDTO(dto)
}

func EncodeDNSConfigDTO(cfg domdns.Config) (*DNSConfigDTO, error) {
	return yamlcodec.EncodeDNSConfigDTO(cfg)
}

func DecodeAdHocRulesDTO(dtos []AdHocRuleDTO) (inventory.AdHocRuleSet, error) {
	return yamlcodec.DecodeAdHocRulesDTO(dtos)
}

func EncodeAdHocRulesDTO(rs inventory.AdHocRuleSet) ([]AdHocRuleDTO, error) {
	return yamlcodec.EncodeAdHocRulesDTO(rs)
}
