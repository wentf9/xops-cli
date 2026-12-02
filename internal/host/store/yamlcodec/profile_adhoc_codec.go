package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec/internal/ymlval"
)

// AdHocRuleDTO、ProfileDTO 与 SyncSourceDTO 定义 ADR-021 Schema v2 新增的顶层只读临时主机规则、
// 资产图复用模板（禁止嵌套继承）以及实体声明式同步来源元数据的强判别式 DTO。
type (
	//xops:dto
	// AdHocRuleDTO 描述单条顶层只读 adhoc_rules 匹配规则（严禁 allow_mcp 字段，MCP 沙箱物理恒禁用）。
	AdHocRuleDTO struct {
		Name    string   `yaml:"name"`
		CIDRs   []string `yaml:"cidrs,omitempty"`
		Domains []string `yaml:"domains,omitempty"`
		Profile string   `yaml:"profile"`
	}
	//xops:dto
	// ProfileDTO 描述 inventory.profiles 中的命名复用模板（结构上不含 profiles 字段，物理无环）。
	ProfileDTO struct {
		Identity             string              `yaml:"identity,omitempty"`
		Proxy                *ProxyRouteDTO      `yaml:"proxy,omitempty"`
		Execution            *LaunchProfileDTO   `yaml:"execution,omitempty"`
		Options              *OptionLayerDTO     `yaml:"options,omitempty"`
		Privilege            *PrivilegePolicyDTO `yaml:"privilege,omitempty"`
		PrivilegePasswordRef *SecretRefDTO       `yaml:"privilege_password_ref,omitempty"`
		Tags                 []string            `yaml:"tags,omitempty"`
		Description          string              `yaml:"description,omitempty"`
	}
	//xops:dto
	// SyncSourceDTO 描述挂载于 Host/Identity/Node 上的纯元数据声明式同步来源（运行期零触盘）。
	SyncSourceDTO struct {
		Format     string `yaml:"format"`
		SourceKey  string `yaml:"source_key"`
		ExternalID string `yaml:"external_id"`
		OriginFile string `yaml:"origin_file,omitempty"`
	}
)

// DecodeAdHocRulesDTO 校验并将顶层 YAML adhoc_rules 列表按声明顺序解码为不可变 inventory.AdHocRuleSet；
// 空切片返回合法的 inventory.EmptyAdHocRuleSet()。
func DecodeAdHocRulesDTO(dtos []AdHocRuleDTO) (inventory.AdHocRuleSet, error) {
	if len(dtos) == 0 {
		return inventory.EmptyAdHocRuleSet(), nil
	}
	rules := make([]inventory.AdHocRule, 0, len(dtos))
	for i, dto := range dtos {
		rule, err := decodeSingleAdHocRuleDTO(dto)
		if err != nil {
			return ymlval.ZeroVal[inventory.AdHocRuleSet](), ymlval.WrapSectionIndexError("adhoc_rules", i, err)
		}
		rules = append(rules, rule)
	}
	rs, err := inventory.NewAdHocRuleSet(rules)
	if err != nil {
		return ymlval.ZeroVal[inventory.AdHocRuleSet](), ymlval.WrapSectionError("adhoc_rules", err)
	}
	return rs, nil
}

func decodeSingleAdHocRuleDTO(dto AdHocRuleDTO) (z inventory.AdHocRule, err error) {
	cidrs, err := ymlval.MapSliceErr(dto.CIDRs, netaddr.ParseIPPrefix)
	if err != nil {
		return z, err
	}
	profID, err := inventory.ParseProfileID(dto.Profile)
	if err != nil {
		return z, err
	}
	return inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name:    dto.Name,
		CIDRs:   cidrs,
		Domains: dto.Domains,
		Profile: profID,
	})
}

// EncodeAdHocRulesDTO 将不可变 inventory.AdHocRuleSet 无损编码为 YAML AdHocRuleDTO 列表（空规则集返回 nil）。
func EncodeAdHocRulesDTO(rs inventory.AdHocRuleSet) ([]AdHocRuleDTO, error) {
	if !rs.IsValid() {
		return nil, inventory.ErrInvalidAdHocRule
	}
	rules := rs.Rules()
	if len(rules) == 0 {
		return nil, nil
	}
	out := make([]AdHocRuleDTO, len(rules))
	for i, r := range rules {
		out[i] = AdHocRuleDTO{
			Name:    r.Name(),
			CIDRs:   ymlval.ToStrings(r.CIDRs()),
			Domains: r.Domains(),
			Profile: r.Profile().String(),
		}
	}
	return out, nil
}

func encodeProfileDTO(p inventory.Profile) (ProfileDTO, error) {
	proxyDTO, err := encodeProxyRouteDTO(p.Proxy())
	if err != nil {
		return ProfileDTO{}, err
	}
	optDTO, err := EncodeOptionLayerDTO(p.Options())
	if err != nil {
		return ProfileDTO{}, err
	}
	dto := ProfileDTO{
		Identity:    ymlval.OptStr(p.IdentityRef()),
		Proxy:       proxyDTO,
		Execution:   EncodeLaunchProfileDTO(p.Execution()),
		Options:     optDTO,
		Privilege:   EncodePrivilegePolicyDTO(p.Privilege()),
		Tags:        ymlval.ToStrings(p.Tags()),
		Description: p.Description(),
	}
	if ref, ok := p.PrivilegePasswordRef().Get(); ok {
		dto.PrivilegePasswordRef = encodeSecretRefDTO(ref)
	}
	return dto, nil
}

func decodeProfileDTO(rawID string, dto ProfileDTO) (z inventory.Profile, err error) {
	pid, err := inventory.ParseProfileID(rawID)
	if err != nil {
		return z, err
	}
	iidOpt, err := ymlval.ParseOptional(dto.Identity, inventory.ParseIdentityID)
	if err != nil {
		return z, err
	}
	proxy, err := decodeProxyRouteDTO(dto.Proxy)
	if err != nil {
		return z, err
	}
	execOpt, err := DecodeLaunchProfileDTO(dto.Execution)
	if err != nil {
		return z, err
	}
	opts, err := DecodeOptionLayerDTO(dto.Options)
	if err != nil {
		return z, err
	}
	privPolOpt, err := DecodePrivilegePolicyDTO(dto.Privilege)
	if err != nil {
		return z, err
	}
	privRefOpt, err := decodeOptionalSecretRefDTO(dto.PrivilegePasswordRef)
	if err != nil {
		return z, err
	}
	tags, err := ymlval.MapSliceErr(dto.Tags, inventory.ParseTag)
	if err != nil {
		return z, err
	}
	return inventory.NewProfile(inventory.ProfileSpec{
		ID:                   pid,
		IdentityRef:          iidOpt,
		Proxy:                proxy,
		Options:              opts,
		Execution:            execOpt,
		Privilege:            privPolOpt,
		PrivilegePasswordRef: privRefOpt,
		Tags:                 tags,
		Description:          dto.Description,
	})
}

func encodeOptionalSyncSourceDTO(opt algebraic.Option[inventory.SyncSource]) *SyncSourceDTO {
	ss, ok := opt.Get()
	if !ok || !ss.IsValid() {
		return nil
	}
	return &SyncSourceDTO{
		Format:     ss.Format(),
		SourceKey:  ss.SourceKey(),
		ExternalID: ss.ExternalID(),
		OriginFile: ss.OriginFile(),
	}
}

func decodeOptionalSyncSourceDTO(dto *SyncSourceDTO) (algebraic.Option[inventory.SyncSource], error) {
	if dto == nil {
		return algebraic.None[inventory.SyncSource](), nil
	}
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format:     dto.Format,
		SourceKey:  dto.SourceKey,
		ExternalID: dto.ExternalID,
		OriginFile: dto.OriginFile,
	})
	if err != nil {
		return algebraic.None[inventory.SyncSource](), ymlval.WrapSectionError("sync_source", err)
	}
	return algebraic.Some(ss), nil
}
