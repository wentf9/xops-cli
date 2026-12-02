package yamlcodec

import (
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec/internal/ymlval"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// HostDTO、LaunchProfileDTO、PrivilegePolicyDTO、NodeOriginDTO 与 NodeDTO
// 定义 YAML vNext 资产图实体（主机、执行环境、持久化提权策略、节点来源与节点）的强判别式 DTO。
type (
	//xops:dto
	HostDTO struct {
		Address     string         `yaml:"address"`
		Port        *uint16        `yaml:"port,omitempty"`
		Aliases     []string       `yaml:"aliases,omitempty"`
		Description string         `yaml:"description,omitempty"`
		Tags        []string       `yaml:"tags,omitempty"`
		SyncSource  *SyncSourceDTO `yaml:"sync_source,omitempty"`
	}
	//xops:dto
	LaunchProfileDTO struct {
		LaunchDialect string `yaml:"launch_dialect,omitempty"`
		Interpreter   string `yaml:"interpreter"`
		Login         string `yaml:"login"`
	}
	//xops:dto
	PrivilegePolicyDTO struct {
		Method         string `yaml:"method"`
		NonInteractive bool   `yaml:"non_interactive,omitempty"`
		PromptPattern  string `yaml:"prompt_pattern,omitempty"`
	}
	//xops:dto
	// NodeOriginDTO 收敛为 ADR-021 二态来源（managed / ad_hoc），彻底剔除 OpenSSH 废弃变体与字段。
	NodeOriginDTO struct {
		Kind       string `yaml:"kind"`
		ParentNode string `yaml:"parent_node,omitempty"`
	}
	//xops:dto
	NodeDTO struct {
		Host                 string              `yaml:"host"`
		Identity             string              `yaml:"identity,omitempty"`
		Profiles             []string            `yaml:"profiles,omitempty"`
		Aliases              []string            `yaml:"aliases,omitempty"`
		Tags                 []string            `yaml:"tags,omitempty"`
		Proxy                *ProxyRouteDTO      `yaml:"proxy,omitempty"`
		Execution            *LaunchProfileDTO   `yaml:"execution,omitempty"`
		Options              *OptionLayerDTO     `yaml:"options,omitempty"`
		Privilege            *PrivilegePolicyDTO `yaml:"privilege,omitempty"`
		PrivilegePasswordRef *SecretRefDTO       `yaml:"privilege_password_ref,omitempty"`
		Origin               *NodeOriginDTO      `yaml:"origin,omitempty"`
		SyncSource           *SyncSourceDTO      `yaml:"sync_source,omitempty"`
		Description          string              `yaml:"description,omitempty"`
	}
)

func decodeInventoryGraph(dto InventoryConfigDTO, vault *VaultConfigDTO) (z inventory.Graph, err error) {
	defaultIdent, err := ymlval.ParseOptional(dto.DefaultIdentity, inventory.ParseIdentityID)
	if err != nil {
		return z, ymlval.WrapSectionError("inventory.default_identity", err)
	}
	profiles, err := ymlval.DecodeSortedMap("profiles", dto.Profiles, decodeProfileDTO)
	if err != nil {
		return z, err
	}
	hosts, err := ymlval.DecodeSortedMap("hosts", dto.Hosts, decodeHostDTO)
	if err != nil {
		return z, err
	}
	idents, err := ymlval.DecodeSortedMap("identities", dto.Identities, decodeIdentityDTO)
	if err != nil {
		return z, err
	}
	nodes, err := ymlval.DecodeSortedMap("nodes", dto.Nodes, decodeNodeDTO)
	if err != nil {
		return z, err
	}
	knownStores := mergeKnownStores(dto.KnownStores, vault)
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           hosts,
		Identities:      idents,
		Profiles:        profiles,
		DefaultIdentity: defaultIdent,
		Nodes:           nodes,
		KnownStores:     knownStores,
	})
}

// mergeKnownStores 将 inventory.known_stores 与 vault.stores 键取去重有序并集，
// 防止 CommitCAS 落盘 inventory.known_stores 后用户再于 vault.stores 新增存储名时触发 ErrUnknownSecretStore。
func mergeKnownStores(declared []string, vault *VaultConfigDTO) []string {
	if vault == nil || len(vault.Stores) == 0 {
		return slices.Clone(declared)
	}
	out := make([]string, 0, len(declared)+len(vault.Stores))
	out = append(out, declared...)
	for k := range maps.Keys(vault.Stores) {
		out = append(out, k)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func encodeHostDTO(h inventory.Host) HostDTO {
	ep := h.Endpoint()
	return HostDTO{
		Address:     ep.Host().String(),
		Port:        ymlval.PtrOf(ep.Port()),
		Aliases:     ymlval.ToStrings(h.Aliases()),
		Description: h.Description(),
		Tags:        ymlval.ToStrings(h.Tags()),
		SyncSource:  encodeOptionalSyncSourceDTO(h.SyncSource()),
	}
}

func decodeHostDTO(rawID string, dto HostDTO) (z inventory.Host, err error) {
	hid, err := inventory.ParseHostID(rawID)
	if err != nil {
		return z, err
	}
	ch, err := netaddr.ParseCanonicalHost(dto.Address)
	if err != nil {
		return z, err
	}
	port := netaddr.DefaultSSHPort
	if dto.Port != nil {
		if *dto.Port == 0 {
			return z, i18n.EF(inventory.ErrInvalidHost, i18n.KeyHostValueMustBeNonZero, i18n.Str("field", "host.port"))
		}
		port = *dto.Port
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		return z, err
	}
	aliases, err := ymlval.MapSliceErr(dto.Aliases, inventory.ParseAlias)
	if err != nil {
		return z, err
	}
	tags, err := ymlval.MapSliceErr(dto.Tags, inventory.ParseTag)
	if err != nil {
		return z, err
	}
	syncSrc, err := decodeOptionalSyncSourceDTO(dto.SyncSource)
	if err != nil {
		return z, err
	}
	return inventory.NewHost(inventory.HostSpec{
		ID:          hid,
		Endpoint:    ep,
		Aliases:     aliases,
		Description: dto.Description,
		Tags:        tags,
		SyncSource:  syncSrc,
	})
}

func encodeNodeDTO(n inventory.Node) (NodeDTO, error) {
	proxyDTO, err := encodeProxyRouteDTO(n.Proxy())
	if err != nil {
		return NodeDTO{}, err
	}
	optDTO, err := EncodeOptionLayerDTO(n.Options())
	if err != nil {
		return NodeDTO{}, err
	}
	originDTO, err := encodeNodeOriginDTO(n.Origin())
	if err != nil {
		return NodeDTO{}, err
	}
	dto := NodeDTO{
		Host:        n.HostRef().String(),
		Identity:    ymlval.OptStr(n.IdentityRef()),
		Profiles:    ymlval.ToStrings(n.Profiles()),
		Aliases:     ymlval.ToStrings(n.Aliases()),
		Tags:        ymlval.ToStrings(n.Tags()),
		Proxy:       proxyDTO,
		Execution:   EncodeLaunchProfileDTO(n.Execution()),
		Options:     optDTO,
		Privilege:   EncodePrivilegePolicyDTO(n.Privilege()),
		Origin:      originDTO,
		SyncSource:  encodeOptionalSyncSourceDTO(n.SyncSource()),
		Description: n.Description(),
	}
	if ref, ok := n.PrivilegePasswordRef().Get(); ok {
		dto.PrivilegePasswordRef = encodeSecretRefDTO(ref)
	}
	return dto, nil
}

func decodeNodeDTO(rawID string, dto NodeDTO) (z inventory.Node, err error) {
	nid, err := inventory.ParseNodeID(rawID)
	if err != nil {
		return z, err
	}
	hid, err := inventory.ParseHostID(dto.Host)
	if err != nil {
		return z, err
	}
	iidOpt, err := ymlval.ParseOptional(dto.Identity, inventory.ParseIdentityID)
	if err != nil {
		return z, err
	}
	profiles, err := ymlval.MapSliceErr(dto.Profiles, inventory.ParseProfileID)
	if err != nil {
		return z, err
	}
	aliases, err := ymlval.MapSliceErr(dto.Aliases, inventory.ParseAlias)
	if err != nil {
		return z, err
	}
	tags, err := ymlval.MapSliceErr(dto.Tags, inventory.ParseTag)
	if err != nil {
		return z, err
	}
	return buildDecodedNode(nid, hid, iidOpt, profiles, aliases, tags, dto)
}

func buildDecodedNode(
	nid inventory.NodeID,
	hid inventory.HostID,
	iidOpt algebraic.Option[inventory.IdentityID],
	profiles []inventory.ProfileID,
	aliases []inventory.Alias,
	tags []inventory.Tag,
	dto NodeDTO,
) (z inventory.Node, err error) {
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
	privOpt, err := decodeOptionalSecretRefDTO(dto.PrivilegePasswordRef)
	if err != nil {
		return z, err
	}
	origin, err := decodeNodeOriginDTO(dto.Origin)
	if err != nil {
		return z, err
	}
	syncSrc, err := decodeOptionalSyncSourceDTO(dto.SyncSource)
	if err != nil {
		return z, err
	}
	return inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: iidOpt, Profiles: profiles, Aliases: aliases, Tags: tags,
		Proxy: proxy, Execution: execOpt, Options: opts, Privilege: privPolOpt, PrivilegePasswordRef: privOpt,
		Origin: origin, SyncSource: syncSrc, Description: dto.Description,
	})
}

// EncodeLaunchProfileDTO 将可选不可变 execution.LaunchProfile 无损编码为 YAML DTO（None 返回 nil）。
func EncodeLaunchProfileDTO(opt algebraic.Option[execution.LaunchProfile]) *LaunchProfileDTO {
	lp, ok := opt.Get()
	if !ok {
		return nil
	}
	return &LaunchProfileDTO{
		LaunchDialect: ymlval.OptStr(lp.DialectOption()),
		Interpreter:   lp.Interpreter().String(),
		Login:         lp.LoginMode().String(),
	}
}

// DecodeLaunchProfileDTO 严格解码并校验 YAML LaunchProfileDTO（支持 posix/fish/csh/tcsh/powershell/pwsh/cmd/raw）。
func DecodeLaunchProfileDTO(dto *LaunchProfileDTO) (algebraic.Option[execution.LaunchProfile], error) {
	if dto == nil {
		return algebraic.None[execution.LaunchProfile](), nil
	}
	dialectOpt, err := ymlval.ParseOptional(dto.LaunchDialect, execution.ParseLaunchDialect)
	if err != nil {
		return algebraic.None[execution.LaunchProfile](), err
	}
	interp, err := execution.ParseInterpreter(dto.Interpreter)
	if err != nil {
		return algebraic.None[execution.LaunchProfile](), err
	}
	login, err := execution.ParseLoginMode(dto.Login)
	if err != nil {
		return algebraic.None[execution.LaunchProfile](), err
	}
	lp, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: dialectOpt, Interpreter: interp, Login: login})
	if err != nil {
		return algebraic.None[execution.LaunchProfile](), err
	}
	return algebraic.Some(lp), nil
}

// EncodePrivilegePolicyDTO 将可选不可变 inventory.PrivilegePolicy 无损编码为 YAML DTO（None 返回 nil）。
func EncodePrivilegePolicyDTO(opt algebraic.Option[inventory.PrivilegePolicy]) *PrivilegePolicyDTO {
	p, ok := opt.Get()
	if !ok {
		return nil
	}
	return &PrivilegePolicyDTO{
		Method:         p.Method().String(),
		NonInteractive: p.NonInteractive(),
		PromptPattern:  p.PromptPattern().OrElse(""),
	}
}

// DecodePrivilegePolicyDTO 严格解码并透传 inventory.NewPrivilegePolicy 校验持久化提权策略
// （仅 su/doas 允许配置 prompt_pattern，sudo/none/auto 配置 prompt_pattern 严格失败关闭）。
func DecodePrivilegePolicyDTO(dto *PrivilegePolicyDTO) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if dto == nil {
		return algebraic.None[inventory.PrivilegePolicy](), nil
	}
	method, err := inventory.ParsePrivilegePolicyKind(dto.Method)
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), err
	}
	var promptOpt algebraic.Option[string]
	if dto.PromptPattern != "" {
		promptOpt = algebraic.Some(dto.PromptPattern)
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         method,
		NonInteractive: dto.NonInteractive,
		PromptPattern:  promptOpt,
	})
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), err
	}
	return algebraic.Some(pol), nil
}

func encodeNodeOriginDTO(origin inventory.NodeOrigin) (*NodeOriginDTO, error) {
	if origin == nil || !origin.IsValid() {
		return nil, inventory.ErrInvalidNodeOrigin
	}
	switch v := origin.(type) {
	case *inventory.OriginManaged:
		return nil, nil
	case *inventory.OriginAdHoc:
		dto := &NodeOriginDTO{Kind: v.Kind().String()}
		if pid, ok := v.ParentNode().Get(); ok {
			dto.ParentNode = pid.String()
		}
		return dto, nil
	default:
		return nil, inventory.ErrInvalidNodeOrigin
	}
}

func decodeNodeOriginDTO(dto *NodeOriginDTO) (inventory.NodeOrigin, error) {
	if dto == nil {
		return inventory.NewOriginManaged(), nil
	}
	kind, err := option.ParseOriginKind(dto.Kind)
	if err != nil {
		return nil, domi18n.WrapSentinel(inventory.ErrInvalidNodeOrigin, err)
	}
	switch kind {
	case option.OriginManaged:
		if dto.ParentNode != "" {
			return nil, i18n.EF(inventory.ErrInvalidNodeOrigin, i18n.KeyHostYAMLInvalidFieldCombo, i18n.BoundStr("kind", dto.Kind))
		}
		return inventory.NewOriginManaged(), nil
	case option.OriginAdHoc:
		parentOpt, pErr := ymlval.ParseOptional(dto.ParentNode, inventory.ParseNodeID)
		if pErr != nil {
			return nil, pErr
		}
		return inventory.NewOriginAdHoc(parentOpt)
	default:
		return nil, i18n.EF(inventory.ErrInvalidNodeOrigin, i18n.KeyHostYAMLInvalidFieldCombo, i18n.BoundStr("kind", dto.Kind))
	}
}
