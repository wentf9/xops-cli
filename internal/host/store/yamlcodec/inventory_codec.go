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
	"github.com/wentf9/xops-cli/internal/i18n"
)

// HostDTO、LaunchProfileDTO、NodeOriginDTO 与 NodeDTO 定义 YAML vNext 资产图实体（主机、执行环境、节点来源与节点）的强判别式 DTO。
type (
	//xops:dto
	HostDTO struct {
		Address     string   `yaml:"address"`
		Port        *uint16  `yaml:"port,omitempty"`
		Alias       string   `yaml:"alias,omitempty"`
		Description string   `yaml:"description,omitempty"`
		Tags        []string `yaml:"tags,omitempty"`
	}
	//xops:dto
	LaunchProfileDTO struct {
		LaunchDialect string `yaml:"launch_dialect,omitempty"`
		Interpreter   string `yaml:"interpreter"`
		Login         string `yaml:"login"`
	}
	//xops:dto
	NodeOriginDTO struct {
		Kind        string `yaml:"kind"`
		HostPattern string `yaml:"host_pattern,omitempty"`
		BaseAlias   string `yaml:"base_alias,omitempty"`
		SourceFile  string `yaml:"source_file,omitempty"`
		ParentNode  string `yaml:"parent_node,omitempty"`
	}
	//xops:dto
	NodeDTO struct {
		Host                 string            `yaml:"host"`
		Identity             string            `yaml:"identity"`
		Aliases              []string          `yaml:"aliases,omitempty"`
		Tags                 []string          `yaml:"tags,omitempty"`
		Proxy                *ProxyRouteDTO    `yaml:"proxy,omitempty"`
		Execution            *LaunchProfileDTO `yaml:"execution,omitempty"`
		Options              *OptionLayerDTO   `yaml:"options,omitempty"`
		PrivilegePasswordRef *SecretRefDTO     `yaml:"privilege_password_ref,omitempty"`
		Origin               *NodeOriginDTO    `yaml:"origin,omitempty"`
		Description          string            `yaml:"description,omitempty"`
	}
)

func decodeInventoryGraph(dto InventoryConfigDTO, vault *VaultConfigDTO) (z inventory.Graph, err error) {
	hosts, err := decodeSortedMap("hosts", dto.Hosts, decodeHostDTO)
	if err != nil {
		return z, err
	}
	idents, err := decodeSortedMap("identities", dto.Identities, decodeIdentityDTO)
	if err != nil {
		return z, err
	}
	nodes, err := decodeSortedMap("nodes", dto.Nodes, decodeNodeDTO)
	if err != nil {
		return z, err
	}
	knownStores := mergeKnownStores(dto.KnownStores, vault)
	return inventory.NewGraph(inventory.GraphSpec{Hosts: hosts, Identities: idents, Nodes: nodes, KnownStores: knownStores})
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
		Address: ep.Host().String(), Port: ptrOf(ep.Port()),
		Alias: optStr(h.Alias()), Description: h.Description(), Tags: toStrings(h.Tags()),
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
	aliasOpt, err := parseOptional(dto.Alias, inventory.ParseAlias)
	if err != nil {
		return z, err
	}
	tags, err := mapSliceErr(dto.Tags, inventory.ParseTag)
	if err != nil {
		return z, err
	}
	return inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, Alias: aliasOpt, Description: dto.Description, Tags: tags})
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
		Host: n.HostRef().String(), Identity: n.IdentityRef().String(),
		Aliases: toStrings(n.Aliases()), Tags: toStrings(n.Tags()),
		Proxy: proxyDTO, Execution: encodeLaunchProfileDTO(n.Execution()),
		Options: optDTO, Origin: originDTO, Description: n.Description(),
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
	iid, err := inventory.ParseIdentityID(dto.Identity)
	if err != nil {
		return z, err
	}
	aliases, err := mapSliceErr(dto.Aliases, inventory.ParseAlias)
	if err != nil {
		return z, err
	}
	tags, err := mapSliceErr(dto.Tags, inventory.ParseTag)
	if err != nil {
		return z, err
	}
	return buildDecodedNode(nid, hid, iid, aliases, tags, dto)
}

func buildDecodedNode(nid inventory.NodeID, hid inventory.HostID, iid inventory.IdentityID, aliases []inventory.Alias, tags []inventory.Tag, dto NodeDTO) (z inventory.Node, err error) {
	proxy, err := decodeProxyRouteDTO(dto.Proxy)
	if err != nil {
		return z, err
	}
	execOpt, err := decodeLaunchProfileDTO(dto.Execution)
	if err != nil {
		return z, err
	}
	opts, err := DecodeOptionLayerDTO(dto.Options)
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
	return inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: iid, Aliases: aliases, Tags: tags,
		Proxy: proxy, Execution: execOpt, Options: opts, PrivilegePasswordRef: privOpt,
		Origin: origin, Description: dto.Description,
	})
}

func encodeLaunchProfileDTO(opt algebraic.Option[execution.LaunchProfile]) *LaunchProfileDTO {
	lp, ok := opt.Get()
	if !ok {
		return nil
	}
	return &LaunchProfileDTO{
		LaunchDialect: optStr(lp.DialectOption()),
		Interpreter:   lp.Interpreter().String(),
		Login:         lp.LoginMode().String(),
	}
}

func decodeLaunchProfileDTO(dto *LaunchProfileDTO) (algebraic.Option[execution.LaunchProfile], error) {
	if dto == nil {
		return algebraic.None[execution.LaunchProfile](), nil
	}
	dialectOpt, err := parseOptional(dto.LaunchDialect, execution.ParseLaunchDialect)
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

func encodeNodeOriginDTO(origin inventory.NodeOrigin) (*NodeOriginDTO, error) {
	if origin == nil || !origin.IsValid() {
		return nil, inventory.ErrInvalidNodeOrigin
	}
	switch v := origin.(type) {
	case *inventory.OriginManaged:
		return nil, nil
	case *inventory.OriginOpenSSHVirtual:
		return &NodeOriginDTO{Kind: v.Kind().String(), HostPattern: v.HostPattern(), SourceFile: v.SourceFile()}, nil
	case *inventory.OriginOpenSSHDerived:
		return &NodeOriginDTO{Kind: v.Kind().String(), BaseAlias: v.BaseAlias(), SourceFile: v.SourceFile()}, nil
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
	mask := fieldMask(dto.HostPattern != "", dto.BaseAlias != "", dto.SourceFile != "", dto.ParentNode != "")
	switch kind {
	case option.OriginManaged:
		if mask == 0 {
			return inventory.NewOriginManaged(), nil
		}
	case option.OriginOpenSSHVirtual:
		if mask&^5 == 0 {
			return inventory.NewOriginOpenSSHVirtual(dto.HostPattern, dto.SourceFile)
		}
	case option.OriginOpenSSHDerived:
		if mask&^6 == 0 {
			return inventory.NewOriginOpenSSHDerived(dto.BaseAlias, dto.SourceFile)
		}
	case option.OriginAdHoc:
		return decodeAdHocOriginDTO(dto.ParentNode, mask)
	}
	return nil, i18n.EF(inventory.ErrInvalidNodeOrigin, i18n.KeyHostYAMLInvalidFieldCombo, i18n.BoundStr("kind", dto.Kind))
}

func decodeAdHocOriginDTO(parentRaw string, mask uint8) (inventory.NodeOrigin, error) {
	if mask&^8 != 0 {
		return nil, i18n.EF(inventory.ErrInvalidNodeOrigin, i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "ad_hoc"))
	}
	parentOpt, err := parseOptional(parentRaw, inventory.ParseNodeID)
	if err != nil {
		return nil, err
	}
	return inventory.NewOriginAdHoc(parentOpt)
}
