package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// ForwardAgentYAML 为 YAML vNext version: 2 中 options.forward_agent 的双兼容标量编解码器（ADR-019 A2）：
//   - 解码兼容历史布尔写法（!!bool: true/false）与 OpenSSH 字符串写法（!!str: yes/no/$ENV/自定义路径模板，
//     经 option.ParseForwardAgent 严格校验），其余节点类型与非法值一律失败关闭；
//   - 编码输出确定性规范形态：Disabled -> false、Default -> true、CustomPath -> string。
//
//xops:dto
type ForwardAgentYAML struct {
	spec option.ForwardAgentSpec
}

// 编译期接口契约断言，确保 ForwardAgentYAML 完整实现 yaml.Marshaler 与 yaml.Unmarshaler。
var (
	_ yaml.Marshaler   = ForwardAgentYAML{}
	_ yaml.Unmarshaler = (*ForwardAgentYAML)(nil)
)

// NewForwardAgentYAML 由经校验的 option.ForwardAgentSpec 构造 ForwardAgentYAML（无效零值失败关闭）。
func NewForwardAgentYAML(spec option.ForwardAgentSpec) (*ForwardAgentYAML, error) {
	if !spec.IsValid() {
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	return &ForwardAgentYAML{spec: spec}, nil
}

// ForwardAgentYAMLFromBool 由布尔值构造默认启用（true）或显式禁用（false）的 ForwardAgentYAML。
func ForwardAgentYAMLFromBool(enabled bool) *ForwardAgentYAML {
	if enabled {
		return &ForwardAgentYAML{spec: option.DefaultForwardAgent()}
	}
	return &ForwardAgentYAML{spec: option.DisabledForwardAgent()}
}

// IsValid 报告当前 ForwardAgentYAML 是否持有有效的 ForwardAgentSpec（零值恒返回 false）。
func (f ForwardAgentYAML) IsValid() bool { return f.spec.IsValid() }

// Spec 返回内部不可变 option.ForwardAgentSpec 值对象。
func (f ForwardAgentYAML) Spec() option.ForwardAgentSpec { return f.spec }

// MarshalYAML 按 ADR-019 A2 规范将 ForwardAgentYAML 编码为确定性 YAML 标量：
// Disabled -> false、Default -> true、CustomPath -> 原始路径或 $ENV 字符串；无效零值失败关闭。
func (f ForwardAgentYAML) MarshalYAML() (any, error) {
	if !f.spec.IsValid() {
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	switch f.spec.Kind() {
	case option.ForwardAgentDisabled:
		return false, nil
	case option.ForwardAgentDefault:
		return true, nil
	case option.ForwardAgentCustomPath:
		return f.spec.Path(), nil
	default:
		return nil, i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
}

// UnmarshalYAML 双兼容解码 YAML 布尔（true->Default / false->Disabled）与字符串（经 option.ParseForwardAgent 校验），
// 拒绝非标量节点、非 bool/str 标签及非法值。
func (f *ForwardAgentYAML) UnmarshalYAML(node *yaml.Node) error {
	if f == nil || node == nil {
		return i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
	}
	*f = ForwardAgentYAML{}
	if node.Kind != yaml.ScalarNode {
		return i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.forward_agent"), i18n.BoundStr("value", node.ShortTag()))
	}
	switch node.ShortTag() {
	case "!!bool":
		var b bool
		if err := node.Decode(&b); err != nil {
			return i18n.WrapS(option.ErrInvalidOption, err, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.forward_agent"), i18n.BoundStr("value", node.Value))
		}
		if b {
			f.spec = option.DefaultForwardAgent()
		} else {
			f.spec = option.DisabledForwardAgent()
		}
		return nil
	case "!!str":
		spec, err := option.ParseForwardAgent(node.Value)
		if err != nil {
			return err
		}
		f.spec = spec
		return nil
	default:
		return i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.forward_agent"), i18n.BoundStr("value", node.Value))
	}
}

func encodeForwardAgentYAML(opt algebraic.Option[option.ForwardAgentSpec]) *ForwardAgentYAML {
	spec, ok := opt.Get()
	if !ok || !spec.IsValid() {
		return nil
	}
	return &ForwardAgentYAML{spec: spec}
}

// OptionLayerDTO 为 YAML vNext version: 2 持久化 OpenSSH 选项层（完整覆盖全部 57 项选项，
// 含 5 项 canonicalize_* 规范化选项与双兼容 ForwardAgentYAML）的强判别式 DTO，
// 严格零裸 time.Duration；代理路由/控制通道与算法/路径/规范化列表/环境变量子策略编解码分别拆置于
// option_proxy_codec.go 与 option_lists_codec.go。
//
//xops:dto
type OptionLayerDTO struct {
	HostName                     string              `yaml:"hostname,omitempty"`
	Port                         *uint16             `yaml:"port,omitempty"`
	User                         string              `yaml:"user,omitempty"`
	Proxy                        *ProxyRouteDTO      `yaml:"proxy,omitempty"`
	Control                      *ControlPolicyDTO   `yaml:"control,omitempty"`
	AddressFamily                string              `yaml:"address_family,omitempty"`
	ConnectTimeout               *algebraic.Duration `yaml:"connect_timeout,omitempty"`
	ServerAliveInterval          *algebraic.Duration `yaml:"server_alive_interval,omitempty"`
	ServerAliveCountMax          *uint32             `yaml:"server_alive_count_max,omitempty"`
	TCPKeepAlive                 *bool               `yaml:"tcp_keep_alive,omitempty"`
	Ciphers                      *AlgoPolicyDTO      `yaml:"ciphers,omitempty"`
	MACs                         *AlgoPolicyDTO      `yaml:"macs,omitempty"`
	KexAlgorithms                *AlgoPolicyDTO      `yaml:"kex_algorithms,omitempty"`
	HostKeyAlgorithms            *AlgoPolicyDTO      `yaml:"host_key_algorithms,omitempty"`
	IdentityFiles                *PathListDTO        `yaml:"identity_files,omitempty"`
	CertificateFiles             *PathListDTO        `yaml:"certificate_files,omitempty"`
	IdentityAgent                string              `yaml:"identity_agent,omitempty"`
	PubkeyAuthentication         *bool               `yaml:"pubkey_authentication,omitempty"`
	PasswordAuthentication       *bool               `yaml:"password_authentication,omitempty"`
	KbdInteractiveAuthentication *bool               `yaml:"kbd_interactive_authentication,omitempty"`
	IdentitiesOnly               *bool               `yaml:"identities_only,omitempty"`
	PreferredAuthentications     []string            `yaml:"preferred_authentications,omitempty"`
	BatchMode                    *bool               `yaml:"batch_mode,omitempty"`
	StrictHostKeyChecking        string              `yaml:"strict_host_key_checking,omitempty"`
	UserKnownHostsFiles          *KnownHostsListDTO  `yaml:"user_known_hosts_files,omitempty"`
	GlobalKnownHostsFiles        *KnownHostsListDTO  `yaml:"global_known_hosts_files,omitempty"`
	HashKnownHosts               *bool               `yaml:"hash_known_hosts,omitempty"`
	VerifyHostKeyDNS             string              `yaml:"verify_host_key_dns,omitempty"`
	CanonicalizeHostname         string              `yaml:"canonicalize_hostname,omitempty"`
	CanonicalDomains             *CanonicalListDTO   `yaml:"canonical_domains,omitempty"`
	CanonicalizeMaxDots          *int                `yaml:"canonicalize_max_dots,omitempty"`
	CanonicalizeFallbackLocal    *bool               `yaml:"canonicalize_fallback_local,omitempty"`
	CanonicalizePermittedCNAMEs  *CanonicalListDTO   `yaml:"canonicalize_permitted_cnames,omitempty"`
	ForwardAgent                 *ForwardAgentYAML   `yaml:"forward_agent,omitempty"`
	LocalForwards                []string            `yaml:"local_forwards,omitempty"`
	RemoteForwards               []string            `yaml:"remote_forwards,omitempty"`
	DynamicForwards              []string            `yaml:"dynamic_forwards,omitempty"`
	GatewayPorts                 string              `yaml:"gateway_ports,omitempty"`
	ExitOnForwardFailure         *bool               `yaml:"exit_on_forward_failure,omitempty"`
	ClearAllForwardings          *bool               `yaml:"clear_all_forwardings,omitempty"`
	StreamLocalBindUnlink        *bool               `yaml:"stream_local_bind_unlink,omitempty"`
	StreamLocalBindMask          string              `yaml:"stream_local_bind_mask,omitempty"`
	Tunnel                       string              `yaml:"tunnel,omitempty"`
	TunnelDevice                 string              `yaml:"tunnel_device,omitempty"`
	RequestTTY                   string              `yaml:"request_tty,omitempty"`
	SendEnv                      *EnvFilterDTO       `yaml:"send_env,omitempty"`
	SetEnv                       []EnvAssignmentDTO  `yaml:"set_env,omitempty"`
	RemoteCommand                string              `yaml:"remote_command,omitempty"`
	EscapeChar                   string              `yaml:"escape_char,omitempty"`
	SessionType                  string              `yaml:"session_type,omitempty"`
	StdinNull                    *bool               `yaml:"stdin_null,omitempty"`
	ForkAfterAuthentication      *bool               `yaml:"fork_after_authentication,omitempty"`
	PermitLocalCommand           *bool               `yaml:"permit_local_command,omitempty"`
	LocalCommand                 string              `yaml:"local_command,omitempty"`
}

// EncodeOptionLayerDTO 将不可变 OpenSSH 选项层无损编码为 YAML vNext OptionLayerDTO（全未设置时返回 nil）。
func EncodeOptionLayerDTO(layer option.OptionLayer) (*OptionLayerDTO, error) {
	if err := layer.Validate(); err != nil {
		return nil, err
	}
	if layer.IsUnset() {
		return nil, nil
	}
	proxyDTO, err := encodeProxyRouteDTO(layer.Proxy())
	if err != nil {
		return nil, err
	}
	return &OptionLayerDTO{
		HostName:                     optStr(layer.HostName()),
		Port:                         optPtr(layer.Port()),
		User:                         optStr(layer.User()),
		Proxy:                        proxyDTO,
		Control:                      encodeControlPolicyDTO(layer.Control()),
		AddressFamily:                optStr(layer.AddressFamily()),
		ConnectTimeout:               optPtr(layer.ConnectTimeout()),
		ServerAliveInterval:          optPtr(layer.ServerAliveInterval()),
		ServerAliveCountMax:          optPtr(layer.ServerAliveCountMax()),
		TCPKeepAlive:                 optPtr(layer.TCPKeepAlive()),
		Ciphers:                      encodeAlgoPolicyDTO(layer.Ciphers()),
		MACs:                         encodeAlgoPolicyDTO(layer.MACs()),
		KexAlgorithms:                encodeAlgoPolicyDTO(layer.KexAlgorithms()),
		HostKeyAlgorithms:            encodeAlgoPolicyDTO(layer.HostKeyAlgorithms()),
		IdentityFiles:                encodePathListDTO(layer.IdentityFiles()),
		CertificateFiles:             encodePathListDTO(layer.CertificateFiles()),
		IdentityAgent:                optStr(layer.IdentityAgent()),
		PubkeyAuthentication:         optPtr(layer.PubkeyAuthentication()),
		PasswordAuthentication:       optPtr(layer.PasswordAuthentication()),
		KbdInteractiveAuthentication: optPtr(layer.KbdInteractiveAuthentication()),
		IdentitiesOnly:               optPtr(layer.IdentitiesOnly()),
		PreferredAuthentications:     encodePreferredAuthsDTO(layer.PreferredAuthentications()),
		BatchMode:                    optPtr(layer.BatchMode()),
		StrictHostKeyChecking:        optStr(layer.StrictHostKeyChecking()),
		UserKnownHostsFiles:          encodeKnownHostsListDTO(layer.UserKnownHostsFiles()),
		GlobalKnownHostsFiles:        encodeKnownHostsListDTO(layer.GlobalKnownHostsFiles()),
		HashKnownHosts:               optPtr(layer.HashKnownHosts()),
		VerifyHostKeyDNS:             optStr(layer.VerifyHostKeyDNS()),
		CanonicalizeHostname:         optStr(layer.CanonicalizeHostname()),
		CanonicalDomains:             encodeCanonicalDomainsDTO(layer.CanonicalDomains()),
		CanonicalizeMaxDots:          optPtr(layer.CanonicalizeMaxDots()),
		CanonicalizeFallbackLocal:    optPtr(layer.CanonicalizeFallbackLocal()),
		CanonicalizePermittedCNAMEs:  encodeCanonicalizePermittedCNAMEsDTO(layer.CanonicalizePermittedCNAMEs()),
		ForwardAgent:                 encodeForwardAgentYAML(layer.ForwardAgentSpec()),
		LocalForwards:                layer.LocalForwards().RawItems(),
		RemoteForwards:               layer.RemoteForwards().RawItems(),
		DynamicForwards:              layer.DynamicForwards().RawItems(),
		GatewayPorts:                 optStr(layer.GatewayPorts()),
		ExitOnForwardFailure:         optPtr(layer.ExitOnForwardFailure()),
		ClearAllForwardings:          optPtr(layer.ClearAllForwardings()),
		StreamLocalBindUnlink:        optPtr(layer.StreamLocalBindUnlink()),
		StreamLocalBindMask:          optStr(layer.StreamLocalBindMask()),
		Tunnel:                       optStr(layer.Tunnel()),
		TunnelDevice:                 optStr(layer.TunnelDevice()),
		RequestTTY:                   optStr(layer.RequestTTY()),
		SendEnv:                      encodeEnvFilterDTO(layer.SendEnv()),
		SetEnv:                       encodeEnvSetDTO(layer.SetEnv()),
		RemoteCommand:                optStr(layer.RemoteCommand()),
		EscapeChar:                   optStr(layer.EscapeChar()),
		SessionType:                  optStr(layer.SessionType()),
		StdinNull:                    optPtr(layer.StdinNull()),
		ForkAfterAuthentication:      optPtr(layer.ForkAfterAuthentication()),
		PermitLocalCommand:           optPtr(layer.PermitLocalCommand()),
		LocalCommand:                 optStr(layer.LocalCommand()),
	}, nil
}

// DecodeOptionLayerDTO 严格校验并将 YAML vNext OptionLayerDTO 解码为不可变 option.OptionLayer。
func DecodeOptionLayerDTO(dto *OptionLayerDTO) (option.OptionLayer, error) {
	if dto == nil {
		return option.UnsetOptionLayer(), nil
	}
	l := option.UnsetOptionLayer()
	for _, stage := range [5]func(option.OptionLayer, *OptionLayerDTO) (option.OptionLayer, error){
		applyOptionConnScalars,
		applyOptionAuthTrustScalars,
		applyOptionCanonicalizeFields,
		applyOptionFwdSessionScalars,
		applyOptionCompositeFields,
	} {
		var err error
		if l, err = stage(l, dto); err != nil {
			return option.UnsetOptionLayer(), err
		}
	}
	if err := l.Validate(); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return l, nil
}

func applyOptionConnScalars(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = applyOptStr(l, dto.HostName, option.ParseHostNameSpec, option.OptionLayer.WithHostName); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if dto.Port != nil {
		if *dto.Port == 0 {
			return option.UnsetOptionLayer(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostValueMustBeNonZero, i18n.Str("field", "options.port"))
		}
		l = l.WithPort(*dto.Port)
	}
	if l, err = applyOptStr(l, dto.User, option.ParseUsername, option.OptionLayer.WithUser); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.AddressFamily, option.ParseAddressFamily, option.OptionLayer.WithAddressFamily); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyNonNegDuration(l, dto.ConnectTimeout, "connect_timeout", option.OptionLayer.WithConnectTimeout); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyNonNegDuration(l, dto.ServerAliveInterval, "server_alive_interval", option.OptionLayer.WithServerAliveInterval); err != nil {
		return option.UnsetOptionLayer(), err
	}
	l = applyOptVal(l, dto.ServerAliveCountMax, option.OptionLayer.WithServerAliveCountMax)
	l = applyOptVal(l, dto.TCPKeepAlive, option.OptionLayer.WithTCPKeepAlive)
	return l, nil
}

func applyOptionAuthTrustScalars(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = applyOptStr(l, dto.IdentityAgent, option.ParseIdentityAgent, option.OptionLayer.WithIdentityAgent); err != nil {
		return option.UnsetOptionLayer(), err
	}
	l = applyOptVal(l, dto.PubkeyAuthentication, option.OptionLayer.WithPubkeyAuthentication)
	l = applyOptVal(l, dto.PasswordAuthentication, option.OptionLayer.WithPasswordAuthentication)
	l = applyOptVal(l, dto.KbdInteractiveAuthentication, option.OptionLayer.WithKbdInteractiveAuthentication)
	l = applyOptVal(l, dto.IdentitiesOnly, option.OptionLayer.WithIdentitiesOnly)
	if len(dto.PreferredAuthentications) > 0 {
		pa, pErr := option.NewPreferredAuthentications(dto.PreferredAuthentications...)
		if pErr != nil {
			return option.UnsetOptionLayer(), pErr
		}
		l = l.WithPreferredAuthentications(pa)
	}
	l = applyOptVal(l, dto.BatchMode, option.OptionLayer.WithBatchMode)
	if l, err = applyOptStr(l, dto.StrictHostKeyChecking, option.ParseStrictHostKeyChecking, option.OptionLayer.WithStrictHostKeyChecking); err != nil {
		return option.UnsetOptionLayer(), err
	}
	l = applyOptVal(l, dto.HashKnownHosts, option.OptionLayer.WithHashKnownHosts)
	return applyOptStr(l, dto.VerifyHostKeyDNS, option.ParseVerifyHostKeyDNS, option.OptionLayer.WithVerifyHostKeyDNS)
}

func applyOptionCanonicalizeFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = applyOptStr(l, dto.CanonicalizeHostname, option.ParseCanonicalizeMode, option.OptionLayer.WithCanonicalizeHostname); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if dto.CanonicalizeMaxDots != nil {
		v := *dto.CanonicalizeMaxDots
		if v < 0 || v > option.MaxCanonicalizeMaxDots {
			return option.UnsetOptionLayer(), domi18n.EF(
				option.ErrInvalidOption,
				domi18n.KeyCommonFieldRange,
				domi18n.Str("field", "options.canonicalize_max_dots"),
				domi18n.Int("value", v),
				domi18n.Int("min", 0),
				domi18n.Int("max", option.MaxCanonicalizeMaxDots),
			)
		}
		l = l.WithCanonicalizeMaxDots(v)
	}
	l = applyOptVal(l, dto.CanonicalizeFallbackLocal, option.OptionLayer.WithCanonicalizeFallbackLocal)
	if l, err = applyOptDTO(l, dto.CanonicalDomains, decodeCanonicalDomainsDTO, option.OptionLayer.WithCanonicalDomains); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return applyOptDTO(l, dto.CanonicalizePermittedCNAMEs, decodeCanonicalizePermittedCNAMEsDTO, option.OptionLayer.WithCanonicalizePermittedCNAMEs)
}

func applyOptionFwdSessionScalars(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	l = applyOptionFwdSessionBools(l, dto)
	if dto.ForwardAgent != nil {
		if !dto.ForwardAgent.IsValid() {
			return option.UnsetOptionLayer(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
		}
		l = l.WithForwardAgentSpec(dto.ForwardAgent.Spec())
	}
	var err error
	if l, err = applyOptStr(l, dto.GatewayPorts, option.ParseGatewayPorts, option.OptionLayer.WithGatewayPorts); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.StreamLocalBindMask, option.ParseStreamLocalBindMask, option.OptionLayer.WithStreamLocalBindMask); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.Tunnel, option.ParseTunnelMode, option.OptionLayer.WithTunnel); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.TunnelDevice, option.ParseTunnelDevice, option.OptionLayer.WithTunnelDevice); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.RequestTTY, option.ParseRequestTTYMode, option.OptionLayer.WithRequestTTY); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.RemoteCommand, option.ParseRemoteCommand, option.OptionLayer.WithRemoteCommand); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.EscapeChar, option.ParseEscapeChar, option.OptionLayer.WithEscapeChar); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptStr(l, dto.SessionType, option.ParseSessionTypeMode, option.OptionLayer.WithSessionType); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return applyOptStr(l, dto.LocalCommand, option.NewLocalSanitizedCmd, option.OptionLayer.WithLocalCommand)
}

func applyOptionFwdSessionBools(l option.OptionLayer, dto *OptionLayerDTO) option.OptionLayer {
	l = applyOptVal(l, dto.ExitOnForwardFailure, option.OptionLayer.WithExitOnForwardFailure)
	l = applyOptVal(l, dto.ClearAllForwardings, option.OptionLayer.WithClearAllForwardings)
	l = applyOptVal(l, dto.StreamLocalBindUnlink, option.OptionLayer.WithStreamLocalBindUnlink)
	l = applyOptVal(l, dto.StdinNull, option.OptionLayer.WithStdinNull)
	l = applyOptVal(l, dto.ForkAfterAuthentication, option.OptionLayer.WithForkAfterAuthentication)
	return applyOptVal(l, dto.PermitLocalCommand, option.OptionLayer.WithPermitLocalCommand)
}

func applyOptionCompositeFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = applyOptDTO(l, dto.Proxy, decodeProxyRouteDTO, option.OptionLayer.WithProxyRoute); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.Control, decodeControlPolicyDTO, option.OptionLayer.WithControlPolicy); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptionAlgoFields(l, dto); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptionPathAndEnvFields(l, dto); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return applyOptionForwardFields(l, dto)
}

func applyOptionAlgoFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = applyOptDTO(l, dto.Ciphers, decodeAlgoPolicyDTO, option.OptionLayer.WithCiphers); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.MACs, decodeAlgoPolicyDTO, option.OptionLayer.WithMACs); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.KexAlgorithms, decodeAlgoPolicyDTO, option.OptionLayer.WithKexAlgorithms); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return applyOptDTO(l, dto.HostKeyAlgorithms, decodeAlgoPolicyDTO, option.OptionLayer.WithHostKeyAlgorithms)
}

func applyOptionPathAndEnvFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = applyOptDTO(l, dto.IdentityFiles, decodePathListDTO, option.OptionLayer.WithIdentityFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.CertificateFiles, decodePathListDTO, option.OptionLayer.WithCertificateFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.UserKnownHostsFiles, decodeKnownHostsListDTO, option.OptionLayer.WithUserKnownHostsFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.GlobalKnownHostsFiles, decodeKnownHostsListDTO, option.OptionLayer.WithGlobalKnownHostsFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.SendEnv, decodeEnvFilterDTO, option.OptionLayer.WithSendEnv); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if len(dto.SetEnv) > 0 {
		es, sErr := decodeEnvSetDTO(dto.SetEnv)
		if sErr != nil {
			return option.UnsetOptionLayer(), sErr
		}
		l = l.WithSetEnv(es)
	}
	return l, nil
}

func applyOptionForwardFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	if len(dto.LocalForwards) > 0 {
		lf, err := option.ParseLocalForwardList(dto.LocalForwards)
		if err != nil {
			return option.UnsetOptionLayer(), err
		}
		l = l.WithLocalForwards(lf)
	}
	if len(dto.RemoteForwards) > 0 {
		rf, err := option.ParseRemoteForwardList(dto.RemoteForwards)
		if err != nil {
			return option.UnsetOptionLayer(), err
		}
		l = l.WithRemoteForwards(rf)
	}
	if len(dto.DynamicForwards) > 0 {
		df, err := option.ParseDynamicForwardList(dto.DynamicForwards)
		if err != nil {
			return option.UnsetOptionLayer(), err
		}
		l = l.WithDynamicForwards(df)
	}
	return l, nil
}

func applyOptVal[T any](l option.OptionLayer, p *T, set func(option.OptionLayer, T) option.OptionLayer) option.OptionLayer {
	if p == nil {
		return l
	}
	return set(l, *p)
}

func applyNonNegDuration(l option.OptionLayer, d *algebraic.Duration, name string, set func(option.OptionLayer, algebraic.Duration) option.OptionLayer) (option.OptionLayer, error) {
	if d == nil {
		return l, nil
	}
	if d.IsNegative() {
		return option.UnsetOptionLayer(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", name))
	}
	return set(l, *d), nil
}

func applyOptStr[V any](l option.OptionLayer, raw string, parse func(string) (V, error), set func(option.OptionLayer, V) option.OptionLayer) (option.OptionLayer, error) {
	if raw == "" {
		return l, nil
	}
	v, err := parse(raw)
	if err != nil {
		return option.UnsetOptionLayer(), err
	}
	return set(l, v), nil
}

func applyOptDTO[S, V any](l option.OptionLayer, p *S, dec func(*S) (V, error), set func(option.OptionLayer, V) option.OptionLayer) (option.OptionLayer, error) {
	if p == nil {
		return l, nil
	}
	v, err := dec(p)
	if err != nil {
		return option.UnsetOptionLayer(), err
	}
	return set(l, v), nil
}
