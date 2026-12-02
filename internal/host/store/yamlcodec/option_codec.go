package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec/internal/ymlval"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// OptionLayerDTO 为 YAML vNext version: 2 持久化 OpenSSH 选项层（完整覆盖全部 57 项选项，
// 含 5 项 canonicalize_* 规范化选项与双兼容 ForwardAgentYAML）的强判别式 DTO，
// 严格零裸 time.Duration；ForwardAgentYAML、代理路由/控制通道与算法/路径/规范化列表/环境变量子策略编解码分别拆置于
// option_forward_agent_codec.go、option_proxy_codec.go 与 option_lists_codec.go。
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
		HostName:                     ymlval.OptStr(layer.HostName()),
		Port:                         ymlval.OptPtr(layer.Port()),
		User:                         ymlval.OptStr(layer.User()),
		Proxy:                        proxyDTO,
		Control:                      encodeControlPolicyDTO(layer.Control()),
		AddressFamily:                ymlval.OptStr(layer.AddressFamily()),
		ConnectTimeout:               ymlval.OptPtr(layer.ConnectTimeout()),
		ServerAliveInterval:          ymlval.OptPtr(layer.ServerAliveInterval()),
		ServerAliveCountMax:          ymlval.OptPtr(layer.ServerAliveCountMax()),
		TCPKeepAlive:                 ymlval.OptPtr(layer.TCPKeepAlive()),
		Ciphers:                      encodeAlgoPolicyDTO(layer.Ciphers()),
		MACs:                         encodeAlgoPolicyDTO(layer.MACs()),
		KexAlgorithms:                encodeAlgoPolicyDTO(layer.KexAlgorithms()),
		HostKeyAlgorithms:            encodeAlgoPolicyDTO(layer.HostKeyAlgorithms()),
		IdentityFiles:                encodePathListDTO(layer.IdentityFiles()),
		CertificateFiles:             encodePathListDTO(layer.CertificateFiles()),
		IdentityAgent:                ymlval.OptStr(layer.IdentityAgent()),
		PubkeyAuthentication:         ymlval.OptPtr(layer.PubkeyAuthentication()),
		PasswordAuthentication:       ymlval.OptPtr(layer.PasswordAuthentication()),
		KbdInteractiveAuthentication: ymlval.OptPtr(layer.KbdInteractiveAuthentication()),
		IdentitiesOnly:               ymlval.OptPtr(layer.IdentitiesOnly()),
		PreferredAuthentications:     encodePreferredAuthsDTO(layer.PreferredAuthentications()),
		BatchMode:                    ymlval.OptPtr(layer.BatchMode()),
		StrictHostKeyChecking:        ymlval.OptStr(layer.StrictHostKeyChecking()),
		UserKnownHostsFiles:          encodeKnownHostsListDTO(layer.UserKnownHostsFiles()),
		GlobalKnownHostsFiles:        encodeKnownHostsListDTO(layer.GlobalKnownHostsFiles()),
		HashKnownHosts:               ymlval.OptPtr(layer.HashKnownHosts()),
		VerifyHostKeyDNS:             ymlval.OptStr(layer.VerifyHostKeyDNS()),
		CanonicalizeHostname:         ymlval.OptStr(layer.CanonicalizeHostname()),
		CanonicalDomains:             encodeCanonicalDomainsDTO(layer.CanonicalDomains()),
		CanonicalizeMaxDots:          ymlval.OptPtr(layer.CanonicalizeMaxDots()),
		CanonicalizeFallbackLocal:    ymlval.OptPtr(layer.CanonicalizeFallbackLocal()),
		CanonicalizePermittedCNAMEs:  encodeCanonicalizePermittedCNAMEsDTO(layer.CanonicalizePermittedCNAMEs()),
		ForwardAgent:                 encodeForwardAgentYAML(layer.ForwardAgentSpec()),
		LocalForwards:                layer.LocalForwards().RawItems(),
		RemoteForwards:               layer.RemoteForwards().RawItems(),
		DynamicForwards:              layer.DynamicForwards().RawItems(),
		GatewayPorts:                 ymlval.OptStr(layer.GatewayPorts()),
		ExitOnForwardFailure:         ymlval.OptPtr(layer.ExitOnForwardFailure()),
		ClearAllForwardings:          ymlval.OptPtr(layer.ClearAllForwardings()),
		StreamLocalBindUnlink:        ymlval.OptPtr(layer.StreamLocalBindUnlink()),
		StreamLocalBindMask:          ymlval.OptStr(layer.StreamLocalBindMask()),
		Tunnel:                       ymlval.OptStr(layer.Tunnel()),
		TunnelDevice:                 ymlval.OptStr(layer.TunnelDevice()),
		RequestTTY:                   ymlval.OptStr(layer.RequestTTY()),
		SendEnv:                      encodeEnvFilterDTO(layer.SendEnv()),
		SetEnv:                       encodeEnvSetDTO(layer.SetEnv()),
		RemoteCommand:                ymlval.OptStr(layer.RemoteCommand()),
		EscapeChar:                   ymlval.OptStr(layer.EscapeChar()),
		SessionType:                  ymlval.OptStr(layer.SessionType()),
		StdinNull:                    ymlval.OptPtr(layer.StdinNull()),
		ForkAfterAuthentication:      ymlval.OptPtr(layer.ForkAfterAuthentication()),
		PermitLocalCommand:           ymlval.OptPtr(layer.PermitLocalCommand()),
		LocalCommand:                 ymlval.OptStr(layer.LocalCommand()),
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
	if l, err = ymlval.ApplyOptStr(l, dto.HostName, option.ParseHostNameSpec, option.OptionLayer.WithHostName); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if dto.Port != nil {
		if *dto.Port == 0 {
			return option.UnsetOptionLayer(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostValueMustBeNonZero, i18n.Str("field", "options.port"))
		}
		l = l.WithPort(*dto.Port)
	}
	if l, err = ymlval.ApplyOptStr(l, dto.User, option.ParseUsername, option.OptionLayer.WithUser); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.AddressFamily, option.ParseAddressFamily, option.OptionLayer.WithAddressFamily); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyNonNegDuration(l, dto.ConnectTimeout, "connect_timeout", option.OptionLayer.WithConnectTimeout); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyNonNegDuration(l, dto.ServerAliveInterval, "server_alive_interval", option.OptionLayer.WithServerAliveInterval); err != nil {
		return option.UnsetOptionLayer(), err
	}
	l = ymlval.ApplyOptVal(l, dto.ServerAliveCountMax, option.OptionLayer.WithServerAliveCountMax)
	l = ymlval.ApplyOptVal(l, dto.TCPKeepAlive, option.OptionLayer.WithTCPKeepAlive)
	return l, nil
}

func applyOptionAuthTrustScalars(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = ymlval.ApplyOptStr(l, dto.IdentityAgent, option.ParseIdentityAgent, option.OptionLayer.WithIdentityAgent); err != nil {
		return option.UnsetOptionLayer(), err
	}
	l = ymlval.ApplyOptVal(l, dto.PubkeyAuthentication, option.OptionLayer.WithPubkeyAuthentication)
	l = ymlval.ApplyOptVal(l, dto.PasswordAuthentication, option.OptionLayer.WithPasswordAuthentication)
	l = ymlval.ApplyOptVal(l, dto.KbdInteractiveAuthentication, option.OptionLayer.WithKbdInteractiveAuthentication)
	l = ymlval.ApplyOptVal(l, dto.IdentitiesOnly, option.OptionLayer.WithIdentitiesOnly)
	if len(dto.PreferredAuthentications) > 0 {
		pa, pErr := option.NewPreferredAuthentications(dto.PreferredAuthentications...)
		if pErr != nil {
			return option.UnsetOptionLayer(), pErr
		}
		l = l.WithPreferredAuthentications(pa)
	}
	l = ymlval.ApplyOptVal(l, dto.BatchMode, option.OptionLayer.WithBatchMode)
	if l, err = ymlval.ApplyOptStr(l, dto.StrictHostKeyChecking, option.ParseStrictHostKeyChecking, option.OptionLayer.WithStrictHostKeyChecking); err != nil {
		return option.UnsetOptionLayer(), err
	}
	l = ymlval.ApplyOptVal(l, dto.HashKnownHosts, option.OptionLayer.WithHashKnownHosts)
	return ymlval.ApplyOptStr(l, dto.VerifyHostKeyDNS, option.ParseVerifyHostKeyDNS, option.OptionLayer.WithVerifyHostKeyDNS)
}

func applyOptionCanonicalizeFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = ymlval.ApplyOptStr(l, dto.CanonicalizeHostname, option.ParseCanonicalizeMode, option.OptionLayer.WithCanonicalizeHostname); err != nil {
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
	l = ymlval.ApplyOptVal(l, dto.CanonicalizeFallbackLocal, option.OptionLayer.WithCanonicalizeFallbackLocal)
	if l, err = ymlval.ApplyOptDTO(l, dto.CanonicalDomains, decodeCanonicalDomainsDTO, option.OptionLayer.WithCanonicalDomains); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return ymlval.ApplyOptDTO(l, dto.CanonicalizePermittedCNAMEs, decodeCanonicalizePermittedCNAMEsDTO, option.OptionLayer.WithCanonicalizePermittedCNAMEs)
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
	if l, err = ymlval.ApplyOptStr(l, dto.GatewayPorts, option.ParseGatewayPorts, option.OptionLayer.WithGatewayPorts); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.StreamLocalBindMask, option.ParseStreamLocalBindMask, option.OptionLayer.WithStreamLocalBindMask); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.Tunnel, option.ParseTunnelMode, option.OptionLayer.WithTunnel); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.TunnelDevice, option.ParseTunnelDevice, option.OptionLayer.WithTunnelDevice); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.RequestTTY, option.ParseRequestTTYMode, option.OptionLayer.WithRequestTTY); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.RemoteCommand, option.ParseRemoteCommand, option.OptionLayer.WithRemoteCommand); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.EscapeChar, option.ParseEscapeChar, option.OptionLayer.WithEscapeChar); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptStr(l, dto.SessionType, option.ParseSessionTypeMode, option.OptionLayer.WithSessionType); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return ymlval.ApplyOptStr(l, dto.LocalCommand, option.NewLocalSanitizedCmd, option.OptionLayer.WithLocalCommand)
}

func applyOptionFwdSessionBools(l option.OptionLayer, dto *OptionLayerDTO) option.OptionLayer {
	l = ymlval.ApplyOptVal(l, dto.ExitOnForwardFailure, option.OptionLayer.WithExitOnForwardFailure)
	l = ymlval.ApplyOptVal(l, dto.ClearAllForwardings, option.OptionLayer.WithClearAllForwardings)
	l = ymlval.ApplyOptVal(l, dto.StreamLocalBindUnlink, option.OptionLayer.WithStreamLocalBindUnlink)
	l = ymlval.ApplyOptVal(l, dto.StdinNull, option.OptionLayer.WithStdinNull)
	l = ymlval.ApplyOptVal(l, dto.ForkAfterAuthentication, option.OptionLayer.WithForkAfterAuthentication)
	return ymlval.ApplyOptVal(l, dto.PermitLocalCommand, option.OptionLayer.WithPermitLocalCommand)
}

func applyOptionCompositeFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = ymlval.ApplyOptDTO(l, dto.Proxy, decodeProxyRouteDTO, option.OptionLayer.WithProxyRoute); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptDTO(l, dto.Control, decodeControlPolicyDTO, option.OptionLayer.WithControlPolicy); err != nil {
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
	if l, err = ymlval.ApplyOptDTO(l, dto.Ciphers, decodeAlgoPolicyDTO, option.OptionLayer.WithCiphers); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptDTO(l, dto.MACs, decodeAlgoPolicyDTO, option.OptionLayer.WithMACs); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptDTO(l, dto.KexAlgorithms, decodeAlgoPolicyDTO, option.OptionLayer.WithKexAlgorithms); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return ymlval.ApplyOptDTO(l, dto.HostKeyAlgorithms, decodeAlgoPolicyDTO, option.OptionLayer.WithHostKeyAlgorithms)
}

func applyOptionPathAndEnvFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = ymlval.ApplyOptDTO(l, dto.IdentityFiles, decodePathListDTO, option.OptionLayer.WithIdentityFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptDTO(l, dto.CertificateFiles, decodePathListDTO, option.OptionLayer.WithCertificateFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptDTO(l, dto.UserKnownHostsFiles, decodeKnownHostsListDTO, option.OptionLayer.WithUserKnownHostsFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptDTO(l, dto.GlobalKnownHostsFiles, decodeKnownHostsListDTO, option.OptionLayer.WithGlobalKnownHostsFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = ymlval.ApplyOptDTO(l, dto.SendEnv, decodeEnvFilterDTO, option.OptionLayer.WithSendEnv); err != nil {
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
