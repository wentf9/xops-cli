package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:dto
type OptionLayerDTO struct {
	HostName                     string                 `yaml:"hostname,omitempty"`
	Port                         *uint16                `yaml:"port,omitempty"`
	User                         string                 `yaml:"user,omitempty"`
	Proxy                        *ProxyRouteDTO         `yaml:"proxy,omitempty"`
	Control                      *ControlPolicyDTO      `yaml:"control,omitempty"`
	AddressFamily                string                 `yaml:"address_family,omitempty"`
	ConnectTimeout               *algebraic.Duration    `yaml:"connect_timeout,omitempty"`
	ServerAliveInterval          *algebraic.Duration    `yaml:"server_alive_interval,omitempty"`
	ServerAliveCountMax          *uint32                `yaml:"server_alive_count_max,omitempty"`
	TCPKeepAlive                 *bool                  `yaml:"tcp_keep_alive,omitempty"`
	Ciphers                      *AlgoPolicyDTO         `yaml:"ciphers,omitempty"`
	MACs                         *AlgoPolicyDTO         `yaml:"macs,omitempty"`
	KexAlgorithms                *AlgoPolicyDTO         `yaml:"kex_algorithms,omitempty"`
	HostKeyAlgorithms            *AlgoPolicyDTO         `yaml:"host_key_algorithms,omitempty"`
	IdentityFiles                *PathListDTO           `yaml:"identity_files,omitempty"`
	CertificateFiles             *PathListDTO           `yaml:"certificate_files,omitempty"`
	IdentityAgent                string                 `yaml:"identity_agent,omitempty"`
	PubkeyAuthentication         *bool                  `yaml:"pubkey_authentication,omitempty"`
	PasswordAuthentication       *bool                  `yaml:"password_authentication,omitempty"`
	KbdInteractiveAuthentication *bool                  `yaml:"kbd_interactive_authentication,omitempty"`
	IdentitiesOnly               *bool                  `yaml:"identities_only,omitempty"`
	PreferredAuthentications     []string               `yaml:"preferred_authentications,omitempty"`
	BatchMode                    *bool                  `yaml:"batch_mode,omitempty"`
	StrictHostKeyChecking        string                 `yaml:"strict_host_key_checking,omitempty"`
	UserKnownHostsFiles          *KnownHostsListDTO     `yaml:"user_known_hosts_files,omitempty"`
	GlobalKnownHostsFiles        *KnownHostsListDTO     `yaml:"global_known_hosts_files,omitempty"`
	HashKnownHosts               *bool                  `yaml:"hash_known_hosts,omitempty"`
	VerifyHostKeyDNS             string                 `yaml:"verify_host_key_dns,omitempty"`
	ForwardAgent                 *ForwardAgentYAML      `yaml:"forward_agent,omitempty"`
	ForwardX11                   *bool                  `yaml:"forward_x11,omitempty"`
	ForwardX11Trusted            *bool                  `yaml:"forward_x11_trusted,omitempty"`
	ForwardX11Timeout            *ForwardX11TimeoutYAML `yaml:"forward_x11_timeout,omitempty"`
	XAuthLocation                string                 `yaml:"xauth_location,omitempty"`
	LocalForwards                []string               `yaml:"local_forwards,omitempty"`
	RemoteForwards               []string               `yaml:"remote_forwards,omitempty"`
	DynamicForwards              []string               `yaml:"dynamic_forwards,omitempty"`
	GatewayPorts                 string                 `yaml:"gateway_ports,omitempty"`
	ExitOnForwardFailure         *bool                  `yaml:"exit_on_forward_failure,omitempty"`
	ClearAllForwardings          *bool                  `yaml:"clear_all_forwardings,omitempty"`
	StreamLocalBindUnlink        *bool                  `yaml:"stream_local_bind_unlink,omitempty"`
	StreamLocalBindMask          string                 `yaml:"stream_local_bind_mask,omitempty"`
	Tunnel                       string                 `yaml:"tunnel,omitempty"`
	TunnelDevice                 string                 `yaml:"tunnel_device,omitempty"`
	RequestTTY                   string                 `yaml:"request_tty,omitempty"`
	SendEnv                      *EnvFilterDTO          `yaml:"send_env,omitempty"`
	SetEnv                       []EnvAssignmentDTO     `yaml:"set_env,omitempty"`
	RemoteCommand                string                 `yaml:"remote_command,omitempty"`
	EscapeChar                   string                 `yaml:"escape_char,omitempty"`
	SessionType                  string                 `yaml:"session_type,omitempty"`
	StdinNull                    *bool                  `yaml:"stdin_null,omitempty"`
	ForkAfterAuthentication      *bool                  `yaml:"fork_after_authentication,omitempty"`
	PermitLocalCommand           *bool                  `yaml:"permit_local_command,omitempty"`
	LocalCommand                 string                 `yaml:"local_command,omitempty"`
}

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
		ForwardAgent:                 encodeForwardAgentYAML(layer.ForwardAgentSpec()),
		ForwardX11:                   optPtr(layer.ForwardX11()),
		ForwardX11Trusted:            optPtr(layer.ForwardX11Trusted()),
		ForwardX11Timeout:            encodeForwardX11TimeoutYAML(layer.ForwardX11Timeout()),
		XAuthLocation:                optStr(layer.XAuthLocation()),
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

func DecodeOptionLayerDTO(dto *OptionLayerDTO) (option.OptionLayer, error) {
	if dto == nil {
		return option.UnsetOptionLayer(), nil
	}
	l := option.UnsetOptionLayer()
	for _, stage := range [4]func(option.OptionLayer, *OptionLayerDTO) (option.OptionLayer, error){
		applyOptionConnScalars,
		applyOptionAuthTrustScalars,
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

func applyOptionFwdSessionScalars(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	l = applyOptionFwdSessionBools(l, dto)
	if dto.ForwardAgent != nil {
		if !dto.ForwardAgent.IsValid() {
			return option.UnsetOptionLayer(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_agent"))
		}
		l = l.WithForwardAgentSpec(dto.ForwardAgent.Spec())
	}
	if dto.ForwardX11Timeout != nil {
		if !dto.ForwardX11Timeout.IsValid() {
			return option.UnsetOptionLayer(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostInvalidField, i18n.Str("field", "options.forward_x11_timeout"))
		}
		l = l.WithForwardX11Timeout(dto.ForwardX11Timeout.Duration())
	}
	var err error
	if l, err = applyOptStr(l, dto.XAuthLocation, option.ParseXAuthLocation, option.OptionLayer.WithXAuthLocation); err != nil {
		return option.UnsetOptionLayer(), err
	}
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
	l = applyOptVal(l, dto.ForwardX11, option.OptionLayer.WithForwardX11)
	l = applyOptVal(l, dto.ForwardX11Trusted, option.OptionLayer.WithForwardX11Trusted)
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
