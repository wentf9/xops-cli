package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// OptionLayerDTO 为 YAML vNext version: 2 持久化 OpenSSH 选项层的强判别式 DTO，严格零裸 time.Duration；
// 代理路由/控制通道与算法/路径/环境变量子策略编解码分别拆置于 option_proxy_codec.go 与 option_lists_codec.go。
//
//xops:dto
type OptionLayerDTO struct {
	HostName              string              `yaml:"hostname,omitempty"`
	Port                  *uint16             `yaml:"port,omitempty"`
	User                  string              `yaml:"user,omitempty"`
	Proxy                 *ProxyRouteDTO      `yaml:"proxy,omitempty"`
	Control               *ControlPolicyDTO   `yaml:"control,omitempty"`
	ConnectTimeout        *algebraic.Duration `yaml:"connect_timeout,omitempty"`
	ServerAliveInterval   *algebraic.Duration `yaml:"server_alive_interval,omitempty"`
	ServerAliveCountMax   *uint32             `yaml:"server_alive_count_max,omitempty"`
	Ciphers               *AlgoPolicyDTO      `yaml:"ciphers,omitempty"`
	MACs                  *AlgoPolicyDTO      `yaml:"macs,omitempty"`
	KexAlgorithms         *AlgoPolicyDTO      `yaml:"kex_algorithms,omitempty"`
	HostKeyAlgorithms     *AlgoPolicyDTO      `yaml:"host_key_algorithms,omitempty"`
	IdentityFiles         *PathListDTO        `yaml:"identity_files,omitempty"`
	CertificateFiles      *PathListDTO        `yaml:"certificate_files,omitempty"`
	IdentitiesOnly        *bool               `yaml:"identities_only,omitempty"`
	BatchMode             *bool               `yaml:"batch_mode,omitempty"`
	StrictHostKeyChecking string              `yaml:"strict_host_key_checking,omitempty"`
	UserKnownHostsFiles   *KnownHostsListDTO  `yaml:"user_known_hosts_files,omitempty"`
	ForwardAgent          *bool               `yaml:"forward_agent,omitempty"`
	SendEnv               *EnvFilterDTO       `yaml:"send_env,omitempty"`
	PermitLocalCommand    *bool               `yaml:"permit_local_command,omitempty"`
	LocalCommand          string              `yaml:"local_command,omitempty"`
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
		HostName:              optStr(layer.HostName()),
		Port:                  optPtr(layer.Port()),
		User:                  optStr(layer.User()),
		Proxy:                 proxyDTO,
		Control:               encodeControlPolicyDTO(layer.Control()),
		ConnectTimeout:        optPtr(layer.ConnectTimeout()),
		ServerAliveInterval:   optPtr(layer.ServerAliveInterval()),
		ServerAliveCountMax:   optPtr(layer.ServerAliveCountMax()),
		Ciphers:               encodeAlgoPolicyDTO(layer.Ciphers()),
		MACs:                  encodeAlgoPolicyDTO(layer.MACs()),
		KexAlgorithms:         encodeAlgoPolicyDTO(layer.KexAlgorithms()),
		HostKeyAlgorithms:     encodeAlgoPolicyDTO(layer.HostKeyAlgorithms()),
		IdentityFiles:         encodePathListDTO(layer.IdentityFiles()),
		CertificateFiles:      encodePathListDTO(layer.CertificateFiles()),
		IdentitiesOnly:        optPtr(layer.IdentitiesOnly()),
		BatchMode:             optPtr(layer.BatchMode()),
		StrictHostKeyChecking: optStr(layer.StrictHostKeyChecking()),
		UserKnownHostsFiles:   encodeKnownHostsListDTO(layer.UserKnownHostsFiles()),
		ForwardAgent:          optPtr(layer.ForwardAgent()),
		SendEnv:               encodeEnvFilterDTO(layer.SendEnv()),
		PermitLocalCommand:    optPtr(layer.PermitLocalCommand()),
		LocalCommand:          optStr(layer.LocalCommand()),
	}, nil
}

// DecodeOptionLayerDTO 严格校验并将 YAML vNext OptionLayerDTO 解码为不可变 option.OptionLayer。
func DecodeOptionLayerDTO(dto *OptionLayerDTO) (option.OptionLayer, error) {
	if dto == nil {
		return option.UnsetOptionLayer(), nil
	}
	l := option.UnsetOptionLayer()
	var err error
	if l, err = applyOptionScalars(l, dto); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptionCompositeFields(l, dto); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if err := l.Validate(); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return l, nil
}

func applyOptionScalars(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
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
	if l, err = applyNonNegDuration(l, dto.ConnectTimeout, "connect_timeout", option.OptionLayer.WithConnectTimeout); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyNonNegDuration(l, dto.ServerAliveInterval, "server_alive_interval", option.OptionLayer.WithServerAliveInterval); err != nil {
		return option.UnsetOptionLayer(), err
	}
	l = applyOptVal(l, dto.ServerAliveCountMax, option.OptionLayer.WithServerAliveCountMax)
	l = applyOptVal(l, dto.IdentitiesOnly, option.OptionLayer.WithIdentitiesOnly)
	l = applyOptVal(l, dto.BatchMode, option.OptionLayer.WithBatchMode)
	l = applyOptVal(l, dto.ForwardAgent, option.OptionLayer.WithForwardAgent)
	l = applyOptVal(l, dto.PermitLocalCommand, option.OptionLayer.WithPermitLocalCommand)
	if l, err = applyOptStr(l, dto.StrictHostKeyChecking, option.ParseStrictHostKeyChecking, option.OptionLayer.WithStrictHostKeyChecking); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return applyOptStr(l, dto.LocalCommand, option.NewLocalSanitizedCmd, option.OptionLayer.WithLocalCommand)
}

func applyOptionCompositeFields(l option.OptionLayer, dto *OptionLayerDTO) (option.OptionLayer, error) {
	var err error
	if l, err = applyOptDTO(l, dto.Proxy, decodeProxyRouteDTO, option.OptionLayer.WithProxyRoute); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.Control, decodeControlPolicyDTO, option.OptionLayer.WithControlPolicy); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.Ciphers, decodeAlgoPolicyDTO, option.OptionLayer.WithCiphers); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.MACs, decodeAlgoPolicyDTO, option.OptionLayer.WithMACs); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.KexAlgorithms, decodeAlgoPolicyDTO, option.OptionLayer.WithKexAlgorithms); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.HostKeyAlgorithms, decodeAlgoPolicyDTO, option.OptionLayer.WithHostKeyAlgorithms); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.IdentityFiles, decodePathListDTO, option.OptionLayer.WithIdentityFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.CertificateFiles, decodePathListDTO, option.OptionLayer.WithCertificateFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if l, err = applyOptDTO(l, dto.UserKnownHostsFiles, decodeKnownHostsListDTO, option.OptionLayer.WithUserKnownHostsFiles); err != nil {
		return option.UnsetOptionLayer(), err
	}
	return applyOptDTO(l, dto.SendEnv, decodeEnvFilterDTO, option.OptionLayer.WithSendEnv)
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
