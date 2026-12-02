package yamlcodec

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec/internal/ymlval"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ProxyRouteDTO 与 ControlPolicyDTO 为 YAML vNext version: 2 持久化代理路由与多路复用控制策略的强判别式 DTO。
type (
	//xops:dto
	ProxyRouteDTO struct {
		Kind             string   `yaml:"kind"`
		Scope            string   `yaml:"scope,omitempty"`
		Hops             []string `yaml:"hops,omitempty"`
		Command          string   `yaml:"command,omitempty"`
		ShadowedCmd      string   `yaml:"shadowed_cmd,omitempty"`
		ShadowedDisabled bool     `yaml:"shadowed_disabled,omitempty"`
	}
	//xops:dto
	ControlPolicyDTO struct {
		Master      string `yaml:"master,omitempty"`
		Path        string `yaml:"path,omitempty"`
		LiteralPath bool   `yaml:"literal_path,omitempty"`
		Persist     string `yaml:"persist,omitempty"`
	}
)

type proxyShadowJSON struct {
	ShadowedCmd string `json:"shadowed_cmd,omitzero"`
	ShadowedOff bool   `json:"shadowed_disabled,omitzero"`
}

func encodeProxyRouteDTO(route option.ProxyRoute) (*ProxyRouteDTO, error) {
	if route == nil {
		return nil, nil
	}
	switch v := route.(type) {
	case *option.ProxyUnset:
		return nil, nil
	case *option.ProxyDisabled:
		scope := "all"
		if v.IsJumpOnly() {
			scope = "jump_only"
		}
		return &ProxyRouteDTO{Kind: "disabled", Scope: scope}, nil
	case *option.ProxyJumpChain:
		return encodeProxyJumpChainDTO(v)
	case *option.ProxyCommandSpec:
		if !v.IsValid() {
			return nil, option.ErrInvalidProxyRoute
		}
		return &ProxyRouteDTO{Kind: "command", Command: v.Command().String()}, nil
	default:
		return nil, i18n.EF(option.ErrInvalidProxyRoute, i18n.KeyHostInvalidField, i18n.Str("field", "proxy_route"))
	}
}

func encodeProxyJumpChainDTO(v *option.ProxyJumpChain) (*ProxyRouteDTO, error) {
	if !v.IsValid() {
		return nil, option.ErrInvalidProxyRoute
	}
	var buf bytes.Buffer
	if err := option.MarshalProxyRouteTo(jsontext.NewEncoder(&buf), v); err != nil {
		return nil, err
	}
	var shadow proxyShadowJSON
	if err := jsonv2.Unmarshal(buf.Bytes(), &shadow); err != nil {
		return nil, err
	}
	return &ProxyRouteDTO{
		Kind:             "jump",
		Hops:             ymlval.ToStrings(v.Hops().Slice()),
		ShadowedCmd:      shadow.ShadowedCmd,
		ShadowedDisabled: shadow.ShadowedOff,
	}, nil
}

func decodeProxyRouteDTO(dto *ProxyRouteDTO) (option.ProxyRoute, error) {
	if dto == nil {
		return option.NewProxyUnset(), nil
	}
	kind := strings.ToLower(strings.TrimSpace(dto.Kind))
	hasJump := len(dto.Hops) > 0 || dto.ShadowedCmd != "" || dto.ShadowedDisabled
	switch kind {
	case "unset":
		if hasJump || dto.Scope != "" || dto.Command != "" {
			return nil, i18n.EF(option.ErrInvalidProxyRoute, i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "unset"))
		}
		return option.NewProxyUnset(), nil
	case "disabled":
		return decodeProxyDisabledDTO(dto, hasJump)
	case "jump":
		return decodeProxyJumpDTO(dto)
	case "command":
		if hasJump || dto.Scope != "" || strings.TrimSpace(dto.Command) == "" {
			return nil, i18n.EF(option.ErrInvalidProxyRoute, i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "command"))
		}
		cmd, err := option.NewProxySanitizedCmd(dto.Command)
		if err != nil {
			return nil, err
		}
		return option.NewProxyCommandSpec(cmd)
	default:
		return nil, i18n.EF(option.ErrInvalidProxyRoute, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "proxy.kind"), i18n.BoundStr("value", dto.Kind))
	}
}

func decodeProxyDisabledDTO(dto *ProxyRouteDTO, hasJump bool) (option.ProxyRoute, error) {
	if hasJump || dto.Command != "" {
		return nil, i18n.EF(option.ErrInvalidProxyRoute, i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "disabled"))
	}
	switch strings.ToLower(strings.TrimSpace(dto.Scope)) {
	case "", "all":
		return option.NewProxyDisabled(), nil
	case "jump_only":
		return option.NewProxyJumpDisabled(), nil
	default:
		return nil, i18n.EF(option.ErrInvalidProxyRoute, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "proxy.scope"), i18n.BoundStr("value", dto.Scope))
	}
}

func decodeProxyJumpDTO(dto *ProxyRouteDTO) (option.ProxyRoute, error) {
	if dto.Scope != "" || dto.Command != "" || len(dto.Hops) == 0 || (dto.ShadowedDisabled && dto.ShadowedCmd != "") {
		return nil, i18n.EF(option.ErrInvalidProxyRoute, i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "jump"))
	}
	hops, err := ymlval.MapSliceErr(dto.Hops, option.ParseHopTarget)
	if err != nil {
		return nil, err
	}
	ne, err := algebraic.NonEmptyFromSlice(hops)
	if err != nil {
		return nil, domi18n.WrapSentinel(option.ErrInvalidProxyRoute, err)
	}
	jc, err := option.NewProxyJumpChain(ne)
	if err != nil {
		return nil, err
	}
	if dto.ShadowedDisabled {
		return option.ComposeProxyRoute(jc, option.NewProxyDisabled()), nil
	}
	if dto.ShadowedCmd != "" {
		cmd, cErr := option.NewProxySanitizedCmd(dto.ShadowedCmd)
		if cErr != nil {
			return nil, cErr
		}
		cs, csErr := option.NewProxyCommandSpec(cmd)
		if csErr != nil {
			return nil, csErr
		}
		return option.ComposeProxyRoute(jc, cs), nil
	}
	return jc, nil
}

func encodeControlPolicyDTO(c option.ControlPolicy) *ControlPolicyDTO {
	if c.IsUnset() {
		return nil
	}
	return &ControlPolicyDTO{
		Master:      c.Master().String(),
		Path:        c.Path().String(),
		LiteralPath: c.Path().IsLiteral(),
		Persist:     c.Persist().String(),
	}
}

func decodeControlPolicyDTO(dto *ControlPolicyDTO) (option.ControlPolicy, error) {
	if dto.LiteralPath && (strings.TrimSpace(dto.Path) == "" || strings.EqualFold(strings.TrimSpace(dto.Path), "none")) {
		return option.UnsetControlPolicy(), i18n.EF(option.ErrInvalidControlPolicy, i18n.KeyHostYAMLLiteralPathRequired)
	}
	cp := option.UnsetControlPolicy()
	if dto.Master != "" {
		m, err := option.ParseControlMasterMode(dto.Master)
		if err != nil {
			return option.UnsetControlPolicy(), err
		}
		cp = cp.WithMaster(m)
	}
	if dto.Path != "" {
		p, err := decodeControlPath(dto.Path, dto.LiteralPath)
		if err != nil {
			return option.UnsetControlPolicy(), err
		}
		cp = cp.WithPath(p)
	}
	if dto.Persist != "" {
		per, err := option.ParseControlPersist(dto.Persist)
		if err != nil {
			return option.UnsetControlPolicy(), err
		}
		cp = cp.WithPersist(per)
	}
	return cp, nil
}

func decodeControlPath(raw string, literal bool) (option.ControlPathSpec, error) {
	if literal {
		return option.NewLiteralControlPath(raw)
	}
	return option.ParseControlPath(raw)
}
