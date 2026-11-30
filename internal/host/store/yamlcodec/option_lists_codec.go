package yamlcodec

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// AlgoPolicyDTO、PathListDTO、KnownHostsListDTO、CanonicalListDTO、EnvFilterDTO 与 EnvAssignmentDTO
// 为 YAML vNext version: 2 持久化 OpenSSH 算法列表、路径列表、已知主机列表、三态规范化列表与环境变量策略的强判别式 DTO。
type (
	//xops:dto
	AlgoPolicyDTO struct {
		Op     string   `yaml:"op"`
		Tokens []string `yaml:"tokens,omitempty"`
	}
	//xops:dto
	PathListDTO struct {
		State      string   `yaml:"state"`
		Items      []string `yaml:"items,omitempty"`
		Terminated bool     `yaml:"terminated,omitempty"`
	}
	//xops:dto
	KnownHostsListDTO struct {
		State string   `yaml:"state"`
		Items []string `yaml:"items,omitempty"`
	}
	//xops:dto
	CanonicalListDTO struct {
		State string   `yaml:"state"`
		Items []string `yaml:"items,omitempty"`
	}
	//xops:dto
	EnvFilterDTO struct {
		Clear []string `yaml:"clear,omitempty"`
		Added []string `yaml:"added,omitempty"`
	}
	//xops:dto
	EnvAssignmentDTO struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	}
)

func encodeAlgoPolicyDTO(p option.AlgoPolicy) *AlgoPolicyDTO {
	if p.IsUnset() {
		return nil
	}
	return &AlgoPolicyDTO{Op: p.Op().String(), Tokens: p.Tokens()}
}

// decodeAlgoPolicyDTO 严格校验算子判别式与逐项算法令牌，禁止在 exact 令牌中走私前导 +/-/^ 或内嵌逗号篡改策略语义。
func decodeAlgoPolicyDTO(dto *AlgoPolicyDTO) (option.AlgoPolicy, error) {
	op := strings.ToLower(strings.TrimSpace(dto.Op))
	if op == "unset" && len(dto.Tokens) == 0 {
		return option.UnsetAlgoPolicy(), nil
	}
	if len(dto.Tokens) == 0 {
		return option.UnsetAlgoPolicy(), i18n.EF(option.ErrInvalidAlgoPolicy, i18n.KeyHostYAMLAlgoMissingTokens, i18n.BoundStr("op", dto.Op))
	}
	spec, ok := map[string]struct {
		prefix string
		op     option.AlgoOp
	}{
		"exact":   {"", option.AlgoOpExact},
		"append":  {"+", option.AlgoOpAppend},
		"remove":  {"-", option.AlgoOpRemove},
		"prepend": {"^", option.AlgoOpPrepend},
	}[op]
	if !ok {
		return option.UnsetAlgoPolicy(), i18n.EF(option.ErrInvalidAlgoPolicy, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "algo.op"), i18n.BoundStr("value", dto.Op))
	}
	for _, tok := range dto.Tokens {
		if tok == "" || strings.TrimSpace(tok) != tok || strings.ContainsRune(tok, ',') ||
			tok[0] == '+' || tok[0] == '-' || tok[0] == '^' {
			return option.UnsetAlgoPolicy(), i18n.EF(option.ErrInvalidAlgoPolicy, i18n.KeyHostYAMLAlgoInvalidToken, i18n.BoundStr("token", tok))
		}
	}
	ap, err := option.ParseAlgoPolicy(spec.prefix + strings.Join(dto.Tokens, ","))
	if err != nil {
		return option.UnsetAlgoPolicy(), err
	}
	if ap.Op() != spec.op || len(ap.Tokens()) != len(dto.Tokens) {
		return option.UnsetAlgoPolicy(), i18n.EF(option.ErrInvalidAlgoPolicy, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "algo.op"), i18n.BoundStr("value", dto.Op))
	}
	return ap, nil
}

func encodePathListDTO(p option.PathList) *PathListDTO {
	if p.IsUnset() {
		return nil
	}
	return &PathListDTO{State: p.State().String(), Items: p.RawItems(), Terminated: p.Terminated()}
}

// decodePathListDTO 严格校验 state 判别式，state=set 下逐项经 option.ParsePathEntry 构造强类型列表，阻断 "none" 伪装或首尾空白走私。
func decodePathListDTO(dto *PathListDTO) (option.PathList, error) {
	st := strings.ToLower(strings.TrimSpace(dto.State))
	switch {
	case st == "unset" && len(dto.Items) == 0 && !dto.Terminated:
		return option.UnsetPathList(), nil
	case st == "disabled" && len(dto.Items) == 0:
		return option.DisabledPathList(), nil
	case st == "set" && len(dto.Items) > 0:
		entries, err := parseStrictSetPathEntries(dto.Items)
		if err != nil {
			return option.UnsetPathList(), err
		}
		pl, err := option.NewPathList(entries...)
		if err != nil {
			return option.UnsetPathList(), err
		}
		if dto.Terminated {
			pl = pl.Compose(option.DisabledPathList())
		}
		return pl, nil
	default:
		return option.UnsetPathList(), i18n.EF(option.ErrInvalidPathList, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "path_list.state"), i18n.BoundStr("value", dto.State))
	}
}

func encodeKnownHostsListDTO(k option.KnownHostsList) *KnownHostsListDTO {
	if k.IsUnset() {
		return nil
	}
	return &KnownHostsListDTO{State: k.State().String(), Items: k.RawItems()}
}

// decodeKnownHostsListDTO 严格校验 state 判别式，state=set 下逐项经 option.ParsePathEntry 构造强类型列表，阻断 "none" 伪装或首尾空白走私。
func decodeKnownHostsListDTO(dto *KnownHostsListDTO) (option.KnownHostsList, error) {
	st := strings.ToLower(strings.TrimSpace(dto.State))
	switch {
	case st == "unset" && len(dto.Items) == 0:
		return option.UnsetKnownHostsList(), nil
	case st == "disabled" && len(dto.Items) == 0:
		return option.DisabledKnownHostsList(), nil
	case st == "set" && len(dto.Items) > 0:
		entries, err := parseStrictSetPathEntries(dto.Items)
		if err != nil {
			return option.UnsetKnownHostsList(), err
		}
		return option.NewKnownHostsList(entries...)
	default:
		return option.UnsetKnownHostsList(), i18n.EF(option.ErrInvalidPathList, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "known_hosts.state"), i18n.BoundStr("value", dto.State))
	}
}

func parseStrictSetPathEntries(items []string) ([]option.PathEntry, error) {
	entries := make([]option.PathEntry, 0, len(items))
	for _, raw := range items {
		if strings.TrimSpace(raw) != raw {
			return nil, i18n.EF(option.ErrInvalidPathList, i18n.KeyHostYAMLPathItemInvalid, i18n.BoundStr("entry", raw))
		}
		entry, err := option.ParsePathEntry(raw)
		if err != nil {
			return nil, i18n.WrapS(option.ErrInvalidPathList, err, i18n.KeyHostYAMLPathItemInvalid, i18n.BoundStr("entry", raw))
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func encodeEnvFilterDTO(f option.EnvFilter) *EnvFilterDTO {
	if f.IsUnset() {
		return nil
	}
	return &EnvFilterDTO{Clear: f.ClearPatterns(), Added: f.Patterns()}
}

func decodeEnvFilterDTO(dto *EnvFilterDTO) (option.EnvFilter, error) {
	if len(dto.Clear) == 0 && len(dto.Added) == 0 {
		return option.UnsetEnvFilter(), nil
	}
	tokens := make([]string, 0, len(dto.Clear)+len(dto.Added))
	for _, c := range dto.Clear {
		if strings.HasPrefix(c, "-") {
			return option.UnsetEnvFilter(), i18n.EF(option.ErrInvalidEnvFilter, i18n.KeyHostYAMLEnvPatternPrefix, i18n.Str("field", "clear"), i18n.BoundStr("pattern", c))
		}
		tokens = append(tokens, "-"+c)
	}
	for _, a := range dto.Added {
		if strings.HasPrefix(a, "-") {
			return option.UnsetEnvFilter(), i18n.EF(option.ErrInvalidEnvFilter, i18n.KeyHostYAMLEnvPatternPrefix, i18n.Str("field", "added"), i18n.BoundStr("pattern", a))
		}
		tokens = append(tokens, a)
	}
	return option.ParseEnvFilterTokens(tokens)
}

func encodePreferredAuthsDTO(opt algebraic.Option[option.PreferredAuthList]) []string {
	pa, ok := opt.Get()
	if !ok {
		return nil
	}
	return pa.Methods()
}

func encodeEnvSetDTO(es option.EnvSet) []EnvAssignmentDTO {
	if es.IsUnset() {
		return nil
	}
	items := es.Items()
	out := make([]EnvAssignmentDTO, len(items))
	for i, it := range items {
		out[i] = EnvAssignmentDTO{Name: it.Name(), Value: it.Value()}
	}
	return out
}

func decodeEnvSetDTO(in []EnvAssignmentDTO) (option.EnvSet, error) {
	if len(in) == 0 {
		return option.UnsetEnvSet(), nil
	}
	seen := make(map[string]bool, len(in))
	items := make([]option.EnvAssignment, 0, len(in))
	for _, entry := range in {
		if seen[entry.Name] {
			return option.UnsetEnvSet(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLDuplicateField, i18n.Str("section", "options.set_env"), i18n.BoundStr("field", entry.Name))
		}
		a, err := option.NewEnvAssignment(entry.Name, entry.Value)
		if err != nil {
			return option.UnsetEnvSet(), err
		}
		seen[entry.Name] = true
		items = append(items, a)
	}
	return option.NewEnvSet(items...)
}

func encodeCanonicalDomainsDTO(d option.CanonicalDomains) *CanonicalListDTO {
	if d.IsUnset() {
		return nil
	}
	if d.IsDisabled() {
		return &CanonicalListDTO{State: "disabled"}
	}
	return &CanonicalListDTO{State: "set", Items: d.Items()}
}

// decodeCanonicalDomainsDTO 严格校验 state 判别式，无损还原 Unset / Disabled("none") / Set 三态，
// 阻断 state=set 下走私 "none" 或首尾空白域名。
func decodeCanonicalDomainsDTO(dto *CanonicalListDTO) (option.CanonicalDomains, error) {
	st := strings.ToLower(strings.TrimSpace(dto.State))
	switch {
	case st == "unset" && len(dto.Items) == 0:
		return option.UnsetCanonicalDomains(), nil
	case st == "disabled" && len(dto.Items) == 0:
		return option.DisabledCanonicalDomains(), nil
	case st == "set" && len(dto.Items) > 0:
		for _, raw := range dto.Items {
			if strings.TrimSpace(raw) != raw {
				return option.UnsetCanonicalDomains(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.canonical_domains"), i18n.BoundStr("value", raw))
			}
		}
		return option.NewCanonicalDomains(dto.Items...)
	default:
		return option.UnsetCanonicalDomains(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.canonical_domains.state"), i18n.BoundStr("value", dto.State))
	}
}

func encodeCanonicalizePermittedCNAMEsDTO(c option.CanonicalizePermittedCNAMEs) *CanonicalListDTO {
	if c.IsUnset() {
		return nil
	}
	if c.IsDisabled() {
		return &CanonicalListDTO{State: "disabled"}
	}
	return &CanonicalListDTO{State: "set", Items: c.RawItems()}
}

// decodeCanonicalizePermittedCNAMEsDTO 严格校验 state 判别式，无损还原 Unset / Disabled("none") / Set 三态，
// state=set 下逐项经 option.ParseCNAMEPermittedRule 校验，阻断 "none" 伪装或首尾空白规则。
func decodeCanonicalizePermittedCNAMEsDTO(dto *CanonicalListDTO) (option.CanonicalizePermittedCNAMEs, error) {
	st := strings.ToLower(strings.TrimSpace(dto.State))
	switch {
	case st == "unset" && len(dto.Items) == 0:
		return option.UnsetCanonicalizePermittedCNAMEs(), nil
	case st == "disabled" && len(dto.Items) == 0:
		return option.DisabledCanonicalizePermittedCNAMEs(), nil
	case st == "set" && len(dto.Items) > 0:
		rules := make([]option.CNAMEPermittedRule, 0, len(dto.Items))
		for _, raw := range dto.Items {
			if strings.TrimSpace(raw) != raw {
				return option.UnsetCanonicalizePermittedCNAMEs(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.canonicalize_permitted_cnames"), i18n.BoundStr("value", raw))
			}
			r, err := option.ParseCNAMEPermittedRule(raw)
			if err != nil {
				return option.UnsetCanonicalizePermittedCNAMEs(), err
			}
			rules = append(rules, r)
		}
		return option.NewCanonicalizePermittedCNAMEs(rules...)
	default:
		return option.UnsetCanonicalizePermittedCNAMEs(), i18n.EF(option.ErrInvalidOption, i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "options.canonicalize_permitted_cnames.state"), i18n.BoundStr("value", dto.State))
	}
}
