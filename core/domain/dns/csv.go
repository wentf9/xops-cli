package dns

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// SplitServerSpecsCSV 按逗号严格切分 DNS 服务器规格 CSV 文本（如 --dns-server 或 XOPS_DNS_SERVERS）：
// 去除每段首尾空白；若原始文本为空/纯空白或任一逗号分段去除空白后为空
// （如 ""、","、",1.1.1.1"、"1.1.1.1,"、"1.1.1.1,,8.8.8.8"），立即失败关闭返回包装 ErrInvalidServer 的错误。
func SplitServerSpecsCSV(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, invalidServerErr(raw)
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			return nil, invalidServerErr(raw)
		}
		out = append(out, s)
	}
	return out, nil
}

// ParseServerSpecsCSV 按逗号严格切分并逐项校验解析 DNS 服务器规格 CSV 文本。
// 若存在空段或任意非法服务器规格，立即失败关闭返回包装 ErrInvalidServer 的错误。
func ParseServerSpecsCSV(raw string) ([]ServerSpec, error) {
	items, err := SplitServerSpecsCSV(raw)
	if err != nil {
		return nil, err
	}
	specs := make([]ServerSpec, 0, len(items))
	for _, item := range items {
		spec, err := ParseServerSpec(item)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// ParseServerSpecList 校验并解析多来源（如多次传入的 CLI --dns-server 或环境变量切片）DNS 服务器规格列表：
// 拒绝空切片或任一项含空段/非法规格；所有错误统一包装为同时匹配 ErrInvalidConfig 与 ErrInvalidServer。
func ParseServerSpecList(rawItems []string) ([]ServerSpec, error) {
	if len(rawItems) == 0 {
		return nil, domi18n.WrapSentinel(ErrInvalidConfig, invalidServerErr(""))
	}
	specs := make([]ServerSpec, 0, len(rawItems))
	for _, raw := range rawItems {
		parsed, err := ParseServerSpecsCSV(raw)
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidConfig, err)
		}
		specs = append(specs, parsed...)
	}
	return specs, nil
}

// WithOverrideServerSpecs 以已校验的强类型 ServerSpec 列表覆盖全局配置，并清空静态分流 Routes，
// 确保显式运行期覆盖对全部域名一致生效而不被静态路由静默拦截。
// 严格失败关闭：要求接收者 Config 有效、specs 非空且全部成员均有效（保序去重且受 MaxConfiguredServers 限制）。
func (c Config) WithOverrideServerSpecs(specs []ServerSpec) (Config, error) {
	if !c.IsValid() {
		return Config{}, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_config"))
	}
	validSpecs, err := validateAndDedupServers(specs, true, ErrInvalidConfig, "dns.servers")
	if err != nil {
		return Config{}, err
	}
	return NewConfig(ConfigSpec{
		Servers:          validSpecs,
		Routes:           nil,
		SearchDomains:    c.SearchDomains(),
		Timeout:          algebraic.Some(c.Timeout()),
		FallbackToSystem: c.FallbackToSystem(),
		TrustAD:          c.TrustAD(),
	})
}
