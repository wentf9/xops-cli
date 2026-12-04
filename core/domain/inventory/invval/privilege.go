package invval

import (
	"encoding/json/jsontext"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
)

const (
	// MaxPrivilegePromptPatternBytes 表示持久化提权策略自定义口令提示正则的最大字节长度（256B）。
	MaxPrivilegePromptPatternBytes = invgraph.MaxPrivilegePromptPatternBytes

	privilegePolicyDomainTag = "xops.inventory.privilege_policy.v1"
)

// PrivilegePolicyKind 标识节点与 Playbook 的持久化提权策略方法；零值 PrivilegePolicyInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type PrivilegePolicyKind uint8

const (
	PrivilegePolicyInvalid PrivilegePolicyKind = iota // 无效提权方式（零值失败关闭）
	PrivilegePolicyNone                               // 显式关闭提权（none）
	PrivilegePolicySudo                               // POSIX sudo 提权（采用随机 -p 封套，禁止自定义提示正则）
	PrivilegePolicySu                                 // POSIX su 提权（允许可选自定义口令提示正则）
	PrivilegePolicyDoas                               // OpenBSD/Linux doas 提权（允许可选自定义口令提示正则）
	PrivilegePolicyAuto                               // 运行期自动探测可用提权工具（禁止自定义提示正则）
)

// ParsePrivilegePolicyKind 严格解析规范小写提权策略文本（none/sudo/su/doas/auto）。
func ParsePrivilegePolicyKind(raw string) (PrivilegePolicyKind, error) {
	return invgraph.ParseEnumByName(raw, PrivilegePolicyNone, PrivilegePolicyAuto, PrivilegePolicyInvalid, PrivilegePolicyKind.String, ErrInvalidNode)
}

func (k PrivilegePolicyKind) IsValid() bool {
	return k >= PrivilegePolicyNone && k <= PrivilegePolicyAuto
}
func (k PrivilegePolicyKind) IsZero() bool { return k == PrivilegePolicyInvalid }

// AllowsPromptPattern 报告该提权方式是否允许声明自定义口令提示正则表达式（仅 su 与 doas 允许）。
func (k PrivilegePolicyKind) AllowsPromptPattern() bool {
	return k == PrivilegePolicySu || k == PrivilegePolicyDoas
}

// AllowsLoginPasswordFallback 报告该具体持久化提权方式是否验证当前登录用户口令，
// 从而允许在未配置独立提权凭据时自动复用节点登录密码（仅 sudo 与 doas 允许；su 认证目标用户口令，严禁复用）。
func (k PrivilegePolicyKind) AllowsLoginPasswordFallback() bool {
	return k == PrivilegePolicySudo || k == PrivilegePolicyDoas
}
func (k PrivilegePolicyKind) String() string {
	return invgraph.EnumName(uint8(k), "invalid", "invalid", "none", "sudo", "su", "doas", "auto")
}
func (k PrivilegePolicyKind) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, k.IsValid(), k.String(), ErrInvalidNode)
}
func (k PrivilegePolicyKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *PrivilegePolicyKind) UnmarshalText(text []byte) error {
	return unmarshalText(k, text, ParsePrivilegePolicyKind)
}

// PrivilegePolicySpec 是构造不可变 PrivilegePolicy 的显式入参规格。
type PrivilegePolicySpec struct {
	Method         PrivilegePolicyKind
	NonInteractive bool
	PromptPattern  algebraic.Option[string]
}

// PrivilegePolicy 表示不可变持久化提权策略值对象（零值失败关闭，经 //xops:canonicalhash 校验全字段覆盖）。
//
// 构造期强制约束：
//   - 仅 su/doas 允许配置非空 PromptPattern（须为合法 Go RE2 正则且长度 <= 256B）；
//   - none/sudo/auto 配置 PromptPattern 一律失败关闭；
//   - method=none 与 non_interactive=true 互斥并失败关闭。
//
//xops:opaque
//xops:failclosed
//xops:canonicalhash
type PrivilegePolicy struct {
	method         PrivilegePolicyKind
	nonInteractive bool
	promptPattern  algebraic.Option[string]
	valid          bool
}

// NewPrivilegePolicy 校验提权方式、非交互标记与可选自定义提示正则并构造不可变 PrivilegePolicy。
func NewPrivilegePolicy(spec PrivilegePolicySpec) (PrivilegePolicy, error) {
	if !spec.Method.IsValid() {
		return PrivilegePolicy{}, domi18n.EF(ErrInvalidNode, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege.method"))
	}
	if spec.Method == PrivilegePolicyNone && spec.NonInteractive {
		return PrivilegePolicy{}, domi18n.EF(ErrInvalidNode, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "privilege.none"), domi18n.Str("second", "non_interactive"))
	}
	if pat, hasPat := spec.PromptPattern.Get(); hasPat {
		if !spec.Method.AllowsPromptPattern() {
			return PrivilegePolicy{}, domi18n.EF(ErrInvalidNode, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", spec.Method.String()), domi18n.Str("second", "prompt_pattern"))
		}
		if _, err := invgraph.CompileBoundedRegexMax(pat, true, MaxPrivilegePromptPatternBytes, ErrInvalidNode); err != nil {
			return PrivilegePolicy{}, err
		}
	}
	return PrivilegePolicy{
		method:         spec.Method,
		nonInteractive: spec.NonInteractive,
		promptPattern:  spec.PromptPattern,
		valid:          true,
	}, nil
}

// IsValid 报告 PrivilegePolicy 是否满足全部结构化不变量；零值恒返回 false。
func (p PrivilegePolicy) IsValid() bool {
	if !p.valid || !p.method.IsValid() || (p.method == PrivilegePolicyNone && p.nonInteractive) {
		return false
	}
	pat, hasPat := p.promptPattern.Get()
	return !hasPat || (p.method.AllowsPromptPattern() && pat != "" && len(pat) <= MaxPrivilegePromptPatternBytes)
}
func (p PrivilegePolicy) IsZero() bool { return !p.IsValid() }
func (p PrivilegePolicy) Method() PrivilegePolicyKind {
	return pickIf(p.IsValid(), p.method, PrivilegePolicyInvalid)
}
func (p PrivilegePolicy) NonInteractive() bool { return p.IsValid() && p.nonInteractive }
func (p PrivilegePolicy) PromptPattern() algebraic.Option[string] {
	return pickIf(p.IsValid(), p.promptPattern, algebraic.None[string]())
}
func (p PrivilegePolicy) Equal(o PrivilegePolicy) bool {
	return p.IsValid() && o.IsValid() &&
		p.method == o.method &&
		p.nonInteractive == o.nonInteractive &&
		algebraic.EqualOption(p.promptPattern, o.promptPattern)
}

// WriteCanonical 以零反射、长度前缀与域分离方式写入 PrivilegePolicy 全字段规范字节流（受 digestcover 校验）。
func (p PrivilegePolicy) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !p.valid || !p.IsValid() {
		return ErrInvalidNode
	}
	enc := invgraph.NewCanonicalEncoder(w)
	enc.WriteString(privilegePolicyDomainTag)
	enc.WriteUint8(uint8(p.method))
	enc.WriteUint8(pickIf[uint8](p.nonInteractive, 1, 0))
	pat, hasPat := p.promptPattern.Get()
	enc.WriteUint8(pickIf[uint8](hasPat, 1, 0))
	if hasPat {
		enc.WriteString(pat)
	}
	return enc.Err()
}

type privilegePolicyWire struct {
	Method         PrivilegePolicyKind      `json:"method"`
	NonInteractive bool                     `json:"non_interactive,omitzero"`
	PromptPattern  algebraic.Option[string] `json:"prompt_pattern,omitzero"`
}

// MarshalJSONTo 为 PrivilegePolicy 提供值接收者 Go 1.27 JSON/v2 确定性编码；零值失败关闭。
func (p PrivilegePolicy) MarshalJSONTo(enc *jsontext.Encoder) error {
	return invgraph.MarshalValidWire(enc, p.IsValid(), ErrInvalidNode, privilegePolicyWire{
		Method:         p.method,
		NonInteractive: p.nonInteractive,
		PromptPattern:  p.promptPattern,
	})
}

// UnmarshalJSONFrom 为 PrivilegePolicy 提供严格失败关闭 JSON/v2 解码，拒绝 null、未知字段与非法策略组合。
func (p *PrivilegePolicy) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONStrict(p, dec, ErrInvalidNode, func(w privilegePolicyWire) (PrivilegePolicy, error) {
		return NewPrivilegePolicy(PrivilegePolicySpec(w))
	})
}
