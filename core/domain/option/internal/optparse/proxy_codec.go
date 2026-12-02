package optparse

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// HopParts 承载单个已校验 ProxyJump 跳板目标的规范化拆解字段。
type HopParts struct {
	User, Host, Raw string
	Port            uint16
}

// ParseManagedOriginalHostRaw 校验并构造已命中托管资产索引的节点/主机符号名原始主机规格：
// 统一复用 ParseOriginalHostRaw（其与 invgraph 共享单一权威字符集边界，对短十进制编号别名如 "2"/"39"/"10039" 恒返回 CanonicalHost=None）。
func ParseManagedOriginalHostRaw(raw string, baseErr error) (string, algebraic.Option[netaddr.CanonicalHost], error) {
	return ParseOriginalHostRaw(raw, baseErr)
}

// ParseOriginalHostRaw 校验并规范化原始主机名、IP 或 OpenSSH 别名，同时返回可选的 CanonicalHost。
func ParseOriginalHostRaw(raw string, baseErr error) (string, algebraic.Option[netaddr.CanonicalHost], error) {
	var none algebraic.Option[netaddr.CanonicalHost]
	if raw == "" || len(raw) > MaxTokenLen || HasAnySpaceOrControl(raw) {
		return "", none, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "original_host"), domi18n.BoundStr("value", raw))
	}
	if ch, err := netaddr.ParseCanonicalHost(raw); err == nil && ch.IsIP() {
		return ch.String(), algebraic.Some(ch), nil
	}
	h, err := ParsePlainHostOrAlias(raw, raw, baseErr)
	if err != nil {
		return "", none, err
	}
	if ch, err := netaddr.ParseCanonicalHost(h); err == nil {
		return h, algebraic.Some(ch), nil
	}
	return h, none, nil
}

// ValidateSanitizedCmd 校验单行命令模板的字符集与 INV-D4 基础占位符白名单（不含 %T）。
func ValidateSanitizedCmd(raw string, baseErr, percentErr error) (string, error) {
	return ValidateSanitizedCmdWithTokens(raw, AllowedPathPercentTokens, baseErr, percentErr)
}

// ValidateSanitizedCmdWithTokens 按指定 % 占位符白名单校验单行命令模板（LocalCommand 专属请使用 ValidateLocalSanitizedCmd）。
func ValidateSanitizedCmdWithTokens(raw, allowedPercent string, baseErr, percentErr error) (string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(t) > MaxCmdLen || IsNoneKeyword(t) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "command"))
	}
	if err := ValidateTemplateTokens(t, allowedPercent, false, percentErr); err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	return t, nil
}

// ValidateLocalSanitizedCmd 校验 LocalCommand 单行命令模板：
// 核验引号/反斜杠词法与非空可执行词元，并在剥离行首裸 exec 后严格禁止可执行词元 argv[0] 含 %T（满足 ADR-019 C2），
// 参数词元 argv[1:] 放行 LocalCommand 专属的 %T。
func ValidateLocalSanitizedCmd(raw string, baseErr, percentErr error) (string, error) {
	t, err := ValidateSanitizedCmdWithTokens(raw, AllowedLocalCmdPercentTokens, baseErr, percentErr)
	if err != nil {
		return "", err
	}
	toks, err := TokenizeCommand(t, "LocalCommand", false, baseErr)
	if err != nil {
		return "", err
	}
	toks, err = finalizeCommandTokens(toks, "LocalCommand", baseErr)
	if err != nil {
		return "", err
	}
	if !ValidateCommandTokenPercents(toks[0], AllowedPathPercentTokens) {
		return "", domi18n.WrapS(baseErr, percentErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "LocalCommand"))
	}
	return t, nil
}

// TrimProxyDirective 校验非空代理指令并识别 "none" 关键字。
func TrimProxyDirective(raw, name string, baseErr error) (string, bool, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return "", false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", name), domi18n.BoundStr("value", raw))
	}
	return t, IsNoneKeyword(t), nil
}

// ParseProxyJumpDirective 解析 ProxyJump 指令文本（"none" 或逗号分隔的跳板列表）。
func ParseProxyJumpDirective(raw string, baseErr, invalidOptErr error) (isNone bool, hops []HopParts, err error) {
	t, none, err := TrimProxyDirective(raw, "ProxyJump", baseErr)
	if err != nil || none {
		return none, nil, err
	}
	for part := range strings.SplitSeq(t, ",") {
		u, h, canon, port, pErr := ParseHopTargetRaw(part, baseErr, invalidOptErr)
		if pErr != nil {
			return false, nil, pErr
		}
		hops = append(hops, HopParts{User: u, Host: h, Raw: canon, Port: port})
	}
	return false, hops, nil
}

// ValidateAlgoSets 校验 EffectivePolicy 的四组算法切片非空且全部合法。
func ValidateAlgoSets(raw [4][]string, invalidAlgoErr, emptyAlgoErr error) ([4][]string, error) {
	var sets [4][]string
	for i, s := range raw {
		list, err := ValidateAlgoSlice(s, false, invalidAlgoErr)
		if err != nil {
			return sets, err
		}
		if len(list) == 0 {
			return sets, emptyAlgoErr
		}
		sets[i] = list
	}
	return sets, nil
}

// DecodeAlgoOpCode 校验并解析 JSON wire 中的算法算子名称。
func DecodeAlgoOpCode(op string, tokenCount int, baseErr error) (uint8, error) {
	if op == "unset" && tokenCount == 0 {
		return AlgoOpUnset, nil
	}
	code, ok := map[string]uint8{"exact": AlgoOpExact, "append": AlgoOpAppend, "remove": AlgoOpRemove, "prepend": AlgoOpPrepend}[op]
	if !ok || tokenCount == 0 {
		return AlgoOpUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "op"), domi18n.BoundStr("value", op))
	}
	return code, nil
}

// DecodePathStateCode 校验路径集合 JSON wire 状态字段，返回规范 PathList* 状态码。
func DecodePathStateCode(state string, itemCount int, terminated, allowTerminated bool, baseErr error) (uint8, error) {
	if !allowTerminated && terminated {
		return PathListUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "terminated"))
	}
	switch {
	case state == "unset" && itemCount == 0 && !terminated:
		return PathListUnset, nil
	case state == "disabled" && itemCount == 0:
		return PathListDisabled, nil
	case state == "set" && itemCount > 0:
		return PathListSet, nil
	}
	return PathListUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "state"), domi18n.BoundStr("value", state))
}

// ValidateOctalMask 校验 StreamLocalBindMask 八进制值域（0000..0777）。
func ValidateOctalMask(mask uint32, baseErr error) error {
	if mask > 0o777 {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldRange, domi18n.Str("field", "stream_local_bind_mask"), domi18n.Uint64("value", uint64(mask)), domi18n.Int("min", 0), domi18n.Int("max", 0o777))
	}
	return nil
}

// ValidateTunnelUnits 校验 TunnelDevice 的本地与远端隧道单元号范围（0..TunnelIDAny）。
func ValidateTunnelUnits(localUnit, remoteUnit uint32, baseErr error) error {
	if localUnit > TunnelIDAny || remoteUnit > TunnelIDAny {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tunnel_device"))
	}
	return nil
}

// AlgoPolicyWire、EnvFilterWire 与 ControlPolicyWire 为对应选项值对象的 JSON/v2 wire 结构。
type (
	AlgoPolicyWire struct {
		Op     string   `json:"op"`
		Tokens []string `json:"tokens,omitzero"`
	}
	EnvFilterWire struct {
		Clear []string `json:"clear,omitzero"`
		Added []string `json:"added,omitzero"`
	}
	ControlPolicyWire struct {
		Master      string `json:"master,omitzero"`
		Path        string `json:"path,omitzero"`
		LiteralPath bool   `json:"literal_path,omitzero"`
		Persist     string `json:"persist,omitzero"`
	}
)
