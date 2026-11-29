package optval

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// TokenContext 为 OpenSSH % token 纯字符串展开提供全部显式输入（零 os.Hostname / os/user 隐式访问）。
// 字段顺序与 optparse.TokenInput 严格同构；由父包 core/domain/option 经类型别名零破坏重导出。
type TokenContext struct {
	LocalHost    string // 本机完整主机名（%l，%L 取首个 '.' 之前前缀）
	TargetHost   string // 规范化远端目标主机名或 IP（%h）
	Port         uint16 // 目标 SSH 端口（%p，位于 [1, 65535]）
	RemoteUser   string // 远端用户名（%r，空时回退至 LocalUser）
	OriginalHost string // 原始主机或别名（%n，空时回退至 TargetHost）
	LocalUser    string // 本机用户名（%u）
	LocalUID     string // 本机数值 UID（%i）
	HomeDir      string // 本机用户主目录（%d）
	JumpHost     string // 活跃 ProxyJump 末跳无方括号规范主机名（%j，无跳板时为空串）
	TunnelDevice string // 本地 TUN/TAP 设备名（%T，仅 LocalCommand 放行；无 TUN 时由调用方传 "NONE"）
}

// CommandTemplate 表示经 E3/C2 阶段 1 引号感知分词、原始模板元字符拦截与行首裸 exec 剥离后的不可变命令模板；零值恒无效。
// 阶段 2（Expand / ExpandExecutable）对每个词元执行单遍无重叠展开，杜绝空格拆词与二次变量展开注入。
//
//xops:opaque
//xops:failclosed
type CommandTemplate struct {
	tokens     []optparse.CommandToken
	optionName string
	isLocal    bool
	valid      bool
}

// ParseProxyCommandTemplateRaw 执行 ProxyCommand 阶段 1 解析（强制 %hnpr 占位符白名单，拒绝 %T 与未加引号 Shell 元字符）。
func ParseProxyCommandTemplateRaw(raw string) (CommandTemplate, error) {
	t, err := optparse.ValidateSanitizedCmdWithTokens(raw, optparse.AllowedProxyCmdPercentTokens, ErrInvalidProxyRoute, ErrInvalidPercentInput)
	if err != nil {
		return CommandTemplate{}, err
	}
	toks, err := optparse.SplitCommandTemplate(t, "ProxyCommand", ErrInvalidProxyRoute)
	if err != nil {
		return CommandTemplate{}, err
	}
	return CommandTemplate{tokens: toks, optionName: "ProxyCommand", isLocal: false, valid: true}, nil
}

// ParseLocalCommandTemplateRaw 执行 LocalCommand 阶段 1 解析（强制可执行词元 argv[0] 禁止 %T，参数词元放行 %T，拒绝未加引号 Shell 元字符）。
func ParseLocalCommandTemplateRaw(raw string) (CommandTemplate, error) {
	t, err := optparse.ValidateLocalSanitizedCmd(raw, ErrInvalidOption, ErrInvalidPercentInput)
	if err != nil {
		return CommandTemplate{}, err
	}
	toks, err := optparse.SplitCommandTemplate(t, "LocalCommand", ErrInvalidOption)
	if err != nil {
		return CommandTemplate{}, err
	}
	if !optparse.ValidateCommandTokenPercents(toks[0], optparse.AllowedPathPercentTokens) {
		return CommandTemplate{}, domi18n.WrapS(ErrInvalidOption, ErrInvalidPercentInput, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "LocalCommand"))
	}
	return CommandTemplate{tokens: toks, optionName: "LocalCommand", isLocal: true, valid: true}, nil
}

// ExpandProxyCommandRaw 与 ExpandLocalCommandRaw 组合执行阶段 1 分词校验与阶段 2 单词元展开。
func ExpandProxyCommandRaw(raw string, ctx TokenContext, lookupEnv func(string) (string, bool)) ([]string, error) {
	tpl, err := ParseProxyCommandTemplateRaw(raw)
	if err != nil {
		return nil, err
	}
	return tpl.Expand(ctx, lookupEnv)
}
func ExpandLocalCommandRaw(raw string, ctx TokenContext, lookupEnv func(string) (string, bool)) ([]string, error) {
	tpl, err := ParseLocalCommandTemplateRaw(raw)
	if err != nil {
		return nil, err
	}
	return tpl.Expand(ctx, lookupEnv)
}

func (c CommandTemplate) IsValid() bool   { return c.valid && len(c.tokens) > 0 }
func (c CommandTemplate) IsZero() bool    { return !c.IsValid() }
func (c CommandTemplate) IsLocal() bool   { return c.valid && c.isLocal }
func (c CommandTemplate) TokenCount() int { return pickIf(c.IsValid(), len(c.tokens), 0) }

// Expand 执行 E3/C2 阶段 2，按单词元单遍无重叠语义展开全部词元并返回最终零 Shell argv 切片。
func (c CommandTemplate) Expand(ctx TokenContext, lookupEnv func(string) (string, bool)) ([]string, error) {
	if !c.IsValid() {
		return nil, ErrInvalidOption
	}
	baseErr := pickIf[error](c.isLocal, ErrInvalidOption, ErrInvalidProxyRoute)
	allowed := pickIf(c.isLocal, optparse.AllowedLocalCmdPercentTokens, optparse.AllowedProxyCmdPercentTokens)
	return optparse.ExpandCommandTokens(c.tokens, optparse.TokenInput(ctx), allowed, c.isLocal, lookupEnv, c.optionName, baseErr, ErrInvalidPercentInput)
}

// ExpandExecutable 仅展开阶段 1 词元 0（可执行文件），供外层安全门控在租约/TUN 就绪前解析并冻结绝对可执行路径（禁止 %T）。
func (c CommandTemplate) ExpandExecutable(ctx TokenContext, lookupEnv func(string) (string, bool)) (string, error) {
	if !c.IsValid() {
		return "", ErrInvalidOption
	}
	baseErr := pickIf[error](c.isLocal, ErrInvalidOption, ErrInvalidProxyRoute)
	if err := optparse.ValidateTokenInput(optparse.TokenInput(ctx), ErrInvalidPercentInput); err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	allowed := pickIf(c.isLocal, optparse.AllowedPathPercentTokens, optparse.AllowedProxyCmdPercentTokens)
	arg0, err := optparse.ExpandSingleCommandToken(c.tokens[0], optparse.TokenInput(ctx), allowed, false, lookupEnv, c.optionName, baseErr, ErrInvalidPercentInput)
	if err != nil {
		return "", err
	}
	if arg0 == "" {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", c.optionName))
	}
	return arg0, nil
}
