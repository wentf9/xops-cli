package option

import (
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
	"github.com/wentf9/xops-cli/core/domain/option/optval"
)

// ComputePercentC 与 ComputeConnectionHash 计算 OpenSSH ssh_config(5) 协议级 %C 40 位小写十六进制 SHA-1 哈希（SHA1(%l%h%p%r%j)）；
// localHost、targetHost、user 必须非空且 port 位于 [1, 65535]，jumpHost 无跳板时可为空串。
func ComputePercentC(localHost, targetHost string, port uint16, user string) (string, error) {
	return ComputeConnectionHash(localHost, targetHost, port, user, "")
}

// ComputeConnectionHash 计算含可选末跳主机名的协议级 %C 连接哈希。
func ComputeConnectionHash(localHost, targetHost string, port uint16, user, jumpHost string) (string, error) {
	return optparse.ComputeConnectionHash(localHost, targetHost, port, user, jumpHost, ErrInvalidPercentInput)
}

// ExpandTokens 与 ExpandPathTokens 对 OpenSSH 模板执行确定性单遍 % token 展开；
// 非 %j 令牌字段为空均失败关闭，ExpandPathTokens 额外禁止非 %d 令牌注入路径分隔符或目录穿越段。
func ExpandTokens(template string, ctx TokenContext) (string, error) {
	return optparse.ExpandTokens(template, optparse.TokenInput(ctx), false, ErrInvalidPercentInput)
}

// ExpandPathTokens 对路径模板执行路径安全的单遍 % token 展开。
func ExpandPathTokens(template string, ctx TokenContext) (string, error) {
	return optparse.ExpandTokens(template, optparse.TokenInput(ctx), true, ErrInvalidPercentInput)
}

// ParseProxyCommandTemplate、ParseLocalCommandTemplate、ExpandProxyCommand 与 ExpandLocalCommand
// 为 ProxyCommand 与 LocalCommand 提供共享 E3/C2 两阶段零 Shell 解析与单词元单遍展开入口。
func ParseProxyCommandTemplate(c SanitizedCmd) (CommandTemplate, error) {
	return optval.ParseProxyCommandTemplateRaw(c.String())
}
func ParseLocalCommandTemplate(c SanitizedCmd) (CommandTemplate, error) {
	return optval.ParseLocalCommandTemplateRaw(c.String())
}
func ExpandProxyCommand(c SanitizedCmd, ctx TokenContext, env func(string) (string, bool)) ([]string, error) {
	return optval.ExpandProxyCommandRaw(c.String(), ctx, env)
}
func ExpandLocalCommand(c SanitizedCmd, ctx TokenContext, env func(string) (string, bool)) ([]string, error) {
	return optval.ExpandLocalCommandRaw(c.String(), ctx, env)
}
