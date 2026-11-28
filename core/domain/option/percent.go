package option

import "github.com/wentf9/xops-cli/core/domain/option/internal/optparse"

// TokenContext 为 OpenSSH % token 纯字符串展开提供全部显式输入（零 os.Hostname / os/user 隐式访问）。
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
}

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
