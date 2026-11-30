package engine

import (
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/gate"
)

// Engine 构造与 MCP 派生公开配置规格（定义下沉至 internal/assembly，此处类型别名零拷贝重导出）。
type (
	// GuardrailConfig 描述 Engine 内部能力门控（gate.GuardrailPolicy）的公开构造规格；
	// 所有时长字段统一使用 algebraic.Duration，零值默认触发失败关闭校验。
	GuardrailConfig = assembly.GuardrailConfig
	// Config 定义 Engine 的全显式依赖注入配置（零全局单例、零隐式 OS/环境变量读取）。
	Config = assembly.Config
	// MCPConfig 定义从 Engine 派生 MCPServer 时的安全传输与沙箱参数（物理零 OperatorReadFS）。
	MCPConfig = assembly.MCPConfig
	// DialContextFunc 定义底层网络拨号函数签名。
	DialContextFunc = assembly.DialContextFunc
	// RemoteFSFunc 定义外置自定义/仿真传输的远端文件系统工厂签名：仅接收协议无关的 ports.TransportConn
	// （不可访问未导出 *ssh.Client），专用于自定义或仿真 Dialer 覆写；真实 sshnet/sftp 已在装配期直接注入 sftp.Open。
	RemoteFSFunc = assembly.RemoteFSFunc
)

// DefaultGuardrailConfig 返回遵循 RFC §4.2 的推荐默认护栏配置。
func DefaultGuardrailConfig() GuardrailConfig {
	return GuardrailConfig{ApprovalThreshold: security.RiskModerate, NoElicitFallback: NoElicitFallbackDeny, ProtectedPatterns: gate.StrictDefaultProtectedPatterns()}
}
