package i18n

// 本文件声明 ADR-019 Phase S3-T2（core/internal/usecase/session/**）新增强类型 MessageID 常量。
const (
	KeyUCSessEscapeDisconnected     MessageID = "uc.session.escape_disconnected"              // 交互会话因本地转义序列断开
	KeyUCSessForwardAgentDisallowed MessageID = "uc.session.forward_agent_disallowed"         // 安全策略禁止 SSH Agent 转发
	KeyUCSessForwardAgentNoIdentity MessageID = "uc.session.forward_agent_no_identity"        // IdentityAgent 禁用时无法启用 Agent 转发
	KeyUCSessLocalCmdExecNotAbs     MessageID = "uc.session.local_command_exec_not_abs"       // LocalCommand 可执行程序须解析为绝对路径
	KeyUCSessLocalCmdBlocked        MessageID = "uc.session.local_command_blocked"            // 展开后的 LocalCommand 命中命令黑名单
	KeyUCSessLocalCmdBadTunnelDev   MessageID = "uc.session.local_command_invalid_tunnel_dev" // LocalCommand 展开的 TUN 设备名非法
	KeyUCSessStdioTargetInvalid     MessageID = "uc.session.stdio_target_invalid"             // -W 标准流转发目标主机端口无效
	KeyUCSessSubsystemInvalid       MessageID = "uc.session.subsystem_invalid"                // SSH 子系统名称无效
)
