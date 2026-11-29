package i18n

// 本文件声明 ADR-019 Phase S3-T3（automation / mcpruntime / engine）新增强类型 MessageID 常量。
const (
	KeyUCAutoForwardAgentDisallowed MessageID = "uc.auto.forward_agent_disallowed"           // 自动化/Playbook 路径禁止显式启用 Agent 转发
	KeyMCPTunnelRevDynamicForbid    MessageID = "mcp.tools.tunnel_reverse_dynamic_forbidden" // MCP 物理禁止 -R 反向动态 SOCKS5 转发
	KeyMCPTunnelUnixRootMissing     MessageID = "mcp.tools.tunnel_unix_root_missing"         // MCP -L/-D 本地 Unix 转发缺少受控沙箱根目录配置
	KeyMCPTunnelUnixOutsideRoot     MessageID = "mcp.tools.tunnel_unix_outside_root"         // MCP -L/-D 本地 Unix 绑定路径超出受控沙箱目录边界
	KeyMCPFeatureForbidden          MessageID = "mcp.tools.feature_forbidden"                // MCP 运行时物理禁止该高危特性
	KeyEngineNativeMuxDenied        MessageID = "engine.native_mux_denied"                   // 引擎策略拒绝入站原生 OpenSSH Mux 请求
)
