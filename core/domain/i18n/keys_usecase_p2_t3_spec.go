package i18n

// 本文件声明 ADR-020 Phase P2-T3（mcpruntime/tools 增强与 core/engine 门面封板）新增强类型 MessageID 常量。
const (
	KeyMCPTunnelRequestIDClosed MessageID = "mcp.tools.tunnel_request_id_closed" // 隧道幂等 request_id 对应句柄已关闭或到期需更换新标识
	KeyMCPTunnelRequestIDDrift  MessageID = "mcp.tools.tunnel_request_id_drift"  // 隧道幂等 request_id 复用但请求规格摘要发生漂移
	KeyMCPTunnelTTLClockMissing MessageID = "mcp.tools.tunnel_ttl_clock_missing" // 隧道 ttl_seconds 自动回收要求 Registry 注入 Clock
	KeyMCPFileLineRangeInvalid  MessageID = "mcp.tools.file_line_range_invalid"  // 文件行号范围切片 end_line 小于 start_line
	KeyMCPExecSpillWriteFailed  MessageID = "mcp.tools.exec_spill_write_failed"  // 本地命令输出制品写入 artifactRoot 失败
)
