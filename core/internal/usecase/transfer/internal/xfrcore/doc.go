// Package xfrcore 承载 core/internal/usecase/transfer 的无 Service 状态内部核心（ADR-007 / ADR-016 / ADR-020 P0-T1 零语义预拆分）：
// 不可变哨兵错误与限流常量、通用纯函数、受权事件发射器、活跃受管句柄表、双代 Journal 恢复裁决、
// SCP 递归计划遍历与并行分片引擎、本地 ScopedRootFS 原子落盘辅助及远端原子补丁文本替换。
//
// 本包全部能力经显式参数注入，不持有 transfer.Service；父包 transfer 经类型别名、哨兵重导出与薄包装
// 保持对 core/engine 与 core/internal/mcpruntime 暴露的 API 100% 不变。
package xfrcore
