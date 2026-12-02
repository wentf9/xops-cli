// Package simstate 为 core/internal/sim 仿真树提供零仓内仿真依赖的纯内存状态内核与纯函数辅助：
// 确定性虚拟时钟内核（ClockCore/ClockTimer）、审计进程锁账本与 O(1) 崩溃对账（AuditLedger）、
// 按代分区的传输 Journal WAL 引擎（JournalMap），以及资产图深拷贝（CloneGraph）、
// 含可选 SyncSource 的 CSV 资产导入、确定性仿真签名与主机信任结论构造等无状态辅助函数。
//
// 依赖约束：本包仅依赖 core/domain/** 与 core/ports，禁止反向导入 sim、simports 与 memtree，
// 以保证 sim -> simports -> memtree 既有无环拓扑不变（ADR-020 P0-T1 零语义结构预拆分）。
package simstate
