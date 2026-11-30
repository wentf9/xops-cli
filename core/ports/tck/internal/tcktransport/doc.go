// Package tcktransport 承载 core/ports/tck 中 DialerPort / TransportConn / RemoteSession 与 MuxSocketPort
// 出站端口的 TCK 契约测试套件实现（ADR-020 P0-T1 结构化预拆分自 tck/transport.go 与 tck/openssh_compat.go）。
//
// 本包仅由 core/ports/tck 以类型别名与一行式委托对外暴露，外部调用方须继续导入精确的 core/ports/tck；
// 严禁反向导入 core/ports/tck，通用断言与确定性夹具统一取自 internal/tckutil；并发契约统一经 core/conc 驱动（0 裸 go）。
package tcktransport
