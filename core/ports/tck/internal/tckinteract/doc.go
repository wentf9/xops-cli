// Package tckinteract 承载 core/ports/tck 中交互式终端（TerminalPort）与操作员交互（InteractionPort）
// 出站端口的 TCK 契约测试套件实现（ADR-020 P0-T1 结构化预拆分自 tck/system_interactive.go 与 tck/openssh_compat.go）。
//
// 本包仅由 core/ports/tck 以类型别名与一行式委托对外暴露，外部调用方须继续导入精确的 core/ports/tck；
// 严禁反向导入 core/ports/tck，通用断言与确定性夹具统一取自 internal/tckutil。
// 机密采集契约严守零明文消费：secret.WithBytes 均内嵌于单个 t.Run 回调，零 box.Use 调用。
package tckinteract
