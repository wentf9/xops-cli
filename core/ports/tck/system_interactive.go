package tck

// 本文件以类型别名与一行式委托保留交互式终端（TerminalPort）与操作员交互（InteractionPort）
// TCK 契约测试套件的公开 API；套件实现下沉至无环内部包 internal/tckinteract。

import (
	"testing"

	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckinteract"
)

// TerminalFixture 描述 TerminalPort 契约测试夹具（字段语义见 internal/tckinteract.TerminalFixture）。
type TerminalFixture = tckinteract.TerminalFixture

// InteractionFixture 描述 InteractionPort 契约测试夹具（字段语义见 internal/tckinteract.InteractionFixture）。
type InteractionFixture = tckinteract.InteractionFixture

// RunTerminalSuite 验证 TerminalPort 的孤儿进程组安全判定（INV-E1）、尺寸查询与原始终端作用域契约。
func RunTerminalSuite(t *testing.T, fx TerminalFixture) {
	t.Helper()
	tckinteract.RunTerminalSuite(t, fx)
}

// RunInteractionSuite 验证 InteractionPort 的确认、审批摘要绑定、文本输入与受管 SecretBox 机密采集契约。
// 严格遵循 ADR-011 / Plan §4.6：PromptSecret 的 secret.WithBytes 内嵌于 t.Run，零 box.Use 明文消费。
func RunInteractionSuite(t *testing.T, fx InteractionFixture) {
	t.Helper()
	tckinteract.RunInteractionSuite(t, fx)
}
