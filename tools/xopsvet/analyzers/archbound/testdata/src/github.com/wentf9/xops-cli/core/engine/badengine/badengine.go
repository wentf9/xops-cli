package badengine

import (
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools" // want "架构边界违规：core/engine 仅允许导入 core/internal/mcpruntime 根门面，禁止穿透导入 \"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools\""
	"github.com/wentf9/xops-cli/core/internal/sim"              // want "架构边界违规：当前层禁止导入 \"github.com/wentf9/xops-cli/core/internal/sim\""
	"github.com/wentf9/xops-cli/core/ports/tck"                 // want "架构边界违规：当前层禁止导入 \"github.com/wentf9/xops-cli/core/ports/tck\""
)

var (
	_ = tools.DecodeWireText
	_ sim.SimFS
	_ = tck.CheckRootFS
)
