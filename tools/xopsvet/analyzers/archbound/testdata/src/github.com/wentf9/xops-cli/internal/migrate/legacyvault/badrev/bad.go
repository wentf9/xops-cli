package badrev

import (
	"github.com/wentf9/xops-cli/core/engine"                // want "架构边界违规"
	"github.com/wentf9/xops-cli/internal/entry/cli"         // want "架构边界违规"
	"github.com/wentf9/xops-cli/internal/migrate/transform" // want "架构边界违规"
)

func Bad() {
	_ = engine.Engine{}
	_ = cli.CLI{}
	_ = transform.Plan{}
}
