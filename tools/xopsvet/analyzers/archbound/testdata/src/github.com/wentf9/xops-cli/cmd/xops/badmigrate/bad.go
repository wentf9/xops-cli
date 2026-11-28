package badmigrate

import (
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault" // want "架构边界违规"
	"github.com/wentf9/xops-cli/internal/migrate/transform"   // want "架构边界违规"
)

func Bad() {
	_ = legacyvault.Reader{}
	_ = transform.Plan{}
}
