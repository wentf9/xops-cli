package transform

import (
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
)

type Plan struct {
	Vault legacyvault.Reader
}

func Touch() {
	_ = conc.Nursery{}
	_ = osfs.LocalFS{}
	_ = sys.HostSys{}
	_ = i18n.Catalog{}
}
