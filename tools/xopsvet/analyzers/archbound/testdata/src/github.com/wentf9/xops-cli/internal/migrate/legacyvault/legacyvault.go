package legacyvault

import (
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type Reader struct {
	FS  ports.ScopedRootFS
	Dur algebraic.Duration
}

func Touch() {
	_ = conc.Nursery{}
	_ = osfs.LocalFS{}
	_ = sys.HostSys{}
	_ = i18n.Catalog{}
}
