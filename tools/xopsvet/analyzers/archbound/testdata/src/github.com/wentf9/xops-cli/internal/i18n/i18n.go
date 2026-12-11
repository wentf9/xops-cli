package i18n

import (
	"bytes"
	"context"
	"io/fs"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

type Catalog struct {
	Dur algebraic.Duration
	N   *conc.Nursery
	TTL time.Duration
}

func Touch(ctx context.Context, fsys fs.FS, d time.Duration) []byte {
	_ = ctx
	_ = fsys
	_ = d
	once := sync.OnceValue(func() []byte { return bytes.Clone(nil) })
	return once()
}
