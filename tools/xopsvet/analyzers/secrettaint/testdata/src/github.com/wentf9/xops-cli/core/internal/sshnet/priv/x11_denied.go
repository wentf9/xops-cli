package priv

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func badPrivLayerCannotUseX11DisplayWrite(ctx context.Context, binding ports.X11SessionBinding) error {
	localConn, err := binding.DialDisplay(ctx)
	if err != nil {
		return err
	}
	return binding.WithRealAuthData(func(box *secret.SecretBox) error {
		return box.Use(func(plain []byte) error {
			_, _ = localConn.Write(plain) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			return nil
		})
	})
}
