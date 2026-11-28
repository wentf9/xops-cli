//go:build linux

package secretservice

import (
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// WithLegacySecret 复用既有 osfs.DialUnixVerified D-Bus 安全通道，仅以只读方式按旧版属性
// {"xops-store": store, "xops-item": item} 检索历史凭据并在同步闭包内借出 *secret.SecretBox；
// 退出前无条件清零明文缓冲，严禁修改或删除旧条目。未找到条目返回同时匹配 ports.ErrNotFound 与 ports.ErrSecretNotFound 的错误。
//
//xops:syncclosure
//xops:borrowed
func (s *Store) WithLegacySecret(ctx context.Context, store, item string, fn func(box *secret.SecretBox) error) error {
	if err := s.checkLegacyArgs(ctx, store, item); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	raw, err := s.readRawByAttrs(ctx, LegacyAttributes(store, item))
	if err != nil {
		if errors.Is(err, ports.ErrSecretNotFound) {
			return domi18n.WrapSentinel(ports.ErrNotFound, err)
		}
		return err
	}
	defer clear(raw)
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

func (s *Store) checkLegacyArgs(ctx context.Context, store, item string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "secretservice.Store"))
	}
	if !isValidLegacyKey(store, item) {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
