package wincred

import (
	"context"
	"errors"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// LegacyTargetName 为旧版 XOps 构造 Windows Credential Manager 历史目标名（"xops:<store>/<item>"）；
// 若 store 或 item 为空或含 NUL 字节则返回空串。
func LegacyTargetName(store, item string) string {
	if !isValidLegacyKey(store, item) {
		return ""
	}
	return targetPrefix + store + "/" + item
}

// WithLegacySecret 仅以只读方式按旧版 TargetName（"xops:<store>/<item>"）调用 CredReadW 检索历史凭据，
// 并在同步闭包内借出 *secret.SecretBox（退出前无条件清零）；严禁修改或删除旧条目。
// 非 Windows 平台默认后端返回 ports.ErrUnsupported；未找到条目返回同时匹配 ports.ErrNotFound 与 ports.ErrSecretNotFound 的错误。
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
	raw, err := s.backend.Read(LegacyTargetName(store, item))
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
	if s == nil || !s.valid || s.backend == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "wincred.Store"))
	}
	if !isValidLegacyKey(store, item) {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}

func isValidLegacyKey(store, item string) bool {
	return store != "" && item != "" &&
		!strings.ContainsRune(store, 0) && !strings.ContainsRune(item, 0)
}
