package keychain

import (
	"context"
	"errors"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// macOS Security.framework 常用 OSStatus 状态码常量（供原生调用与跨平台诊断映射共享）。
const (
	ErrSecSuccess               int32 = 0
	ErrSecAuthFailed            int32 = -25293
	ErrSecDuplicateItem         int32 = -25299
	ErrSecItemNotFound          int32 = -25300
	ErrSecInteractionNotAllowed int32 = -25308
)

// LegacySlotStatus 表示 macOS Keychain 旧槽位只读核验诊断结果；零值 LegacySlotStatusInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type LegacySlotStatus uint8

const (
	// LegacySlotStatusInvalid 表示未初始化或无法判定的无效核验状态（零值失败关闭）。
	LegacySlotStatusInvalid LegacySlotStatus = iota
	// LegacySlotStatusFound 表示旧槽位存在且当前二进制有权在无交互模式下只读访问。
	LegacySlotStatusFound
	// LegacySlotStatusNotFound 表示旧槽位不存在（errSecItemNotFound / -25300）。
	LegacySlotStatusNotFound
	// LegacySlotStatusAuthFailed 表示旧槽位触发签名/CDHash/ACL 认证失败（errSecAuthFailed / -25293）。
	LegacySlotStatusAuthFailed
	// LegacySlotStatusInteractionNotAllowed 表示禁用交互弹窗时被系统 ACL 拦截（errSecInteractionNotAllowed / -25308）。
	LegacySlotStatusInteractionNotAllowed
)

// IsValid 报告核验状态是否为合法非零诊断值。
func (s LegacySlotStatus) IsValid() bool {
	return s >= LegacySlotStatusFound && s <= LegacySlotStatusInteractionNotAllowed
}

// String 返回核验状态的规范英文标识。
func (s LegacySlotStatus) String() string {
	switch s {
	case LegacySlotStatusFound:
		return "found"
	case LegacySlotStatusNotFound:
		return "not_found"
	case LegacySlotStatusAuthFailed:
		return "auth_failed"
	case LegacySlotStatusInteractionNotAllowed:
		return "interaction_not_allowed"
	default:
		return "invalid"
	}
}

type readOnlyProber interface {
	ProbeReadOnly(service, account string) error
}

// LegacyServiceAccount 为旧版 XOps 凭据标识构造 macOS Keychain 槽位键对（service="xops:<store>", account="<item>"）；
// 若 store 或 item 为空或含 NUL 字节则返回空串对。
func LegacyServiceAccount(store, item string) (service, account string) {
	if !isValidLegacyKey(store, item) {
		return "", ""
	}
	return servicePrefix + store, item
}

// MapOSStatus 将 macOS Security.framework OSStatus 映射为结构化哨兵错误：
//   - 0：返回 nil；
//   - -25300（errSecItemNotFound）：返回 ports.ErrSecretNotFound；
//   - -25293（errSecAuthFailed）：同时匹配 ports.ErrVaultLocked 与 ports.ErrAuthFailed 并携带 OSStatus=-25293；
//   - -25308（errSecInteractionNotAllowed）：同时匹配 ports.ErrVaultLocked 与 ports.ErrInteractionUnavailable 并携带 OSStatus=-25308；
//   - 其余非零状态码：包装 ports.ErrUnsupported 并携带精确 OSStatus。
func MapOSStatus(status int32) error {
	switch status {
	case ErrSecSuccess:
		return nil
	case ErrSecItemNotFound:
		return ports.ErrSecretNotFound
	case ErrSecAuthFailed:
		return domi18n.WrapSentinel(
			ports.ErrVaultLocked,
			i18n.EF(ports.ErrAuthFailed, i18n.KeyHostVaultKeychainOSStatus, i18n.Int("status", int(status))),
		)
	case ErrSecInteractionNotAllowed:
		return domi18n.WrapSentinel(
			ports.ErrVaultLocked,
			i18n.EF(ports.ErrInteractionUnavailable, i18n.KeyHostVaultKeychainOSStatus, i18n.Int("status", int(status))),
		)
	default:
		return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultKeychainOSStatus, i18n.Int("status", int(status)))
	}
}

// VerifyLegacySlot 以无交互只读方式（SecKeychainSetUserInteractionAllowed(0)）探查旧槽位访问状态，
// 精确区分 Found / NotFound / AuthFailed(-25293) / InteractionNotAllowed(-25308)，严禁原地修改或覆盖条目；
// 非 Darwin 平台默认后端返回 (LegacySlotStatusInvalid, ports.ErrUnsupported)。
func (s *Store) VerifyLegacySlot(ctx context.Context, store, item string) (LegacySlotStatus, error) {
	if err := s.checkLegacyArgs(ctx, store, item); err != nil {
		return LegacySlotStatusInvalid, err
	}
	svc, acct := LegacyServiceAccount(store, item)
	var err error
	if prober, ok := s.backend.(readOnlyProber); ok {
		err = prober.ProbeReadOnly(svc, acct)
	} else {
		var raw []byte
		raw, err = s.backend.Read(svc, acct)
		clear(raw)
	}
	return classifyLegacySlotError(err)
}

// WithLegacySecret 仅在需要跨槽位复制（如不合规旧 ID 重映射）时以只读方式借出旧槽位凭据字节，
// 退出前无条件清零明文缓冲，严禁修改或删除旧槽位。
// 未找到返回同时匹配 ports.ErrNotFound 与 ports.ErrSecretNotFound 的错误；
// -25293 保留 ports.ErrAuthFailed 与 ports.ErrVaultLocked，-25308 保留 ports.ErrInteractionUnavailable 与 ports.ErrVaultLocked；
// 非 Darwin 平台默认后端返回 ports.ErrUnsupported。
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
	svc, acct := LegacyServiceAccount(store, item)
	raw, err := s.backend.Read(svc, acct)
	if err != nil {
		if errors.Is(err, ports.ErrSecretNotFound) {
			return domi18n.WrapSentinel(ports.ErrNotFound, err)
		}
		return err
	}
	defer clear(raw)
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
}

func classifyLegacySlotError(err error) (LegacySlotStatus, error) {
	switch {
	case err == nil:
		return LegacySlotStatusFound, nil
	case errors.Is(err, ports.ErrSecretNotFound), errors.Is(err, ports.ErrNotFound):
		return LegacySlotStatusNotFound, nil
	case errors.Is(err, ports.ErrAuthFailed):
		return LegacySlotStatusAuthFailed, nil
	case errors.Is(err, ports.ErrInteractionUnavailable):
		return LegacySlotStatusInteractionNotAllowed, nil
	default:
		return LegacySlotStatusInvalid, err
	}
}

func (s *Store) checkLegacyArgs(ctx context.Context, store, item string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.backend == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "keychain.Store"))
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
