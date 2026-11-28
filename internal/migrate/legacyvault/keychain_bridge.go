package legacyvault

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"github.com/wentf9/xops-cli/internal/host/vault/secretservice"
	"github.com/wentf9/xops-cli/internal/host/vault/wincred"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// 编译期接口断言：三平台旧钥匙串只读入口均满足 LegacyKeychainReader，keychain.Store 同时满足 MacOSLegacySlotProber。
var (
	_ LegacyKeychainReader  = (*secretservice.Store)(nil)
	_ LegacyKeychainReader  = (*wincred.Store)(nil)
	_ LegacyKeychainReader  = (*keychain.Store)(nil)
	_ MacOSLegacySlotProber = (*keychain.Store)(nil)
)

// LegacyKeychainReader 定义仅暴露旧版系统钥匙串只读读取能力的受控窄接口（零写删方法）。
type LegacyKeychainReader interface {
	// WithLegacySecret 按旧版平台键位只读检索凭据并在同步闭包内借出 *secret.SecretBox，严禁修改或删除旧条目。
	//
	//xops:syncclosure
	//xops:borrowed
	WithLegacySecret(ctx context.Context, store, item string, fn func(box *secret.SecretBox) error) error
}

// MacOSLegacySlotProber 定义仅暴露 macOS Keychain 旧槽位只读核验能力的受控窄接口。
type MacOSLegacySlotProber interface {
	VerifyLegacySlot(ctx context.Context, store, item string) (keychain.LegacySlotStatus, error)
}

// KeychainBridgeSpec 是构造当前平台原生旧钥匙串只读适配器的显式依赖规格。
type KeychainBridgeSpec struct {
	Env                ports.EnvPort // Linux：BusAddress 为空时必填，供 secretservice 读取 DBUS_SESSION_BUS_ADDRESS
	Entropy            ports.Entropy // Linux：必填，供 secretservice DH 密钥协商
	BusAddress         string        // Linux：可选显式 unix:path= 会话总线地址
	AllowPlainFallback bool          // Linux：服务端不支持 DH 时是否允许回退 plain 传输
}

// MacOSLegacySlotStatus 复用 internal/host/vault/keychain.LegacySlotStatus 作为唯一诊断枚举源（零双事实源）。
type MacOSLegacySlotStatus = keychain.LegacySlotStatus

const (
	// MacOSLegacySlotInvalid 表示未初始化或无法判定的无效槽位状态（零值失败关闭）。
	MacOSLegacySlotInvalid = keychain.LegacySlotStatusInvalid
	// MacOSLegacySlotFound 表示旧槽位存在且当前二进制有权无交互只读访问（OSStatus=0）。
	MacOSLegacySlotFound = keychain.LegacySlotStatusFound
	// MacOSLegacySlotNotFound 表示旧槽位不存在（errSecItemNotFound / -25300）。
	MacOSLegacySlotNotFound = keychain.LegacySlotStatusNotFound
	// MacOSLegacySlotAuthFailed 表示旧槽位触发签名/CDHash/ACL 认证失败（errSecAuthFailed / -25293）。
	MacOSLegacySlotAuthFailed = keychain.LegacySlotStatusAuthFailed
	// MacOSLegacySlotInteractionNotAllowed 表示禁用弹窗时被系统 ACL 拦截（errSecInteractionNotAllowed / -25308）。
	MacOSLegacySlotInteractionNotAllowed = keychain.LegacySlotStatusInteractionNotAllowed
)

// MacOSLegacySlotResult 封装 macOS Keychain 旧槽位只读核验的完整诊断信息（含规范槽位名与 OSStatus）。
type MacOSLegacySlotResult struct {
	Store    string
	Item     string
	Service  string
	Account  string
	Status   MacOSLegacySlotStatus
	OSStatus int32
}

// ReadLegacyKeychainSecret 通过注入的旧钥匙串只读适配器借出旧凭据，绝不写入、覆盖或删除旧条目。
//
//xops:syncclosure
//xops:borrowed
func ReadLegacyKeychainSecret(
	ctx context.Context,
	reader LegacyKeychainReader,
	store, item string,
	fn func(box *secret.SecretBox) error,
) error {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return err
	}
	if reader == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "LegacyKeychainReader"))
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return reader.WithLegacySecret(ctx, store, item, func(box *secret.SecretBox) error { return fn(box) })
}

// ReadPlatformLegacyKeychainSecret 构造当前平台旧钥匙串只读适配器并读取单条历史凭据（绝不写删旧条目）。
//
//xops:syncclosure
//xops:borrowed
func ReadPlatformLegacyKeychainSecret(
	ctx context.Context,
	spec KeychainBridgeSpec,
	store, item string,
	fn func(box *secret.SecretBox) error,
) error {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	reader, err := NewPlatformLegacyKeychainReader(spec)
	if err != nil {
		return err
	}
	return reader.WithLegacySecret(ctx, store, item, func(box *secret.SecretBox) error { return fn(box) })
}

// VerifyMacOSLegacySlotWithProber 通过注入的 MacOSLegacySlotProber 以无交互只读方式核验 macOS Keychain 旧槽位，
// 准确透传 Found(0) / NotFound(-25300) / AuthFailed(-25293) / InteractionNotAllowed(-25308) 诊断结果。
func VerifyMacOSLegacySlotWithProber(
	ctx context.Context,
	prober MacOSLegacySlotProber,
	store, item string,
) (MacOSLegacySlotResult, error) {
	if err := checkLegacyKeychainArgs(ctx, store, item); err != nil {
		return MacOSLegacySlotResult{}, err
	}
	if prober == nil {
		return MacOSLegacySlotResult{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "MacOSLegacySlotProber"))
	}
	status, err := prober.VerifyLegacySlot(ctx, store, item)
	if err != nil {
		return MacOSLegacySlotResult{}, err
	}
	service, account := keychain.LegacyServiceAccount(store, item)
	return MacOSLegacySlotResult{
		Store:    store,
		Item:     item,
		Service:  service,
		Account:  account,
		Status:   status,
		OSStatus: mapLegacySlotOSStatus(status),
	}, nil
}

func mapLegacySlotOSStatus(status MacOSLegacySlotStatus) int32 {
	switch status {
	case MacOSLegacySlotFound:
		return keychain.ErrSecSuccess
	case MacOSLegacySlotNotFound:
		return keychain.ErrSecItemNotFound
	case MacOSLegacySlotAuthFailed:
		return keychain.ErrSecAuthFailed
	case MacOSLegacySlotInteractionNotAllowed:
		return keychain.ErrSecInteractionNotAllowed
	default:
		return -1
	}
}

func checkLegacyKeychainArgs(ctx context.Context, store, item string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if store == "" || item == "" || strings.ContainsRune(store, 0) || strings.ContainsRune(item, 0) {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	return nil
}
