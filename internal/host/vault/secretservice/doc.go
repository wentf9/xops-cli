// Package secretservice 实现基于 Linux FreeDesktop Secret Service D-Bus 协议的本机凭据库适配器。
package secretservice

import (
	"net/url"
	"strings"

	"github.com/wentf9/xops-cli/internal/i18n"
)

// ParseSessionBusUnixSocket 仅接受单一本地绝对路径 unix:path=，拒绝 TCP、多地址及无文件系统权限保护的 unix:abstract= 抽象套接字。
func ParseSessionBusUnixSocket(address string) (string, error) {
	if !strings.HasPrefix(address, "unix:") || strings.Contains(address, ";") {
		return "", i18n.E(i18n.KeyHostVaultSSDBusInvalidAddr)
	}
	var sock string
	for field := range strings.SplitSeq(strings.TrimPrefix(address, "unix:"), ",") {
		key, raw, ok := strings.Cut(field, "=")
		if !ok {
			return "", i18n.E(i18n.KeyHostVaultSSDBusInvalidAddr)
		}
		val, err := url.PathUnescape(raw)
		if err != nil || val == "" || strings.ContainsRune(val, 0) {
			return "", i18n.E(i18n.KeyHostVaultSSDBusInvalidAddr)
		}
		next, err := applyDBusUnixField(sock, key, val)
		if err != nil {
			return "", err
		}
		sock = next
	}
	if sock == "" {
		return "", i18n.E(i18n.KeyHostVaultSSDBusInvalidAddr)
	}
	return sock, nil
}

func applyDBusUnixField(cur, key, val string) (string, error) {
	switch key {
	case "path":
		if cur != "" || !strings.HasPrefix(val, "/") {
			return "", i18n.E(i18n.KeyHostVaultSSDBusInvalidAddr)
		}
		return val, nil
	case "abstract":
		return "", i18n.E(i18n.KeyHostVaultSSDBusAbstractDenied)
	case "guid":
		return cur, nil
	default:
		return "", i18n.E(i18n.KeyHostVaultSSDBusUnknownParam, i18n.BoundStr("param", key))
	}
}

func LegacyAttributes(store, item string) map[string]string {
	if !isValidLegacyKey(store, item) {
		return nil
	}
	return map[string]string{
		"xops-store": store,
		"xops-item":  item,
	}
}

func isValidLegacyKey(store, item string) bool {
	return store != "" && item != "" &&
		!strings.ContainsRune(store, 0) && !strings.ContainsRune(item, 0)
}
