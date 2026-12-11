package sys

import "strings"

// normalizeWindowsLocalUser 剥离 Windows os/user.Current().Username 的 DOMAIN\ 前缀，避免下游 option.ParseUsername 拒绝反斜杠。
func normalizeWindowsLocalUser(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.LastIndexByte(trimmed, '\\'); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[idx+1:])
	}
	return trimmed
}
