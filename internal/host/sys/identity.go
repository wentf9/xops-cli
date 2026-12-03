package sys

import "strings"

// normalizeWindowsLocalUser 归一化 Windows 本机用户名：
// Windows 上 Go os/user.Current().Username 返回 "DOMAIN\\Username" 或 "<HOST>\\Username" 形式，
// 下游 option.ParseUsername 出于 SSH 用户名安全红线会严格拒绝反斜杠 '\'。
// 本函数先裁剪首尾空白，再剥离最后一个 '\' 及其前的域/主机前缀并再次裁剪空白；
// 若剥离后为空串（如 "DOMAIN\\"），返回 "" 以便调用方继续回退至 %USERNAME%。
func normalizeWindowsLocalUser(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.LastIndexByte(trimmed, '\\'); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[idx+1:])
	}
	return trimmed
}
