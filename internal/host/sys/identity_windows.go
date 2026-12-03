//go:build windows

package sys

import (
	"os"
	"os/user"
	"strings"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// lookupLocalIdentityOS 查询 Windows 本机主机名、归一化用户名、SID 与主目录；
// 对 user.Current().Username 与 %USERNAME% 统一经 normalizeWindowsLocalUser 剥离 DOMAIN\ 前缀，
// 避免下游 option.ParseUsername 因反斜杠拒绝 Windows 本机默认用户名。
func lookupLocalIdentityOS() (ports.LocalIdentityInfo, error) {
	host, err := os.Hostname()
	if err != nil {
		return zeroVal[ports.LocalIdentityInfo](), i18n.Wrap(err, i18n.KeyHostSysHostnameFailed)
	}
	var username, uid, home string
	if cur, uErr := user.Current(); uErr == nil && cur != nil {
		username = normalizeWindowsLocalUser(cur.Username)
		uid = strings.TrimSpace(cur.Uid)
		home = strings.TrimSpace(cur.HomeDir)
	}
	if username == "" {
		if envUser, ok := os.LookupEnv("USERNAME"); ok {
			username = normalizeWindowsLocalUser(envUser)
		}
	}
	if home == "" {
		if h, hErr := os.UserHomeDir(); hErr == nil {
			home = strings.TrimSpace(h)
		}
	}
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: strings.TrimSpace(host),
		LocalUser: username,
		LocalUID:  uid,
		HomeDir:   home,
	})
}
