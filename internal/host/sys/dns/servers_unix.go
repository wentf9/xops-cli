//go:build unix

package dns

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	unixResolvConfPath = "/etc/resolv.conf"
	maxResolvConfBytes = 64 * 1024
)

// loadSystemDNSConfigOS 仅通过显式注入的 ports.OperatorReadFS 读取 /etc/resolv.conf。
// 当 opFS == nil（例如 MCP 物理隔离模式）时严格失败关闭返回 ErrNotFound，绝不隐式构造 osfs.NewOperatorReadFS()。
func loadSystemDNSConfigOS(ctx context.Context, opFS ports.OperatorReadFS) (systemDNSConfig, error) {
	if opFS == nil {
		return systemDNSConfig{}, i18n.EF(ports.ErrNotFound, i18n.KeyHostSSHFPNoServers)
	}
	srcPath, err := pathalg.ParseLocalSourcePath(unixResolvConfPath)
	if err != nil {
		return systemDNSConfig{}, err
	}
	var raw []byte
	err = opFS.WithOperatorRead(ctx, srcPath, pathalg.SymlinkFollowOperatorSource, func(r ports.BoundedReadHandle, _ int64) error {
		var rErr error
		raw, rErr = io.ReadAll(io.LimitReader(r, maxResolvConfBytes))
		return rErr
	})
	if err != nil {
		return systemDNSConfig{}, i18n.Wrap(err, i18n.KeyHostReadFailed, i18n.Str("path", unixResolvConfPath))
	}
	servers, trustAD := ParseResolvConf(raw)
	if len(servers) == 0 {
		return systemDNSConfig{}, i18n.EF(ports.ErrNotFound, i18n.KeyHostSSHFPNoServers)
	}
	return systemDNSConfig{servers: servers, trustAD: trustAD}, nil
}
