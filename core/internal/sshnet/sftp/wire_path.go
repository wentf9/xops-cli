package sftp

import (
	"context"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	sftpNSUnknown uint32 = 0
	sftpNSPOSIX   uint32 = 1
	sftpNSWinSFTP uint32 = 2
)

func (c *Client) recordNamespaceFromCWD(cwd pathalg.RemotePath) bool {
	if _, isWin := cwd.AsSFTPWindowsAbs(); isWin {
		c.nsState.Store(sftpNSWinSFTP)
		return true
	}
	if cwd.IsAbs() {
		c.nsState.Store(sftpNSPOSIX)
	}
	return false
}

func (c *Client) ensureWinSFTPNamespace(ctx context.Context) (bool, error) {
	switch c.nsState.Load() {
	case sftpNSWinSFTP:
		return true, nil
	case sftpNSPOSIX:
		return false, nil
	}
	entry, err := c.singleNameOp(ctx, fxpRealpath, ".")
	if err != nil {
		return false, err
	}
	cwd, err := pathalg.ParseRemotePath(entry.Filename)
	if err != nil || !cwd.IsAbs() {
		return false, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "sftp_cwd"), domi18n.BoundStr("value", entry.Filename))
	}
	return c.recordNamespaceFromCWD(cwd), nil
}

func hasWindowsDriveSyntax(p pathalg.RemotePath) bool {
	if p.IsWindowsDrive() {
		return true
	}
	_, ok := p.AsSFTPWindowsAbs()
	return ok
}

func needsWinNamespaceCheck(p pathalg.RemotePath) bool {
	raw := p.String()
	return hasWindowsDriveSyntax(p) || strings.ContainsAny(raw, `\:`) || pathalg.HasDisallowedWinSFTPLeadingSeg(raw)
}

func (c *Client) resolveWirePath(ctx context.Context, p pathalg.RemotePath) (bool, string, error) {
	if !needsWinNamespaceCheck(p) {
		return c.nsState.Load() == sftpNSWinSFTP, p.String(), nil
	}
	isWin, err := c.ensureWinSFTPNamespace(ctx)
	if err != nil {
		return false, "", err
	}
	if !isWin {
		return false, p.String(), nil
	}
	if err := validateWinWirePath(p); err != nil {
		return false, "", err
	}
	wirePath, err := formatWinSFTPWirePath(p)
	if err != nil {
		return false, "", err
	}
	return true, wirePath, nil
}

func validateWinWirePath(p pathalg.RemotePath) error {
	return pathalg.ValidateWinSFTPCallerPathWithSentinel(p, ports.ErrInvalidArgument)
}

func formatWinSFTPWirePath(p pathalg.RemotePath) (string, error) {
	winAbs, ok := p.AsSFTPWindowsAbs()
	if !ok {
		if p.IsWindowsDrive() {
			return "", domi18n.EF(
				ports.ErrInvalidArgument,
				domi18n.KeyCommonSizeLimit,
				domi18n.Str("kind", "remote_path"),
				domi18n.Int("size", len(p.String())+1),
				domi18n.Int("limit", pathalg.MaxRemotePathBytes),
			)
		}
		return p.String(), nil
	}
	if winAbs.IsWindowsDriveRoot() {
		return winAbs.String() + "/", nil
	}
	return winAbs.String(), nil
}

func isEffectiveRoot(p pathalg.RemotePath, isWin bool) bool {
	return p.IsRoot() || (isWin && p.IsWindowsDriveRoot())
}

// allowDeferredSysFSRead 在 st.Size()>MaxBytes 慢路径核验非 Windows 且 RealPath 落于 /sys/ 后延迟至实读强限，兼容 Linux sysfs 伪页大小。
func (c *Client) allowDeferredSysFSRead(ctx context.Context, p pathalg.RemotePath, size int64) (bool, error) {
	if !pathalg.IsLinuxSysFSPath(p) || !pathalg.IsSysFSPageSize(size) {
		return false, nil
	}
	isWin, err := c.ensureWinSFTPNamespace(ctx)
	if err != nil {
		return false, err
	}
	if isWin {
		return false, nil
	}
	realP, err := c.RealPath(ctx, p)
	if err != nil {
		return false, err
	}
	return pathalg.IsLinuxSysFSPath(realP), nil
}
