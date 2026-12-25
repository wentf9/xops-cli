package sftp

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func (c *Client) RenameAtomic(ctx context.Context, oldPath, newPath pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	isWin, oldWire, newWire, err := c.checkRenameArgs(ctx, oldPath, newPath, spec)
	if err != nil {
		return err
	}
	srcStat, err := c.Lstat(ctx, oldPath)
	if err != nil {
		return err
	}
	if err := c.validateRenameTarget(ctx, oldPath, newPath, isWin, oldWire, newWire, srcStat, spec); err != nil {
		return err
	}
	if oldPath.Equal(newPath) || (isWin && oldWire == newWire) {
		return nil
	}
	if spec.NoClobber() {
		return c.renameNoClobber(ctx, oldPath, newPath, oldWire, newWire, srcStat)
	}
	return c.atomicRenameOverwrite(ctx, oldPath, newPath)
}

func (c *Client) checkRenameArgs(ctx context.Context, oldPath, newPath pathalg.RemotePath, spec ports.RemoteRenameSpec) (bool, string, string, error) {
	if err := c.checkPathOp(ctx, oldPath); err != nil {
		return false, "", "", err
	}
	if !newPath.IsValid() || !spec.IsValid() {
		return false, "", "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "rename_spec"))
	}
	oldWin, oldWire, err := c.resolveWirePath(ctx, oldPath)
	if err != nil {
		return false, "", "", err
	}
	newWin, newWire, err := c.resolveWirePath(ctx, newPath)
	if err != nil {
		return false, "", "", err
	}
	if isEffectiveRoot(oldPath, oldWin) || isEffectiveRoot(newPath, newWin) {
		return false, "", "", ports.ErrPermissionDenied
	}
	return oldWin || newWin, oldWire, newWire, nil
}

func (c *Client) renameNoClobber(ctx context.Context, oldPath, newPath pathalg.RemotePath, oldWire, newWire string, srcStat ports.RemoteFileStat) error {
	if srcStat.IsRegular() {
		return c.commitNoClobber(ctx, oldPath, newPath, srcStat.Anchor())
	}
	body := appendWireString(appendWireString(nil, oldWire), newWire)
	if rErr := c.expectStatusOK(ctx, fxpRename, body); rErr != nil {
		return c.classifyNoClobberRenameErr(ctx, oldPath, newPath, srcStat.Anchor(), rErr)
	}
	return nil
}

func (c *Client) validateRenameTarget(
	ctx context.Context,
	oldPath, newPath pathalg.RemotePath,
	isWin bool,
	oldWire, newWire string,
	srcStat ports.RemoteFileStat,
	spec ports.RemoteRenameSpec,
) error {
	if srcStat.IsDir() && isWireSubtreePrefix(isWin, oldWire, newWire) {
		return ports.ErrInvalidArgument
	}
	if expected, ok := spec.ExpectedAnchor().Get(); ok {
		if err := c.verifyRemoteAnchorByFstat(ctx, newPath, expected); err != nil {
			return err
		}
	}
	if oldPath.Equal(newPath) || (isWin && oldWire == newWire) {
		return nil
	}
	return c.validateRenameDestKind(ctx, newPath, srcStat, spec.NoClobber())
}

func isWireSubtreePrefix(isWin bool, oldWire, newWire string) bool {
	base := strings.TrimRight(oldWire, "/")
	if !isWin {
		return strings.HasPrefix(newWire, base+"/")
	}
	oldSegs := strings.Split(base, "/")
	newSegs := strings.Split(strings.TrimRight(newWire, "/"), "/")
	if len(newSegs) <= len(oldSegs) {
		return false
	}
	for i, seg := range oldSegs {
		if !pathalg.EqualFoldASCII(seg, newSegs[i]) {
			return false
		}
	}
	return true
}

func (c *Client) validateRenameDestKind(ctx context.Context, newPath pathalg.RemotePath, srcStat ports.RemoteFileStat, noClobber bool) error {
	dstStat, err := c.Lstat(ctx, newPath)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if noClobber {
		return ports.ErrAlreadyExists
	}
	if !srcStat.IsDir() && dstStat.IsDir() {
		return ports.ErrRemoteIsDir
	}
	if srcStat.IsDir() && !dstStat.IsDir() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (c *Client) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	if err := c.checkPathOp(ctx, p); err != nil {
		return err
	}
	if perm == 0 || perm != perm.Perm() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", fmt.Sprintf("%#o", perm)))
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return err
	}
	body := appendWireAttrs(appendWireString(nil, wirePath), wireAttrs{Flags: attrFlagPermissions, Perm: uint32(perm)})
	return c.expectStatusOK(ctx, fxpSetstat, body)
}

func (c *Client) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	if err := c.checkPathOp(ctx, p); err != nil {
		return err
	}
	if !isValidSFTPTimestamp(atime) || !isValidSFTPTimestamp(mtime) {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "chtimes"))
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return err
	}
	body := appendWireAttrs(appendWireString(nil, wirePath), wireAttrs{
		Flags: attrFlagACModTime,
		Atime: uint32(atime.UTC().Unix()),
		Mtime: uint32(mtime.UTC().Unix()),
	})
	return c.expectStatusOK(ctx, fxpSetstat, body)
}

func (c *Client) MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error {
	if err := c.checkPathOp(ctx, dir); err != nil {
		return err
	}
	if dir.IsRoot() {
		return nil
	}
	isWin, _, err := c.resolveWirePath(ctx, dir)
	if err != nil {
		return err
	}
	if st, sErr := c.Stat(ctx, dir); sErr == nil {
		if st.IsDir() {
			return nil
		}
		return ports.ErrAlreadyExists
	} else if !errors.Is(sErr, ports.ErrNotFound) || isEffectiveRoot(dir, isWin) {
		return sErr
	}
	mode := perm.Perm()
	if mode == 0 {
		mode = 0o755
	}
	return c.mkdirPrefixes(ctx, dir, isWin, mode)
}

func (c *Client) mkdirPrefixes(ctx context.Context, dir pathalg.RemotePath, isWin bool, perm fs.FileMode) error {
	cur, rest := "", dir.String()
	if isWin {
		if winAbs, ok := dir.AsSFTPWindowsAbs(); ok {
			// Win32-OpenSSH 盘符根 "/C:" 由系统提供，跳过 MKDIR 从子目录建起。
			cur = winAbs.String()[:3]
			rest = strings.TrimPrefix(winAbs.String()[3:], "/")
		}
	}
	if cur == "" && strings.HasPrefix(rest, "/") {
		cur = "/"
		rest = strings.TrimPrefix(rest, "/")
	}
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = joinRemotePrefix(cur, seg)
		if err := c.ensureSingleRemoteDir(ctx, cur, perm); err != nil {
			return err
		}
	}
	return nil
}

func joinRemotePrefix(cur, seg string) string {
	if cur == "" {
		return seg
	}
	return path.Join(cur, seg)
}

func (c *Client) ensureSingleRemoteDir(ctx context.Context, rawDir string, perm fs.FileMode) error {
	rp, err := pathalg.ParseRemotePath(rawDir)
	if err != nil {
		return err
	}
	if st, sErr := c.Stat(ctx, rp); sErr == nil {
		if st.IsDir() {
			return nil
		}
		return ports.ErrAlreadyExists
	} else if !errors.Is(sErr, ports.ErrNotFound) {
		return sErr
	}
	_, wireDir, err := c.resolveWirePath(ctx, rp)
	if err != nil {
		return err
	}
	body := appendWireAttrs(appendWireString(nil, wireDir), wireAttrs{Flags: attrFlagPermissions, Perm: uint32(perm)})
	if mErr := c.expectStatusOK(ctx, fxpMkdir, body); mErr != nil {
		if st, sErr := c.Stat(ctx, rp); sErr == nil && st.IsDir() {
			return nil
		}
		return mErr
	}
	return nil
}

func (c *Client) Remove(ctx context.Context, p pathalg.RemotePath) error {
	if err := c.checkPathOp(ctx, p); err != nil {
		return err
	}
	isWin, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return err
	}
	if isEffectiveRoot(p, isWin) {
		return ports.ErrRemoteIsDir
	}
	err = c.expectStatusOK(ctx, fxpRemove, appendWireString(nil, wirePath))
	if err != nil && (isSFTPStatusCode(err, fxFailure) || isSFTPStatusCode(err, fxPermissionDenied)) {
		if st, sErr := c.Lstat(ctx, p); sErr == nil && st.IsDir() {
			return ports.ErrRemoteIsDir
		}
	}
	return err
}

func (c *Client) RemoveDir(ctx context.Context, dir pathalg.RemotePath) error {
	if err := c.checkPathOp(ctx, dir); err != nil {
		return err
	}
	isWin, wirePath, err := c.resolveWirePath(ctx, dir)
	if err != nil {
		return err
	}
	if isEffectiveRoot(dir, isWin) {
		return ports.ErrPermissionDenied
	}
	err = c.expectStatusOK(ctx, fxpRmdir, appendWireString(nil, wirePath))
	if err != nil && isSFTPStatusCode(err, fxFailure) {
		if _, sErr := c.Lstat(ctx, dir); errors.Is(sErr, ports.ErrNotFound) {
			return ports.ErrNotFound
		}
		return domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeySFTPDirNotEmpty, domi18n.BoundStr("path", dir.String()))
	}
	return err
}
