package sftp

import (
	"context"
	"errors"
	"io"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func (c *Client) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, r io.Reader) (ports.RemoteFileStat, error) {
	if err := c.checkPathOp(ctx, p); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	if !spec.IsValid() || r == nil {
		return algebraic.Zero[ports.RemoteFileStat](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "write_spec"))
	}
	isWin, _, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	if isEffectiveRoot(p, isWin) {
		return algebraic.Zero[ports.RemoteFileStat](), ports.ErrRemoteIsDir
	}
	if err := c.verifyWritePreconditions(ctx, p, spec.NoClobber(), spec.ExpectedAnchor()); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	tmpPath, err := c.stageTempFile(ctx, p, isWin, spec.Perm(), r)
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	if err := c.commitStagedFile(ctx, tmpPath, p, spec.NoClobber(), spec.ExpectedAnchor()); err != nil {
		_ = c.removeQuiet(ctx, tmpPath)
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	return c.Lstat(ctx, p)
}

func (c *Client) verifyWritePreconditions(ctx context.Context, p pathalg.RemotePath, noClobber bool, expectedOpt algebraic.Option[ports.RemoteFileAnchor]) error {
	if st, err := c.Lstat(ctx, p); err == nil {
		if noClobber {
			return ports.ErrAlreadyExists
		}
		if st.IsDir() {
			return ports.ErrRemoteIsDir
		}
	} else if !errors.Is(err, ports.ErrNotFound) {
		return err
	}
	if expected, ok := expectedOpt.Get(); ok {
		return c.verifyRemoteAnchorByFstat(ctx, p, expected)
	}
	return nil
}

// verifyRemoteAnchorByFstat 仅对常规文件非截断打开 FSTAT；非常规对象直接比对 Lstat，绝不向 FIFO 发起 OPEN 防阻塞单线程 sftp-server。
func (c *Client) verifyRemoteAnchorByFstat(ctx context.Context, p pathalg.RemotePath, expected ports.RemoteFileAnchor) error {
	lstat, lErr := c.Lstat(ctx, p)
	if errors.Is(lErr, ports.ErrNotFound) {
		return ports.ErrRemoteAnchorMismatch
	}
	if lErr != nil {
		return lErr
	}
	if !lstat.IsRegular() {
		if expected.Matches(lstat.Anchor()) {
			return nil
		}
		return ports.ErrRemoteAnchorMismatch
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return err
	}
	handle, err := c.openHandle(ctx, wirePath, fxfRead, wireAttrs{})
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return ports.ErrRemoteAnchorMismatch
		}
		return err
	}
	defer c.closeHandle(ctx, handle)
	attrs, err := c.fstatHandle(ctx, handle)
	if err != nil {
		return err
	}
	obsAnchor, _, err := attrsToAnchor(attrs)
	if err != nil || !expected.Matches(obsAnchor) {
		return ports.ErrRemoteAnchorMismatch
	}
	return nil
}

func (c *Client) stageTempFile(ctx context.Context, target pathalg.RemotePath, isWin bool, perm fs.FileMode, r io.Reader) (pathalg.RemotePath, error) {
	suffix, err := randomTempSuffix(c.entropy)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	tmpName, err := pathalg.ParseRemoteName(suffix)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if isWin {
		if winAbs, ok := target.AsSFTPWindowsAbs(); ok {
			target = winAbs
		}
	}
	tmpPath, err := target.Dir().Join(tmpName)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	_, tmpWire, err := c.resolveWirePath(ctx, tmpPath)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	openAttrs := wireAttrs{Flags: attrFlagPermissions, Perm: uint32(perm.Perm())}
	handle, err := c.openHandle(ctx, tmpWire, fxfWrite|fxfCreat|fxfExcl, openAttrs)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	cleanup := func(cause error) (pathalg.RemotePath, error) {
		c.closeHandle(ctx, handle)
		_ = c.removeQuiet(ctx, tmpPath)
		return algebraic.Zero[pathalg.RemotePath](), cause
	}
	if err := c.verifyTempHandleRegular(ctx, handle); err != nil {
		return cleanup(err)
	}
	if err := c.writeAllToHandle(ctx, handle, r); err != nil {
		return cleanup(err)
	}
	if err := c.fsetstatPerm(ctx, handle, perm); err != nil {
		return cleanup(err)
	}
	if err := c.tryFsyncHandle(ctx, handle); err != nil {
		return cleanup(err)
	}
	if err := c.expectStatusOK(ctx, fxpClose, appendWireBytes(nil, handle)); err != nil {
		_ = c.removeQuiet(ctx, tmpPath)
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	return tmpPath, nil
}

func (c *Client) verifyTempHandleRegular(ctx context.Context, handle []byte) error {
	attrs, err := c.fstatHandle(ctx, handle)
	if err != nil {
		return err
	}
	ft, _ := posixModeToRemote(attrs)
	if ft != ports.RemoteFileRegular {
		return ports.ErrNotRegularFile
	}
	return nil
}

func (c *Client) writeAllToHandle(ctx context.Context, handle []byte, r io.Reader) error {
	buf := make([]byte, c.maxWriteLen)
	var offset uint64
	for {
		n, rErr := r.Read(buf)
		if n > 0 {
			if err := c.writeHandleAt(ctx, handle, offset, buf[:n]); err != nil {
				return err
			}
			offset += uint64(n)
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return nil
			}
			return rErr
		}
	}
}

func (c *Client) commitStagedFile(ctx context.Context, tmpPath, destPath pathalg.RemotePath, noClobber bool, expectedOpt algebraic.Option[ports.RemoteFileAnchor]) error {
	if noClobber {
		return c.commitNoClobber(ctx, tmpPath, destPath, algebraic.Zero[ports.RemoteFileAnchor]())
	}
	if expected, ok := expectedOpt.Get(); ok {
		if err := c.verifyRemoteAnchorByFstat(ctx, destPath, expected); err != nil {
			return err
		}
	}
	return c.atomicRenameOverwrite(ctx, tmpPath, destPath)
}

func (c *Client) commitNoClobber(ctx context.Context, src, dst pathalg.RemotePath, srcBefore ports.RemoteFileAnchor) error {
	if !srcBefore.IsValid() {
		st, err := c.Lstat(ctx, src)
		if err != nil {
			return err
		}
		srcBefore = st.Anchor()
	}
	if c.hasHardlink {
		if handled, err := c.tryHardlinkNoClobber(ctx, src, dst, srcBefore); handled {
			return err
		}
	}
	if _, err := c.Lstat(ctx, dst); err == nil {
		return ports.ErrAlreadyExists
	} else if !errors.Is(err, ports.ErrNotFound) {
		return err
	}
	_, srcWire, err := c.resolveWirePath(ctx, src)
	if err != nil {
		return err
	}
	_, dstWire, err := c.resolveWirePath(ctx, dst)
	if err != nil {
		return err
	}
	body := appendWireString(appendWireString(nil, srcWire), dstWire)
	if err := c.expectStatusOK(ctx, fxpRename, body); err != nil {
		return c.classifyNoClobberRenameErr(ctx, src, dst, srcBefore, err)
	}
	return nil
}

// classifyNoClobberRenameErr maps SFTP v3 FX_FAILURE to ErrAlreadyExists only when
// pre-rename src, post-failure src, and post-failure dst all expose (dev,ino) anchors
// proving src is still the original entry and distinct from dst; otherwise it fails
// closed by returning the opaque err (whose Unwrap() is nil for FX_FAILURE) so callers
// cannot treat a possibly-applied rename as deterministically not applied.
func (c *Client) classifyNoClobberRenameErr(
	ctx context.Context,
	src, dst pathalg.RemotePath,
	srcBefore ports.RemoteFileAnchor,
	err error,
) error {
	if !isSFTPStatusCode(err, fxFailure) {
		return err
	}
	dstStat, lErr := c.Lstat(ctx, dst)
	if lErr != nil {
		return err
	}
	srcStat, sErr := c.Lstat(ctx, src)
	if sErr != nil {
		return err
	}
	if isDistinctNoClobberConflict(srcBefore, srcStat.Anchor(), dstStat.Anchor()) {
		return ports.ErrAlreadyExists
	}
	return err
}

func isDistinctNoClobberConflict(srcBefore, srcAfter, dstAfter ports.RemoteFileAnchor) bool {
	if !srcBefore.HasDevIno() || !srcAfter.HasDevIno() || !dstAfter.HasDevIno() {
		return false
	}
	return srcAfter.Matches(srcBefore) && !dstAfter.Matches(srcBefore) && !srcAfter.Matches(dstAfter)
}

// tryHardlinkNoClobber 在 FUSE/VFAT/NFS 拒绝 link(2) 且目标不存在时返回 handled=false，平滑回退 SFTP v3 RENAME。
func (c *Client) tryHardlinkNoClobber(ctx context.Context, src, dst pathalg.RemotePath, srcBefore ports.RemoteFileAnchor) (bool, error) {
	_, srcWire, err := c.resolveWirePath(ctx, src)
	if err != nil {
		return true, err
	}
	_, dstWire, err := c.resolveWirePath(ctx, dst)
	if err != nil {
		return true, err
	}
	body := appendWireString(appendWireString(appendWireString(nil, extHardlink), srcWire), dstWire)
	err = c.expectStatusOK(ctx, fxpExtended, body)
	if err == nil {
		// extHardlink 成功即表明 dst 已原子落盘提交；清理源暂存路径仅为 best-effort，
		// 绝不可将 removeQuiet 失败作为提交失败返回（否则会被误判为 DurabilityNotApplied）。
		_ = c.removeQuiet(ctx, src)
		return true, nil
	}
	if isSFTPStatusCode(err, fxFailure) {
		if dstStat, lErr := c.Lstat(ctx, dst); lErr == nil {
			// Guard against post-apply failure: only map FX_FAILURE to ErrAlreadyExists when
			// pre-op src, post-op src, and post-op dst all expose (dev,ino) anchors proving
			// src is still the original file and distinct from dst; otherwise fail closed with
			// the opaque FX_FAILURE so callers cannot treat an applied hardlink as NotApplied.
			if srcStat, sErr := c.Lstat(ctx, src); sErr == nil &&
				isDistinctNoClobberConflict(srcBefore, srcStat.Anchor(), dstStat.Anchor()) {
				return true, ports.ErrAlreadyExists
			}
			return true, err
		} else if errors.Is(lErr, ports.ErrNotFound) {
			return false, nil
		}
	} else if isSFTPStatusCode(err, fxOpUnsupported) {
		if _, lErr := c.Lstat(ctx, dst); errors.Is(lErr, ports.ErrNotFound) {
			return false, nil
		}
	}
	return true, err
}

func (c *Client) atomicRenameOverwrite(ctx context.Context, src, dst pathalg.RemotePath) error {
	srcWin, srcWire, err := c.resolveWirePath(ctx, src)
	if err != nil {
		return err
	}
	dstWin, dstWire, err := c.resolveWirePath(ctx, dst)
	if err != nil {
		return err
	}
	if c.hasPosixRename {
		body := appendWireString(appendWireString(appendWireString(nil, extPosixRename), srcWire), dstWire)
		return c.expectStatusOK(ctx, fxpExtended, body)
	}
	// Legacy SFTP v3 without posix-rename@openssh.com has no atomic overwrite rename;
	// fallback Remove(dst)+fxpRename is non-atomic on crash/disconnect, so we first prove
	// src and dst are distinct non-aliased entries before removing dst, and mask any
	// post-Remove failure via opaquePostRemoveRenameErr to force DurabilityOutcomeUnknown.
	body := appendWireString(appendWireString(nil, srcWire), dstWire)
	if err := c.expectStatusOK(ctx, fxpRename, body); err != nil {
		if isSFTPStatusCode(err, fxFailure) {
			if safe, checkErr := c.canSafelyRemoveOverwriteTarget(ctx, src, dst, srcWin || dstWin, srcWire, dstWire); checkErr == nil && safe {
				if rErr := c.Remove(ctx, dst); rErr == nil {
					if retryErr := c.expectStatusOK(ctx, fxpRename, body); retryErr != nil {
						return opaquePostRemoveRenameErr(retryErr)
					}
					return nil
				}
			}
		}
		return err
	}
	return nil
}

// canSafelyRemoveOverwriteTarget verifies src and dst are distinct existing non-dir entries
// before legacy SFTP v3 overwrite fallback calls Remove(dst), preventing permanent self-delete
// on Windows case-only renames, symlinked-parent aliases, hardlinks, or case-insensitive mounts.
func (c *Client) canSafelyRemoveOverwriteTarget(
	ctx context.Context,
	src, dst pathalg.RemotePath,
	isWin bool,
	srcWire, dstWire string,
) (bool, error) {
	if srcWire == dstWire {
		return false, nil
	}
	if !isWin {
		w, err := c.ensureWinSFTPNamespace(ctx)
		if err != nil {
			return false, err
		}
		isWin = w
	}
	if isWin && pathalg.EqualFoldASCII(srcWire, dstWire) {
		return false, nil
	}
	srcStat, sErr := c.Lstat(ctx, src)
	if sErr != nil {
		return false, sErr
	}
	dstStat, dErr := c.Lstat(ctx, dst)
	if dErr != nil {
		return false, dErr
	}
	if dstStat.IsDir() {
		return false, nil
	}
	hasBothDevIno := srcStat.Anchor().HasDevIno() && dstStat.Anchor().HasDevIno()
	if hasBothDevIno && srcStat.Anchor().Matches(dstStat.Anchor()) {
		return false, nil
	}
	foldCase := isWin || !hasBothDevIno
	distinctCanon, err := c.hasDistinctCanonicalEntries(ctx, src, dst, isWin, foldCase)
	if err != nil || !distinctCanon {
		return false, err
	}
	if srcStat.IsSymlink() || dstStat.IsSymlink() {
		return true, nil
	}
	return c.hasDistinctRealPaths(ctx, src, dst, foldCase)
}

func (c *Client) hasDistinctCanonicalEntries(ctx context.Context, src, dst pathalg.RemotePath, isWin, foldCase bool) (bool, error) {
	srcCanon, err := c.canonicalSFTPEntryPath(ctx, src, isWin)
	if err != nil {
		return false, err
	}
	dstCanon, err := c.canonicalSFTPEntryPath(ctx, dst, isWin)
	if err != nil {
		return false, err
	}
	return !pathsEquivalent(srcCanon, dstCanon, foldCase), nil
}

func (c *Client) hasDistinctRealPaths(ctx context.Context, src, dst pathalg.RemotePath, foldCase bool) (bool, error) {
	realSrc, err := c.RealPath(ctx, src)
	if err != nil {
		return false, err
	}
	realDst, err := c.RealPath(ctx, dst)
	if err != nil {
		return false, err
	}
	return !pathsEquivalent(realSrc.String(), realDst.String(), foldCase), nil
}

func pathsEquivalent(a, b string, foldCase bool) bool {
	return a == b || (foldCase && pathalg.EqualFoldASCII(a, b))
}

func (c *Client) canonicalSFTPEntryPath(ctx context.Context, p pathalg.RemotePath, isWin bool) (string, error) {
	if isWin {
		if winAbs, ok := p.AsSFTPWindowsAbs(); ok {
			p = winAbs
		}
	}
	base, ok := p.Base()
	if !ok {
		return "", ports.ErrInvalidArgument
	}
	parentReal, err := c.RealPath(ctx, p.Dir())
	if err != nil {
		return "", err
	}
	if isWin {
		if winParent, ok := parentReal.AsSFTPWindowsAbs(); ok {
			parentReal = winParent
		}
	}
	joined, err := parentReal.Join(base)
	if err != nil {
		return "", err
	}
	return joined.String(), nil
}

// opaquePostRemoveRenameErr 在旧目标已被 Remove 删除后发生的二次 RENAME 失败场景下，
// 屏蔽可被上层误分类为干净 NotApplied 的确定性哨兵，强制以无哨兵 FX_FAILURE 上报。
func opaquePostRemoveRenameErr(err error) error {
	if errors.Is(err, ports.ErrPermissionDenied) ||
		errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, ports.ErrInvalidArgument) ||
		errors.Is(err, ports.ErrAlreadyExists) ||
		errors.Is(err, ports.ErrRemoteIsDir) ||
		errors.Is(err, ports.ErrNotRegularFile) ||
		errors.Is(err, ports.ErrSymlinkRejected) ||
		errors.Is(err, ports.ErrRemoteAnchorMismatch) {
		return &sftpStatusError{code: fxFailure, msg: err.Error()}
	}
	return err
}

func (c *Client) WriteChunk(ctx context.Context, p pathalg.RemotePath, offset int64, r io.Reader, length int64) error {
	if err := c.checkPathOp(ctx, p); err != nil {
		return err
	}
	if offset < 0 || length < 0 || r == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "write_chunk_args"))
	}
	isWin, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return err
	}
	if isEffectiveRoot(p, isWin) {
		return ports.ErrRemoteIsDir
	}
	if err := c.verifyWriteChunkTarget(ctx, p); err != nil {
		return err
	}
	openAttrs := wireAttrs{Flags: attrFlagPermissions, Perm: 0o600}
	handle, err := c.openHandle(ctx, wirePath, fxfWrite|fxfCreat, openAttrs)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			c.closeHandle(ctx, handle)
		}
	}()

	if err := c.verifyTempHandleRegular(ctx, handle); err != nil {
		return err
	}
	if err := c.streamWriteChunk(ctx, handle, uint64(offset), r, length); err != nil {
		return err
	}
	if err := c.tryFsyncHandle(ctx, handle); err != nil {
		return err
	}
	closeErr := c.expectStatusOK(ctx, fxpClose, appendWireBytes(nil, handle))
	if closeErr == nil || ctx.Err() == nil {
		closed = true
	}
	return closeErr
}

func (c *Client) verifyWriteChunkTarget(ctx context.Context, p pathalg.RemotePath) error {
	st, err := c.Lstat(ctx, p)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsDir() {
		return ports.ErrRemoteIsDir
	}
	if st.IsSymlink() {
		return ports.ErrSymlinkRejected
	}
	if !st.IsRegular() {
		return ports.ErrNotRegularFile
	}
	return nil
}

func (c *Client) streamWriteChunk(ctx context.Context, handle []byte, off uint64, r io.Reader, length int64) error {
	buf := make([]byte, min(int64(c.maxWriteLen), max(length, 1)))
	var written int64
	for written < length {
		step := min(int64(len(buf)), length-written)
		if _, err := io.ReadFull(r, buf[:step]); err != nil {
			return err
		}
		if err := c.writeHandleAt(ctx, handle, off+uint64(written), buf[:step]); err != nil {
			return err
		}
		written += step
	}
	return nil
}

func (c *Client) writeHandleAt(ctx context.Context, handle []byte, offset uint64, data []byte) error {
	body := appendWireBytes(nil, handle)
	body = appendWireUint64(body, offset)
	body = appendWireBytes(body, data)
	return c.expectStatusOK(ctx, fxpWrite, body)
}

func (c *Client) fsetstatPerm(ctx context.Context, handle []byte, perm fs.FileMode) error {
	body := appendWireAttrs(appendWireBytes(nil, handle), wireAttrs{Flags: attrFlagPermissions, Perm: uint32(perm.Perm())})
	return c.expectStatusOK(ctx, fxpFsetstat, body)
}

// tryFsyncHandle invokes fsync@openssh.com when advertised by the server.
// FX_OP_UNSUPPORTED (e.g. remote mount lacking fsync) is tolerated as best-effort,
// while I/O, permission, or transport errors are surfaced fail-closed.
func (c *Client) tryFsyncHandle(ctx context.Context, handle []byte) error {
	if !c.hasFsync {
		return nil
	}
	body := appendWireBytes(appendWireString(nil, extFsync), handle)
	if err := c.expectStatusOK(ctx, fxpExtended, body); err != nil &&
		!isSFTPStatusCode(err, fxOpUnsupported) && !errors.Is(err, ports.ErrUnsupported) {
		return err
	}
	return nil
}

func (c *Client) removeQuiet(parentCtx context.Context, p pathalg.RemotePath) error {
	if c.closed.Load() {
		return ports.ErrClosed
	}
	cCtx, cancel := cleanupContext(parentCtx)
	defer cancel()
	_, wirePath, err := c.resolveWirePath(cCtx, p)
	if err != nil {
		return err
	}
	return c.expectStatusOK(cCtx, fxpRemove, appendWireString(nil, wirePath))
}
