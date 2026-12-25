package sftp

import (
	"context"
	"io"
	"math"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func (c *Client) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if err := c.checkPathOp(ctx, p); err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	entry, err := c.singleNameOp(ctx, fxpRealpath, wirePath)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	resolved, err := pathalg.ParseRemotePath(entry.Filename)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if p.String() == "." {
		c.recordNamespaceFromCWD(resolved)
	}
	return resolved, nil
}

func (c *Client) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return c.statPath(ctx, fxpStat, p)
}

func (c *Client) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return c.statPath(ctx, fxpLstat, p)
}

func (c *Client) statPath(ctx context.Context, pktType byte, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := c.checkPathOp(ctx, p); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	attrs, err := c.attrsOp(ctx, pktType, appendWireString(nil, wirePath))
	if err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	return attrsToRemoteStat(p, attrs)
}

func (c *Client) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	if err := c.checkPathOp(ctx, p); err != nil {
		return "", err
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return "", err
	}
	entry, err := c.singleNameOp(ctx, fxpReadlink, wirePath)
	if err != nil {
		if isSFTPStatusCode(err, fxFailure) {
			if st, sErr := c.Lstat(ctx, p); sErr == nil && !st.IsSymlink() {
				return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeySFTPNotSymlink, domi18n.BoundStr("path", p.String()))
			}
		}
		return "", err
	}
	return entry.Filename, nil
}

func (c *Client) ReadDir(ctx context.Context, dir pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	if err := c.checkPathOp(ctx, dir); err != nil {
		return nil, err
	}
	handle, err := c.openDirHandle(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer c.closeHandle(ctx, handle)

	var out []ports.RemoteDirEntry
	for {
		batch, eof, err := c.readDirBatch(ctx, handle)
		if err != nil {
			return nil, err
		}
		if eof {
			break
		}
		if len(batch) == 0 {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "readdir_batch"))
		}
		out, err = appendValidatedDirEntries(out, batch)
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b ports.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })
	return out, nil
}

func (c *Client) openDirHandle(ctx context.Context, dir pathalg.RemotePath) ([]byte, error) {
	_, wirePath, err := c.resolveWirePath(ctx, dir)
	if err != nil {
		return nil, err
	}
	respType, respBody, err := c.roundTrip(ctx, fxpOpendir, appendWireString(nil, wirePath))
	if err != nil {
		return nil, err
	}
	if respType == fxpStatus {
		stErr := decodeStatus(respBody)
		if isSFTPStatusCode(stErr, fxFailure) {
			if st, sErr := c.Stat(ctx, dir); sErr == nil && !st.IsDir() {
				return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyOSFSNotDirectory, domi18n.BoundStr("path", dir.String()))
			}
		}
		return nil, stErr
	}
	if respType != fxpHandle {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(respType)), domi18n.Str("expected", "SSH_FXP_HANDLE"))
	}
	r := newWireReader(respBody)
	return r.readBytes()
}

func (c *Client) readDirBatch(ctx context.Context, handle []byte) ([]wireNameEntry, bool, error) {
	respType, respBody, err := c.roundTrip(ctx, fxpReaddir, appendWireBytes(nil, handle))
	if err != nil {
		return nil, false, err
	}
	if respType == fxpStatus {
		stErr := decodeStatus(respBody)
		if isSFTPStatusCode(stErr, fxEOF) {
			return nil, true, nil
		}
		return nil, false, stErr
	}
	if respType != fxpName {
		return nil, false, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(respType)), domi18n.Str("expected", "SSH_FXP_NAME/STATUS"))
	}
	entries, err := decodeNameList(respBody)
	return entries, false, err
}

func appendValidatedDirEntries(dst []ports.RemoteDirEntry, batch []wireNameEntry) ([]ports.RemoteDirEntry, error) {
	for _, item := range batch {
		if item.Filename == "." || item.Filename == ".." {
			continue
		}
		if len(dst) >= maxReadDirEntries {
			return nil, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPDirEntriesLimit, domi18n.Int("count", len(dst)+1), domi18n.Int("limit", maxReadDirEntries))
		}
		rn, err := pathalg.ParseRemoteName(item.Filename)
		if err != nil {
			if item.Filename == "" || strings.ContainsRune(item.Filename, '/') {
				return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "entry_name"), domi18n.BoundStr("value", item.Filename))
			}
			continue
		}
		ent, err := wireEntryToRemoteDirEntry(rn, item.Attrs)
		if err != nil {
			return nil, err
		}
		dst = append(dst, ent)
	}
	return dst, nil
}

func wireEntryToRemoteDirEntry(rn pathalg.RemoteName, a wireAttrs) (ports.RemoteDirEntry, error) {
	if a.Size > math.MaxInt64 {
		return algebraic.Zero[ports.RemoteDirEntry](), domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPRemoteSizeLimit, domi18n.Uint64("size", a.Size), domi18n.Int64("limit", math.MaxInt64))
	}
	ft, fm := posixModeToRemote(a)
	return ports.NewRemoteDirEntry(ports.RemoteDirEntrySpec{
		Name:     rn,
		FileType: ft,
		Size:     int64(a.Size),
		Mode:     fm,
		ModTime:  attrsModTime(a),
	})
}

//xops:syncclosure
//xops:borrowed
func (c *Client) WithReadFile(ctx context.Context, p pathalg.RemotePath, limits ports.ReadLimits, fn func(r io.Reader, size int64) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	return c.withReadFileScoped(ctx, p, limits, nil, func(r io.Reader, size int64) error { return fn(r, size) })
}

//xops:syncclosure
//xops:borrowed
func (c *Client) withReadFileScoped(ctx context.Context, p pathalg.RemotePath, limits ports.ReadLimits, revoked *atomic.Bool, fn func(r io.Reader, size int64) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := c.checkOpen(ctx); err != nil {
		return err
	}
	if !limits.IsValid() {
		return ports.ErrInvalidReadLimits
	}
	if !p.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return err
	}
	handle, st, err := c.openRegularForReadWire(ctx, p, wirePath)
	if err != nil {
		return err
	}
	defer c.closeHandle(ctx, handle)

	if st.Size() > limits.MaxBytes() {
		allowSysFS, sErr := c.allowDeferredSysFSRead(ctx, p, st.Size())
		if sErr != nil {
			return sErr
		}
		if !allowSysFS {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPRemoteSizeLimit, domi18n.Int64("size", st.Size()), domi18n.Int64("limit", limits.MaxBytes()))
		}
	}
	sr := &sftpScopedReader{
		client:   c,
		ctx:      ctx,
		handle:   handle,
		maxBytes: limits.MaxBytes(),
		revoked:  revoked,
	}
	defer sr.expired.Store(true)
	return fn(sr, st.Size())
}

func (c *Client) ReadChunk(ctx context.Context, p pathalg.RemotePath, offset int64, dst io.Writer, length int64) (int64, error) {
	if err := c.checkPathOp(ctx, p); err != nil {
		return 0, err
	}
	if offset < 0 || length < 0 || dst == nil {
		return 0, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "read_chunk_args"))
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return 0, err
	}
	handle, _, err := c.openRegularForReadWire(ctx, p, wirePath)
	if err != nil {
		return 0, err
	}
	defer c.closeHandle(ctx, handle)
	if length == 0 {
		return 0, nil
	}
	return c.streamReadChunk(ctx, handle, uint64(offset), dst, length)
}

func (c *Client) streamReadChunk(ctx context.Context, handle []byte, off uint64, dst io.Writer, length int64) (int64, error) {
	var total int64
	for total < length {
		want := min(int64(c.maxReadLen), length-total)
		chunk, eof, err := c.readHandleAt(ctx, handle, off+uint64(total), uint32(want))
		if err != nil {
			return total, err
		}
		if int64(len(chunk)) > want {
			return total, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "SSH_FXP_DATA"), domi18n.Int("size", len(chunk)), domi18n.Int64("limit", want))
		}
		written, wErr := writeChunkExact(dst, chunk)
		total += written
		if wErr != nil {
			return total, wErr
		}
		if eof || len(chunk) == 0 {
			return total, io.EOF
		}
	}
	return total, nil
}

func writeChunkExact(dst io.Writer, chunk []byte) (int64, error) {
	if len(chunk) == 0 {
		return 0, nil
	}
	n, err := dst.Write(chunk)
	if err != nil {
		return int64(n), err
	}
	if n != len(chunk) {
		return int64(n), io.ErrShortWrite
	}
	return int64(n), nil
}

// openRegularForReadWire 先 STAT 拦截目录与 FIFO/设备（防打开 FIFO 阻塞单线程 sftp-server），打开后再 FSTAT 防 TOCTOU。
func (c *Client) openRegularForReadWire(ctx context.Context, p pathalg.RemotePath, wirePath string) ([]byte, ports.RemoteFileStat, error) {
	preStat, err := c.Stat(ctx, p)
	if err != nil {
		return nil, algebraic.Zero[ports.RemoteFileStat](), err
	}
	if preStat.IsDir() {
		return nil, algebraic.Zero[ports.RemoteFileStat](), ports.ErrRemoteIsDir
	}
	if !preStat.IsRegular() {
		return nil, algebraic.Zero[ports.RemoteFileStat](), ports.ErrNotRegularFile
	}
	handle, err := c.openHandle(ctx, wirePath, fxfRead, wireAttrs{})
	if err != nil {
		return nil, algebraic.Zero[ports.RemoteFileStat](), err
	}
	attrs, err := c.fstatHandle(ctx, handle)
	if err != nil {
		c.closeHandle(ctx, handle)
		return nil, algebraic.Zero[ports.RemoteFileStat](), err
	}
	st, err := attrsToRemoteStat(p, attrs)
	if err != nil {
		c.closeHandle(ctx, handle)
		return nil, algebraic.Zero[ports.RemoteFileStat](), err
	}
	if st.IsDir() {
		c.closeHandle(ctx, handle)
		return nil, algebraic.Zero[ports.RemoteFileStat](), ports.ErrRemoteIsDir
	}
	if !st.IsRegular() {
		c.closeHandle(ctx, handle)
		return nil, algebraic.Zero[ports.RemoteFileStat](), ports.ErrNotRegularFile
	}
	return handle, st, nil
}

type sftpScopedReader struct {
	client    *Client
	ctx       context.Context
	handle    []byte
	offset    uint64
	readSoFar int64
	maxBytes  int64
	buf       []byte
	eof       bool
	expired   atomic.Bool
	revoked   *atomic.Bool
}

func (sr *sftpScopedReader) Read(p []byte) (int, error) {
	if sr == nil || sr.expired.Load() || (sr.revoked != nil && sr.revoked.Load()) {
		return 0, ports.ErrHandleExpired
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(sr.buf) > 0 {
		n := copy(p, sr.buf)
		sr.buf = sr.buf[n:]
		return n, nil
	}
	if sr.eof {
		return 0, io.EOF
	}
	remBudget := sr.maxBytes - sr.readSoFar
	maxRead := int64(sr.client.maxReadLen)
	want := maxRead
	if remBudget < maxRead {
		want = remBudget + 1
	}
	chunk, eof, err := sr.client.readHandleAt(sr.ctx, sr.handle, sr.offset, uint32(want))
	if err != nil {
		return 0, err
	}
	if eof || len(chunk) == 0 {
		sr.eof = true
		return 0, io.EOF
	}
	sr.offset += uint64(len(chunk))
	if int64(len(chunk)) > remBudget {
		reportedSize := sr.maxBytes
		if sr.readSoFar <= math.MaxInt64-int64(len(chunk)) {
			reportedSize = sr.readSoFar + int64(len(chunk))
		}
		return 0, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPRemoteSizeLimit, domi18n.Int64("size", reportedSize), domi18n.Int64("limit", sr.maxBytes))
	}
	sr.readSoFar += int64(len(chunk))
	n := copy(p, chunk)
	if n < len(chunk) {
		sr.buf = chunk[n:]
	}
	return n, nil
}

func (c *Client) checkPathOp(ctx context.Context, p pathalg.RemotePath) error {
	if err := c.checkOpen(ctx); err != nil {
		return err
	}
	if !p.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	return nil
}

func (c *Client) singleNameOp(ctx context.Context, pktType byte, rawPath string) (wireNameEntry, error) {
	respType, respBody, err := c.roundTrip(ctx, pktType, appendWireString(nil, rawPath))
	if err != nil {
		return wireNameEntry{}, err
	}
	if respType == fxpStatus {
		return wireNameEntry{}, decodeStatus(respBody)
	}
	if respType != fxpName {
		return wireNameEntry{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(respType)), domi18n.Str("expected", "SSH_FXP_NAME"))
	}
	entries, err := decodeNameList(respBody)
	if err != nil {
		return wireNameEntry{}, err
	}
	if len(entries) == 0 {
		return wireNameEntry{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "sftp_name_response"))
	}
	return entries[0], nil
}

func (c *Client) attrsOp(ctx context.Context, pktType byte, body []byte) (wireAttrs, error) {
	respType, respBody, err := c.roundTrip(ctx, pktType, body)
	if err != nil {
		return wireAttrs{}, err
	}
	if respType == fxpStatus {
		return wireAttrs{}, decodeStatus(respBody)
	}
	if respType != fxpAttrs {
		return wireAttrs{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(respType)), domi18n.Str("expected", "SSH_FXP_ATTRS"))
	}
	r := newWireReader(respBody)
	return decodeAttrs(&r)
}

func (c *Client) openHandle(ctx context.Context, rawPath string, pflags uint32, attrs wireAttrs) ([]byte, error) {
	body := appendWireString(nil, rawPath)
	body = appendWireUint32(body, pflags)
	body = appendWireAttrs(body, attrs)
	respType, respBody, err := c.roundTrip(ctx, fxpOpen, body)
	if err != nil {
		return nil, err
	}
	if respType == fxpStatus {
		return nil, decodeStatus(respBody)
	}
	if respType != fxpHandle {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(respType)), domi18n.Str("expected", "SSH_FXP_HANDLE"))
	}
	r := newWireReader(respBody)
	return r.readBytes()
}

func (c *Client) fstatHandle(ctx context.Context, handle []byte) (wireAttrs, error) {
	return c.attrsOp(ctx, fxpFstat, appendWireBytes(nil, handle))
}

func (c *Client) readHandleAt(ctx context.Context, handle []byte, offset uint64, length uint32) ([]byte, bool, error) {
	body := appendWireBytes(nil, handle)
	body = appendWireUint64(body, offset)
	body = appendWireUint32(body, length)
	respType, respBody, err := c.roundTrip(ctx, fxpRead, body)
	if err != nil {
		return nil, false, err
	}
	if respType == fxpStatus {
		stErr := decodeStatus(respBody)
		if isSFTPStatusCode(stErr, fxEOF) {
			return nil, true, nil
		}
		return nil, false, stErr
	}
	if respType != fxpData {
		return nil, false, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(respType)), domi18n.Str("expected", "SSH_FXP_DATA/STATUS"))
	}
	r := newWireReader(respBody)
	data, err := r.readBytes()
	return data, false, err
}
