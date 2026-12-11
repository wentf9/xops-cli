package sftp

import (
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"strconv"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	sftpProtocolVersion   uint32 = 3
	maxInboundPacketBytes        = 4 * 1024 * 1024
	maxReadDirEntries            = 1_000_000

	extPosixRename = "posix-rename@openssh.com"
	extHardlink    = "hardlink@openssh.com"
	extFsync       = "fsync@openssh.com"
	extLimits      = "limits@openssh.com"
	extStatVFS     = "statvfs@openssh.com"

	extStatDev = "stat-dev@xops.dev"
	extStatIno = "stat-ino@xops.dev"
)

const (
	fxpInit          byte = 1
	fxpVersion       byte = 2
	fxpOpen          byte = 3
	fxpClose         byte = 4
	fxpRead          byte = 5
	fxpWrite         byte = 6
	fxpLstat         byte = 7
	fxpFstat         byte = 8
	fxpSetstat       byte = 9
	fxpFsetstat      byte = 10
	fxpOpendir       byte = 11
	fxpReaddir       byte = 12
	fxpRemove        byte = 13
	fxpMkdir         byte = 14
	fxpRmdir         byte = 15
	fxpRealpath      byte = 16
	fxpStat          byte = 17
	fxpRename        byte = 18
	fxpReadlink      byte = 19
	fxpStatus        byte = 101
	fxpHandle        byte = 102
	fxpData          byte = 103
	fxpName          byte = 104
	fxpAttrs         byte = 105
	fxpExtended      byte = 200
	fxpExtendedReply byte = 201
)

const (
	fxfRead  uint32 = 0x00000001
	fxfWrite uint32 = 0x00000002
	fxfCreat uint32 = 0x00000008
	fxfExcl  uint32 = 0x00000020
)

const (
	attrFlagSize        uint32 = 0x00000001
	attrFlagUIDGID      uint32 = 0x00000002
	attrFlagPermissions uint32 = 0x00000004
	attrFlagACModTime   uint32 = 0x00000008
	attrFlagExtended    uint32 = 0x80000000

	fxOK               uint32 = 0
	fxEOF              uint32 = 1
	fxNoSuchFile       uint32 = 2
	fxPermissionDenied uint32 = 3
	fxFailure          uint32 = 4
	fxBadMessage       uint32 = 5
	fxNoConnection     uint32 = 6
	fxConnectionLost   uint32 = 7
	fxOpUnsupported    uint32 = 8
)

const (
	posixIFMT   uint32 = 0o170000
	posixIFIFO  uint32 = 0o010000
	posixIFCHR  uint32 = 0o020000
	posixIFDIR  uint32 = 0o040000
	posixIFBLK  uint32 = 0o060000
	posixIFREG  uint32 = 0o100000
	posixIFLNK  uint32 = 0o120000
	posixIFSOCK uint32 = 0o140000
	posixISUID  uint32 = 0o004000
	posixISGID  uint32 = 0o002000
	posixISVTX  uint32 = 0o001000
)

type sftpStatusError struct {
	code uint32
	msg  string
}

func (e *sftpStatusError) LocalizableView() domi18n.ErrorNode {
	if e == nil {
		return domi18n.ErrorNode{}
	}
	if e.msg == "" {
		return domi18n.ErrorNode{
			Sentinel: e.Unwrap(),
			Message:  domi18n.NewMessage(domi18n.KeySFTPStatusCode, domi18n.Uint64("code", uint64(e.code))),
		}
	}
	return domi18n.ErrorNode{
		Sentinel: e.Unwrap(),
		Message:  domi18n.NewMessage(domi18n.KeySFTPStatusCodeDetail, domi18n.Uint64("code", uint64(e.code)), domi18n.BoundStr("detail", e.msg)),
	}
}

func (e *sftpStatusError) Error() string { return domi18n.CanonicalError(e) }

func (e *sftpStatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch e.code {
	case fxNoSuchFile:
		return ports.ErrNotFound
	case fxPermissionDenied:
		return ports.ErrPermissionDenied
	case fxBadMessage:
		return ports.ErrInvalidArgument
	case fxNoConnection, fxConnectionLost:
		return ports.ErrClosed
	case fxOpUnsupported:
		return ports.ErrUnsupported
	default:
		return nil
	}
}

func isSFTPStatusCode(err error, code uint32) bool {
	if se, ok := errors.AsType[*sftpStatusError](err); ok {
		return se.code == code
	}
	return false
}

type wireAttrs struct {
	Flags     uint32
	Size      uint64
	UID       uint32
	GID       uint32
	Perm      uint32
	Atime     uint32
	Mtime     uint32
	HasDevIno bool
	Dev       uint64
	Ino       uint64
}

type wireNameEntry struct {
	Filename string
	Longname string
	Attrs    wireAttrs
}

type wireReader struct {
	buf []byte
}

func newWireReader(buf []byte) wireReader { return wireReader{buf: buf} }

func (r *wireReader) remaining() int { return len(r.buf) }

func (r *wireReader) readUint32() (uint32, error) {
	if len(r.buf) < 4 {
		return 0, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPPacketTruncated)
	}
	v := binary.BigEndian.Uint32(r.buf[:4])
	r.buf = r.buf[4:]
	return v, nil
}

func (r *wireReader) readUint64() (uint64, error) {
	if len(r.buf) < 8 {
		return 0, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPPacketTruncated)
	}
	v := binary.BigEndian.Uint64(r.buf[:8])
	r.buf = r.buf[8:]
	return v, nil
}

func (r *wireReader) readBytes() ([]byte, error) {
	n, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(r.buf)) {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPPacketTruncated)
	}
	out := r.buf[:n]
	r.buf = r.buf[n:]
	return out, nil
}

func (r *wireReader) readString() (string, error) {
	b, err := r.readBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func appendWireUint32(dst []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(dst, v) }

func appendWireUint64(dst []byte, v uint64) []byte { return binary.BigEndian.AppendUint64(dst, v) }

func appendWireBytes(dst, v []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(v)))
	return append(dst, v...)
}

func appendWireString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func appendWireAttrs(dst []byte, a wireAttrs) []byte {
	dst = appendWireUint32(dst, a.Flags)
	if a.Flags&attrFlagSize != 0 {
		dst = appendWireUint64(dst, a.Size)
	}
	if a.Flags&attrFlagUIDGID != 0 {
		dst = appendWireUint32(dst, a.UID)
		dst = appendWireUint32(dst, a.GID)
	}
	if a.Flags&attrFlagPermissions != 0 {
		dst = appendWireUint32(dst, a.Perm)
	}
	if a.Flags&attrFlagACModTime != 0 {
		dst = appendWireUint32(dst, a.Atime)
		dst = appendWireUint32(dst, a.Mtime)
	}
	return dst
}

func readRawPacket(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[:])
	if pktLen < 1 || pktLen > maxInboundPacketBytes {
		return 0, nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "sftp_packet_length"), domi18n.Uint64("value", uint64(pktLen)))
	}
	buf := make([]byte, pktLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func decodeVersionPacket(body []byte) (map[string]string, error) {
	r := newWireReader(body)
	ver, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if ver != sftpProtocolVersion {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeySFTPProtoVersion, domi18n.Uint64("version", uint64(ver)))
	}
	exts := make(map[string]string)
	for r.remaining() > 0 {
		name, err := r.readString()
		if err != nil {
			return nil, err
		}
		data, err := r.readString()
		if err != nil {
			return nil, err
		}
		exts[name] = data
	}
	return exts, nil
}

func decodeAttrs(r *wireReader) (wireAttrs, error) {
	flags, err := r.readUint32()
	if err != nil {
		return wireAttrs{}, err
	}
	a := wireAttrs{Flags: flags}
	if err := decodeCoreAttrs(r, &a); err != nil {
		return wireAttrs{}, err
	}
	if flags&attrFlagExtended != 0 {
		if err := decodeExtendedAttrs(r, &a); err != nil {
			return wireAttrs{}, err
		}
	}
	return a, nil
}

func decodeCoreAttrs(r *wireReader, a *wireAttrs) error {
	if a.Flags&attrFlagSize != 0 {
		v, err := r.readUint64()
		if err != nil {
			return err
		}
		a.Size = v
	}
	if err := decodeUIDGIDAndPerm(r, a); err != nil {
		return err
	}
	if a.Flags&attrFlagACModTime != 0 {
		at, e1 := r.readUint32()
		mt, e2 := r.readUint32()
		if err := cmp.Or(e1, e2); err != nil {
			return err
		}
		a.Atime, a.Mtime = at, mt
	}
	return nil
}

func decodeUIDGIDAndPerm(r *wireReader, a *wireAttrs) error {
	if a.Flags&attrFlagUIDGID != 0 {
		uid, e1 := r.readUint32()
		gid, e2 := r.readUint32()
		if err := cmp.Or(e1, e2); err != nil {
			return err
		}
		a.UID, a.GID = uid, gid
	}
	if a.Flags&attrFlagPermissions != 0 {
		p, err := r.readUint32()
		if err != nil {
			return err
		}
		a.Perm = p
	}
	return nil
}

func decodeExtendedAttrs(r *wireReader, a *wireAttrs) error {
	count, err := r.readUint32()
	if err != nil {
		return err
	}
	var gotDev, gotIno bool
	var dev, ino uint64
	for range count {
		k, e1 := r.readString()
		val, e2 := r.readBytes()
		if err := cmp.Or(e1, e2); err != nil {
			return err
		}
		applyExtendedAnchorAttr(k, val, &dev, &gotDev, &ino, &gotIno)
	}
	if gotDev && gotIno {
		a.HasDevIno, a.Dev, a.Ino = true, dev, ino
	}
	return nil
}

func applyExtendedAnchorAttr(k string, val []byte, dev *uint64, gotDev *bool, ino *uint64, gotIno *bool) {
	switch k {
	case extStatDev:
		if parsed, pErr := parseUint64Attr(val); pErr == nil {
			*dev, *gotDev = parsed, true
		}
	case extStatIno:
		if parsed, pErr := parseUint64Attr(val); pErr == nil {
			*ino, *gotIno = parsed, true
		}
	}
}

func parseUint64Attr(raw []byte) (uint64, error) {
	if len(raw) == 8 {
		return binary.BigEndian.Uint64(raw), nil
	}
	return strconv.ParseUint(string(raw), 10, 64)
}

func decodeStatus(payload []byte) error {
	r := newWireReader(payload)
	code, err := r.readUint32()
	if err != nil {
		return err
	}
	if code == fxOK {
		return nil
	}
	var msg string
	if r.remaining() >= 4 {
		if m, mErr := r.readString(); mErr == nil {
			msg = m
		}
	}
	return &sftpStatusError{code: code, msg: msg}
}

func decodeNameList(payload []byte) ([]wireNameEntry, error) {
	r := newWireReader(payload)
	count, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if count > maxReadDirEntries {
		return nil, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPDirEntriesLimit, domi18n.Uint64("count", uint64(count)), domi18n.Int("limit", maxReadDirEntries))
	}
	entries := make([]wireNameEntry, 0, min(int(count), 1024))
	for range count {
		fn, err := r.readString()
		if err != nil {
			return nil, err
		}
		ln, err := r.readString()
		if err != nil {
			return nil, err
		}
		attrs, err := decodeAttrs(&r)
		if err != nil {
			return nil, err
		}
		entries = append(entries, wireNameEntry{Filename: fn, Longname: ln, Attrs: attrs})
	}
	return entries, nil
}
