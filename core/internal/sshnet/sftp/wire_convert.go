package sftp

import (
	"encoding/binary"
	"io/fs"
	"math"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const statVFSReplyBytes = 11 * 8

func posixModeToRemote(a wireAttrs) (ports.RemoteFileType, fs.FileMode) {
	if a.Flags&attrFlagPermissions == 0 {
		return ports.RemoteFileOther, 0
	}
	mode := fs.FileMode(a.Perm & 0o777)
	if a.Perm&posixISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if a.Perm&posixISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if a.Perm&posixISVTX != 0 {
		mode |= fs.ModeSticky
	}
	switch a.Perm & posixIFMT {
	case posixIFREG:
		return ports.RemoteFileRegular, mode
	case posixIFDIR:
		return ports.RemoteFileDir, mode | fs.ModeDir
	case posixIFLNK:
		return ports.RemoteFileSymlink, mode | fs.ModeSymlink
	case posixIFIFO:
		return ports.RemoteFileOther, mode | fs.ModeNamedPipe
	case posixIFCHR:
		return ports.RemoteFileOther, mode | fs.ModeDevice | fs.ModeCharDevice
	case posixIFBLK:
		return ports.RemoteFileOther, mode | fs.ModeDevice
	case posixIFSOCK:
		return ports.RemoteFileOther, mode | fs.ModeSocket
	default:
		return ports.RemoteFileOther, mode
	}
}

func attrsToAnchor(a wireAttrs) (ports.RemoteFileAnchor, fs.FileMode, error) {
	ft, fm := posixModeToRemote(a)
	anc, err := ports.NewRemoteFileAnchor(ft, a.HasDevIno, a.Dev, a.Ino)
	return anc, fm, err
}

func attrsModTime(a wireAttrs) time.Time {
	if a.Flags&attrFlagACModTime != 0 && a.Mtime > 0 {
		return time.Unix(int64(a.Mtime), 0).UTC()
	}
	return time.Time{}
}

func attrsToRemoteStat(p pathalg.RemotePath, a wireAttrs) (out ports.RemoteFileStat, err error) {
	if a.Size > math.MaxInt64 {
		return out, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeySFTPRemoteSizeLimit, domi18n.Uint64("size", a.Size), domi18n.Int64("limit", math.MaxInt64))
	}
	anc, fm, err := attrsToAnchor(a)
	if err != nil {
		return out, err
	}
	return ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path:    p,
		Size:    int64(a.Size),
		Mode:    fm,
		ModTime: attrsModTime(a),
		Anchor:  anc,
	})
}

func isValidSFTPTimestamp(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	utc := t.UTC()
	if utc.Year() < 1 || utc.Year() > 9999 {
		return false
	}
	sec := utc.Unix()
	return sec >= 0 && sec <= math.MaxUint32
}

func decodeStatVFSReply(body []byte) (out ports.RemoteStatVFS, err error) {
	if len(body) < statVFSReplyBytes {
		return out, domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPPacketTruncated)
	}
	if len(body) > statVFSReplyBytes {
		return out, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "statvfs_reply_length"), domi18n.Int("value", len(body)))
	}
	bsize := binary.BigEndian.Uint64(body[0:8])
	frsize := binary.BigEndian.Uint64(body[8:16])
	blockSize := frsize
	if blockSize == 0 {
		blockSize = bsize
	}
	if blockSize == 0 {
		return out, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldPositive,
			domi18n.Str("field", "statvfs_block_size"))
	}
	// body[64:72] 为协议保留字段 f_fsid，不参与空间统计。
	return ports.NewRemoteStatVFS(ports.RemoteStatVFSSpec{
		BlockSize:       blockSize,
		TotalBlocks:     binary.BigEndian.Uint64(body[16:24]),
		FreeBlocks:      binary.BigEndian.Uint64(body[24:32]),
		AvailableBlocks: binary.BigEndian.Uint64(body[32:40]),
		TotalInodes:     binary.BigEndian.Uint64(body[40:48]),
		FreeInodes:      binary.BigEndian.Uint64(body[48:56]),
		AvailableInodes: binary.BigEndian.Uint64(body[56:64]),
		Flags:           binary.BigEndian.Uint64(body[72:80]),
		NameMax:         binary.BigEndian.Uint64(body[80:88]),
	})
}
