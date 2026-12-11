package wirecodec

import (
	"encoding/base64"
	"fmt"
	"io/fs"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

func FormatFileMode(mode fs.FileMode) (octalStr, humanStr string) {
	posix := uint32(mode & fs.ModePerm)
	if mode&fs.ModeSetuid != 0 {
		posix |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		posix |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		posix |= 0o1000
	}
	var buf [4]byte
	buf[0] = byte('0' + ((posix >> 9) & 7))
	buf[1] = byte('0' + ((posix >> 6) & 7))
	buf[2] = byte('0' + ((posix >> 3) & 7))
	buf[3] = byte('0' + (posix & 7))
	return string(buf[:]), mode.String()
}

func ParsePermOrOctal(perm algebraic.Option[uint32], permOctal algebraic.Option[string]) (algebraic.Option[fs.FileMode], error) {
	v, hasPerm := perm.Get()
	rawOctal, hasOctal := permOctal.Get()
	if hasPerm && hasOctal {
		return algebraic.None[fs.FileMode](), fmt.Errorf("%w: perm and perm_octal are mutually exclusive", protocol.ErrInvalidParams)
	}
	if !hasPerm && !hasOctal {
		return algebraic.None[fs.FileMode](), nil
	}
	if hasPerm {
		if v == 0 || v > 0o777 {
			return algebraic.None[fs.FileMode](), fmt.Errorf("%w: invalid file permission mode %s", protocol.ErrInvalidParams, strconv.FormatUint(uint64(v), 8))
		}
		return algebraic.Some(fs.FileMode(v)), nil
	}
	return parseStrictOctalPerm(rawOctal)
}

func parseStrictOctalPerm(raw string) (algebraic.Option[fs.FileMode], error) {
	if len(raw) < 3 || len(raw) > 4 {
		return algebraic.None[fs.FileMode](), fmt.Errorf("%w: invalid file permission mode %s", protocol.ErrInvalidParams, raw)
	}
	var parsed uint32
	for i := range len(raw) {
		c := raw[i]
		if c < '0' || c > '7' {
			return algebraic.None[fs.FileMode](), fmt.Errorf("%w: invalid file permission mode %s", protocol.ErrInvalidParams, raw)
		}
		parsed = (parsed << 3) | uint32(c-'0')
	}
	if parsed == 0 || parsed > 0o777 {
		return algebraic.None[fs.FileMode](), fmt.Errorf("%w: invalid file permission mode %s", protocol.ErrInvalidParams, raw)
	}
	return algebraic.Some(fs.FileMode(parsed)), nil
}

type RemoteFileStatDTO struct {
	Path      pathalg.RemotePath     `json:"path"`
	Size      int64                  `json:"size"`
	Mode      uint32                 `json:"mode"`
	ModeOctal string                 `json:"mode_octal"`
	ModeStr   string                 `json:"mode_str"`
	ModTime   time.Time              `json:"mod_time,omitzero"`
	Anchor    ports.RemoteFileAnchor `json:"anchor"`
}

type FileStatDTO = RemoteFileStatDTO

func EncodeRemoteFileStat(st ports.RemoteFileStat) RemoteFileStatDTO {
	octal, human := FormatFileMode(st.Mode())
	return RemoteFileStatDTO{
		Path:      st.Path(),
		Size:      st.Size(),
		Mode:      uint32(st.Mode()),
		ModeOctal: octal,
		ModeStr:   human,
		ModTime:   st.ModTime(),
		Anchor:    st.Anchor(),
	}
}

func ProjectFileStat(st ports.RemoteFileStat) FileStatDTO {
	return EncodeRemoteFileStat(st)
}

type DirEntryDTO struct {
	Name      pathalg.RemoteName   `json:"name"`
	FileType  ports.RemoteFileType `json:"file_type"`
	Size      int64                `json:"size"`
	Mode      uint32               `json:"mode"`
	ModeOctal string               `json:"mode_octal"`
	ModeStr   string               `json:"mode_str"`
	ModTime   time.Time            `json:"mod_time,omitzero"`
}

func EncodeFileStatResult(st ports.RemoteFileStat) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Stat RemoteFileStatDTO `json:"stat"`
	}{Stat: EncodeRemoteFileStat(st)})
}

func EncodeFileWriteResult(st ports.RemoteFileStat, bytesWritten int64, digest security.Digest) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Stat         RemoteFileStatDTO `json:"stat"`
		BytesWritten int64             `json:"bytes_written"`
		Digest       security.Digest   `json:"digest"`
	}{EncodeRemoteFileStat(st), bytesWritten, digest})
}

func EncodeFilePatchResult(
	beforeStat, afterStat ports.RemoteFileStat,
	beforeDigest, afterDigest security.Digest,
	replacements int,
	bytesWritten int64,
	lintWarning string,
) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		BeforeStat   RemoteFileStatDTO `json:"before_stat"`
		AfterStat    RemoteFileStatDTO `json:"after_stat"`
		BeforeDigest security.Digest   `json:"before_digest"`
		AfterDigest  security.Digest   `json:"after_digest"`
		Replacements int               `json:"replacements"`
		BytesWritten int64             `json:"bytes_written"`
		LintWarning  string            `json:"lint_warning,omitzero"`
	}{
		EncodeRemoteFileStat(beforeStat), EncodeRemoteFileStat(afterStat),
		beforeDigest, afterDigest, replacements, bytesWritten, lintWarning,
	})
}

func EncodeFileListResult(dirPath pathalg.RemotePath, entries []ports.RemoteDirEntry) (protocol.CallToolResult, error) {
	out := make([]DirEntryDTO, 0, len(entries))
	for _, e := range entries {
		octal, human := FormatFileMode(e.Mode())
		out = append(out, DirEntryDTO{
			Name:      e.Name(),
			FileType:  e.FileType(),
			Size:      e.Size(),
			Mode:      uint32(e.Mode()),
			ModeOctal: octal,
			ModeStr:   human,
			ModTime:   e.ModTime(),
		})
	}
	return protocol.NewToolSuccessResult(struct {
		Path    pathalg.RemotePath `json:"path"`
		Entries []DirEntryDTO      `json:"entries"`
	}{Path: dirPath, Entries: out})
}

func EncodeFileReadResult(
	st ports.RemoteFileStat,
	digest security.Digest,
	rawContent []byte,
	startLine, endLine int,
	hasRange, lineNumbers, includeB64 bool,
) (protocol.CallToolResult, error) {
	isUTF8 := utf8.Valid(rawContent)
	utf8Content := ""
	var sliceRes FileLineSliceResult
	if isUTF8 {
		sliceRes = SliceUTF8Lines(string(rawContent), startLine, endLine, hasRange, lineNumbers)
		utf8Content = sliceRes.Content
	}
	var contentB64 algebraic.Option[string]
	if !isUTF8 || includeB64 {
		contentB64 = algebraic.Some(base64.StdEncoding.EncodeToString(rawContent))
	}
	return protocol.NewToolSuccessResult(struct {
		Stat              RemoteFileStatDTO        `json:"stat"`
		Digest            security.Digest          `json:"digest"`
		Content           string                   `json:"content,omitzero"`
		ContentB64        algebraic.Option[string] `json:"content_b64,omitzero"`
		IsUTF8            bool                     `json:"is_utf8"`
		TotalLines        int                      `json:"total_lines,omitzero"`
		ReturnedStartLine int                      `json:"returned_start_line,omitzero"`
		ReturnedEndLine   int                      `json:"returned_end_line,omitzero"`
		Truncated         bool                     `json:"truncated,omitzero"`
	}{
		Stat:              EncodeRemoteFileStat(st),
		Digest:            digest,
		Content:           utf8Content,
		ContentB64:        contentB64,
		IsUTF8:            isUTF8,
		TotalLines:        sliceRes.TotalLines,
		ReturnedStartLine: sliceRes.ReturnedStartLine,
		ReturnedEndLine:   sliceRes.ReturnedEndLine,
		Truncated:         sliceRes.Truncated,
	})
}

func EncodeFileRenameResult(oldP, newP pathalg.RemotePath) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Renamed bool               `json:"renamed"`
		OldPath pathalg.RemotePath `json:"old_path"`
		NewPath pathalg.RemotePath `json:"new_path"`
	}{true, oldP, newP})
}

func EncodeFileMkdirResult(rp pathalg.RemotePath) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Created bool               `json:"created"`
		Path    pathalg.RemotePath `json:"path"`
	}{true, rp})
}

func EncodeFileRemoveResult(rp pathalg.RemotePath) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Removed bool               `json:"removed"`
		Path    pathalg.RemotePath `json:"path"`
	}{true, rp})
}

func EncodeFileRemoveDirResult(rp pathalg.RemotePath) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		RemovedDir bool               `json:"removed_dir"`
		Path       pathalg.RemotePath `json:"path"`
	}{true, rp})
}
