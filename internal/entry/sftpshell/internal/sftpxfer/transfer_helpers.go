package sftpxfer

import (
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const fullwidthColonRune = rune(0xFF1A)

func SplitTransferArgs(pos []sftpparse.ParsedToken) (srcArgs []sftpparse.ParsedToken, destArg string) {
	if len(pos) == 1 {
		return pos, ""
	}
	return pos[:len(pos)-1], pos[len(pos)-1].Literal()
}

func ApplySingleFilePreserveAttrs(
	req *engine.SFTPUploadRequest,
	preserve, recursive, scopedOnly, exists, isDir bool,
	mode fs.FileMode,
	modTime time.Time,
) {
	if !preserve || recursive || scopedOnly || !exists || isDir || mode&fs.ModeSymlink != 0 {
		return
	}
	if perm := mode.Perm(); perm != 0 {
		req.Perm = algebraic.Some(perm)
	}
	if !modTime.IsZero() {
		utc := modTime.UTC()
		if y := utc.Year(); y >= 1 && y <= 9999 {
			req.ModTime = algebraic.Some(utc)
		}
	}
}

func ResolvePutSymlinkPolicy(
	explicit algebraic.Option[pathalg.SymlinkPolicy],
	current pathalg.SymlinkPolicy,
	recursive, scopedLocalOnly bool,
	errSyntax error,
) (pathalg.SymlinkPolicy, error) {
	if p, ok := explicit.Get(); ok {
		return validateExplicitPutSymlinkPolicy(p, recursive, scopedLocalOnly, errSyntax)
	}
	if !isPutPolicyAllowed(current, recursive) {
		return pathalg.SymlinkReject, nil
	}
	return current, nil
}

func validateExplicitPutSymlinkPolicy(p pathalg.SymlinkPolicy, recursive, scopedLocalOnly bool, errSyntax error) (pathalg.SymlinkPolicy, error) {
	if scopedLocalOnly && p == pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject, i18n.EF(errSyntax, i18n.KeySFTPConfigScopedSymlink)
	}
	if isPutPolicyAllowed(p, recursive) {
		return p, nil
	}
	allowed := "reject|skip|follow_operator_source"
	if recursive || scopedLocalOnly {
		allowed = "reject|skip"
	}
	return pathalg.SymlinkReject, i18n.EF(errSyntax, i18n.KeySFTPInvalidSymlinkPolicy, i18n.Str("cmd", "put"), i18n.Str("value", p.String()), i18n.Str("allowed", allowed))
}

func isPutPolicyAllowed(p pathalg.SymlinkPolicy, recursive bool) bool {
	if recursive {
		return p == pathalg.SymlinkReject || p == pathalg.SymlinkSkip
	}
	return p != pathalg.SymlinkFollow && p != pathalg.SymlinkContainedRelative
}

func ResolveGetSymlinkPolicy(
	explicit algebraic.Option[pathalg.SymlinkPolicy],
	current pathalg.SymlinkPolicy,
	errSyntax error,
) (pathalg.SymlinkPolicy, error) {
	if p, ok := explicit.Get(); ok {
		if p == pathalg.SymlinkFollowOperatorSource {
			return pathalg.SymlinkReject, i18n.EF(
				errSyntax,
				i18n.KeySFTPInvalidSymlinkPolicy,
				i18n.Str("cmd", "get"),
				i18n.Str("value", p.String()),
				i18n.Str("allowed", "reject|skip|follow|contained_relative"),
			)
		}
		return p, nil
	}
	if current == pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject, nil
	}
	return current, nil
}

func WriteUploadSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, localRaw string, res engine.SCPUploadResult) {
	line := loc.T(i18n.KeySFTPOutputUploaded,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(localRaw)),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(res.RemotePath.String())),
		i18n.Int("files", res.FilesUploaded),
		i18n.Str("bytes", termkit.FormatIEC(res.BytesTransferred)),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
	if res.SymlinksSkipped > 0 {
		_, _ = fmt.Fprintln(stdout, st.Warn(loc.T(i18n.KeySFTPOutputSymlinksSkipped, i18n.Int("count", res.SymlinksSkipped))))
	}
	if res.FilesSkipped > 0 {
		_, _ = fmt.Fprintln(stdout, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", res.FilesSkipped))))
	}
}

func WriteDownloadSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, remoteSrc string, res engine.SCPDownloadResult) {
	line := loc.T(i18n.KeySFTPOutputDownloaded,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(remoteSrc)),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(res.LocalDest.String())),
		i18n.Int("files", res.FilesDownloaded),
		i18n.Str("bytes", termkit.FormatIEC(res.BytesTransferred)),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
	if res.SymlinksSkipped > 0 {
		_, _ = fmt.Fprintln(stdout, st.Warn(loc.T(i18n.KeySFTPOutputSymlinksSkipped, i18n.Int("count", res.SymlinksSkipped))))
	}
	if res.FilesSkipped > 0 {
		_, _ = fmt.Fprintln(stdout, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", res.FilesSkipped))))
	}
}

func WriteCopiedTreeSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, src string, res engine.CopyTreeResult) {
	line := loc.T(i18n.KeySFTPOutputCopiedTree,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(src)),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(res.DstPath.String())),
		i18n.Int("files", res.FilesCopied),
		i18n.Str("bytes", termkit.FormatIEC(res.BytesCopied)),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
	if res.FilesSkipped > 0 {
		_, _ = fmt.Fprintln(stdout, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", res.FilesSkipped))))
	}
}

func WriteCopiedFileSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, src string, res engine.CopyRemoteFileResult) {
	line := loc.T(i18n.KeySFTPOutputCopied,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(src)),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(res.DstPath.String())),
		i18n.Str("bytes", termkit.FormatIEC(res.BytesCopied)),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
}

func WriteWroteSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, target string, bytesWritten int64) {
	line := loc.T(i18n.KeySFTPOutputWrote,
		i18n.BoundStr("path", lineedit.SanitizeDisplay(target)),
		i18n.Str("bytes", termkit.FormatIEC(bytesWritten)),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
}

func WriteRemovedTreeSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, target string, totalRemoved int) {
	line := loc.T(i18n.KeySFTPOutputRemovedTree,
		i18n.BoundStr("path", lineedit.SanitizeDisplay(target)),
		i18n.Int("count", totalRemoved),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
}

func WriteLocalMkdirSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, path string) {
	line := loc.T(i18n.KeySFTPOutputLocalMkdir, i18n.BoundStr("path", lineedit.SanitizeDisplay(path)))
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
}

func WriteLocalRemovedSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, path string, count int) {
	line := loc.T(i18n.KeySFTPOutputLocalRemoved,
		i18n.BoundStr("path", lineedit.SanitizeDisplay(path)),
		i18n.Int("count", count),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
}

func WriteLocalCopyOrMoveSummary(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, kind engine.LocalFsOpKind, srcRaw, dstRaw string, count, skipped int) {
	if kind == engine.LocalFsOpCopy {
		line := loc.T(i18n.KeySFTPOutputLocalCopied,
			i18n.BoundStr("src", lineedit.SanitizeDisplay(srcRaw)),
			i18n.BoundStr("dest", lineedit.SanitizeDisplay(dstRaw)),
			i18n.Int("count", count),
		)
		_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
		if skipped > 0 {
			_, _ = fmt.Fprintln(stdout, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", skipped))))
		}
		return
	}
	line := loc.T(i18n.KeySFTPOutputLocalMoved,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(srcRaw)),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(dstRaw)),
	)
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Success(line))
}

func StyleCardLabels(rendered string, st termstyle.Styler) string {
	if !st.Enabled() || rendered == "" {
		return rendered
	}
	lines := strings.Split(rendered, "\n")
	for i, line := range lines {
		for idx, r := range line {
			if r == ':' || r == fullwidthColonRune {
				end := idx + utf8.RuneLen(r)
				lines[i] = st.Label(line[:end]) + line[end:]
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}
