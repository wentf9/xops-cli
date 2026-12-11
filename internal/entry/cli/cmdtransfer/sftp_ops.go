package cmdtransfer

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer/internal/xferfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type sftpFileClient interface {
	ReadRemoteFile(ctx context.Context, req engine.RemoteFileReadRequest) (engine.ReadFileResult, error)
	WriteRemoteFile(ctx context.Context, req engine.RemoteFileWriteRequest) (engine.WriteFileResult, error)
	PatchRemoteFile(ctx context.Context, req engine.RemoteFilePatchRequest) (engine.PatchFileResult, error)
	StatRemoteFile(ctx context.Context, req engine.RemoteStatRequest) (engine.RemoteFileStat, error)
	RenameRemoteFile(ctx context.Context, req engine.RemoteRenameRequest) error
	ListRemoteDir(ctx context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error)
	MkdirRemoteAll(ctx context.Context, req engine.RemotePathOpRequest) error
	RemoveRemoteFile(ctx context.Context, req engine.RemotePathOpRequest) error
	RemoveRemoteDir(ctx context.Context, req engine.RemotePathOpRequest) error
	ChmodRemote(ctx context.Context, req engine.RemotePathOpRequest) error
	RealPathRemote(ctx context.Context, req engine.RemotePathOpRequest) (pathalg.RemotePath, error)
	ReadLinkRemote(ctx context.Context, req engine.RemotePathOpRequest) (string, error)
}

var _ sftpFileClient = (*engine.TransferFacade)(nil)

const defaultSFTPWriteMaxBytes int64 = 16 << 20

func dispatchSFTPOp(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, parsed sftpArgs, jsonOut bool) int {
	switch parsed.sub {
	case "recover":
		client, err := clikit.RequireCap[transferRecoveryClient](clients.Transfer, "TransferRecoveryClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return runSFTPRecover(ctx, rt, clients.Streams, client, parsed, jsonOut)
	case "get":
		client, err := clikit.RequireCap[scpTransferClient](clients.Transfer, "SCPClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return runSFTPGet(ctx, rt, clients, client, parsed, jsonOut)
	case "put":
		client, err := clikit.RequireCap[scpTransferClient](clients.Transfer, "SCPClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return runSFTPPut(ctx, rt, clients, client, parsed, jsonOut)
	case "ls", "stat", "cat", "read", "write", "patch", "mkdir", "rm", "rmdir", "realpath", "readlink", "mv", "rename", "chmod":
		client, err := clikit.RequireCap[sftpFileClient](clients.Transfer, "SFTPFileClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return dispatchSFTPFileOp(ctx, rt, clients.Streams, client, parsed, jsonOut)
	default:
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "sftp"), i18n.BoundStr("sub", parsed.sub)))
	}
}

func dispatchSFTPFileOp(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	switch parsed.sub {
	case "ls":
		return runSFTPLS(ctx, rt, streams, client, parsed, jsonOut)
	case "stat":
		return runSFTPStat(ctx, rt, streams, client, parsed, jsonOut)
	case "cat", "read":
		return runSFTPRead(ctx, rt, streams, client, parsed, jsonOut)
	case "write":
		return runSFTPWrite(ctx, rt, streams, client, parsed, jsonOut)
	case "patch":
		return runSFTPPatch(ctx, rt, streams, client, parsed, jsonOut)
	case "mkdir", "rm", "rmdir", "realpath", "readlink":
		return runSFTPSimplePathOp(ctx, rt, streams, client, parsed, jsonOut)
	case "mv", "rename":
		return runSFTPRename(ctx, rt, streams, client, parsed, jsonOut)
	default:
		return runSFTPChmod(ctx, rt, streams, client, parsed, jsonOut)
	}
}

func requireTargetAndRemotePath(parsed sftpArgs) (target string, rp pathalg.RemotePath, err error) {
	if len(parsed.pos) != 2 {
		return "", rp, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.BoundStr("cmd", "sftp "+parsed.sub), i18n.Int("count", 2), i18n.Str("usage", "<target> <remote_path>"))
	}
	parsedPath, pErr := pathalg.ParseRemotePath(parsed.pos[1])
	if pErr != nil {
		return "", rp, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemotePath)), i18n.BoundStr("value", parsed.pos[1]))
	}
	return parsed.pos[0], parsedPath, nil
}

func runSFTPLS(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	target, rp, err := requireTargetAndRemotePath(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := newSFTPPathOpReq(rt, parsed, target, rp, algebraic.None[fs.FileMode]())
	var res engine.ListDirResult
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = client.ListRemoteDir(runCtx, req)
		return rErr
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitSSHError, jsonOut, trace, err)
	}
	type lsView struct {
		OK          bool                    `json:"ok"`
		OperationID security.OperationID    `json:"operation_id,omitzero"`
		TraceID     security.TraceID        `json:"trace_id,omitzero"`
		Path        pathalg.RemotePath      `json:"path"`
		Entries     []engine.RemoteDirEntry `json:"entries"`
	}
	return rt.WriteResult(jsonOut, lsView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, Path: res.Path, Entries: res.Entries}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		for _, e := range res.Entries {
			_, _ = fmt.Fprintln(w, xferfmt.FormatSFTPLSEntryLine(e, st))
		}
	})
}

func runSFTPStat(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	target, rp, err := requireTargetAndRemotePath(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := newSFTPStatReq(rt, parsed, target, rp)
	var st engine.RemoteFileStat
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		st, rErr = client.StatRemoteFile(runCtx, req)
		return rErr
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitSSHError, jsonOut, trace, err)
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, xferfmt.SFTPStatJSONView{Stat: st, Trace: trace}, func(w io.Writer) {
		style := rt.StdoutStyle(false)
		rendered := loc.T(
			i18n.KeyCLISFTPStat,
			i18n.BoundStr("path", xferfmt.PaintParam(style, termstyle.RoleAccent, st.Path().String())),
			i18n.Str("type", st.FileType().String()),
			i18n.Str("size", termkit.FormatIEC(st.Size())),
			i18n.Str("mode", fmt.Sprintf("%04o", st.Perm())),
			i18n.Str("mtime", xferfmt.FormatSFTPStatMTime(st.ModTime())),
		)
		_, _ = fmt.Fprintln(w, xferfmt.StyleCardLabels(rendered, style, termstyle.RoleLabel))
	})
}

func runSFTPRead(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	target, rp, err := requireTargetAndRemotePath(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := newSFTPReadReq(rt, parsed, target, rp)
	var res engine.ReadFileResult
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = client.ReadRemoteFile(runCtx, req)
		return rErr
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitSSHError, jsonOut, trace, err)
	}
	type readView struct {
		OK            bool                  `json:"ok"`
		OperationID   security.OperationID  `json:"operation_id,omitzero"`
		TraceID       security.TraceID      `json:"trace_id,omitzero"`
		Stat          engine.RemoteFileStat `json:"stat"`
		Digest        security.Digest       `json:"digest"`
		Encoding      string                `json:"encoding"`
		Content       string                `json:"content,omitzero"`
		ContentBase64 string                `json:"content_base64,omitzero"`
	}
	v := readView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, Stat: res.Stat, Digest: res.Digest}
	if utf8.Valid(res.Content) {
		v.Encoding = "utf-8"
		v.Content = string(res.Content)
	} else {
		v.Encoding = "base64"
		v.ContentBase64 = base64.StdEncoding.EncodeToString(res.Content)
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = w.Write(res.Content)
	})
}

func runSFTPWrite(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	target, rp, err := requireTargetAndRemotePath(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	if !parsed.symlinkPolicy.AllowsOperatorRead() {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--symlink-policy"), i18n.Str("value", parsed.symlinkPolicy.String())))
	}
	limit := parsed.maxBytes
	if limit <= 0 {
		limit = defaultSFTPWriteMaxBytes
	}
	content, _, err := rt.ReadLocalInput(ctx, parsed.filePath, parsed.symlinkPolicy, limit)
	if err != nil {
		return failSFTPWriteInputErr(rt, jsonOut, err)
	}
	req := newSFTPWriteReq(rt, parsed, target, rp, content, jsonOut)
	var res engine.WriteFileResult
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = client.WriteRemoteFile(runCtx, req)
		return rErr
	})
	if err != nil {
		return failTransferErrWithTrace(rt, clikit.ExitSSHError, jsonOut, false, trace, err)
	}
	type writeView struct {
		OK           bool                  `json:"ok"`
		OperationID  security.OperationID  `json:"operation_id,omitzero"`
		TraceID      security.TraceID      `json:"trace_id,omitzero"`
		Stat         engine.RemoteFileStat `json:"stat"`
		BytesWritten int64                 `json:"bytes_written"`
		Digest       security.Digest       `json:"digest"`
		Skipped      bool                  `json:"skipped,omitzero"`
	}
	loc := rt.Loc()
	view := writeView{
		OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID,
		Stat: res.Stat, BytesWritten: res.BytesWritten, Digest: res.Digest, Skipped: res.Skipped,
	}
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		if res.Skipped {
			_, _ = fmt.Fprintln(w, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", 1))))
			return
		}
		line := loc.T(
			i18n.KeyCLISFTPWrote,
			i18n.Str("bytes", termkit.FormatIEC(res.BytesWritten)),
			i18n.BoundStr("target", xferfmt.PaintParam(st, termstyle.RoleAccent, target)),
			i18n.BoundStr("path", xferfmt.SanitizeParam(st, rp.String())),
			i18n.Str("digest", st.Muted(res.Digest.String())),
		)
		_, _ = fmt.Fprintln(w, xferfmt.StyleBeforeArrow(line, st, termstyle.RoleSuccess))
	})
}

func failSFTPWriteInputErr(rt *clikit.Runtime, jsonOut bool, err error) int {
	exitCode := rt.Fail(clikit.ExitGeneral, jsonOut, err)
	if !jsonOut && errors.Is(err, engine.ErrSymlinkRejected) {
		_, _ = fmt.Fprintln(rt.Stderr, rt.StderrStyle(false).Hint("hint: to follow a local symlink input, retry with --symlink-policy follow_operator_source"))
	}
	return exitCode
}

func runSFTPPatch(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	target, rp, err := requireTargetAndRemotePath(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	edit, err := engine.NewTextEdit(parsed.oldText, parsed.newText, parsed.replaceAll)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--old"), i18n.BoundStr("value", parsed.oldText)))
	}
	req := newSFTPPatchReq(rt, parsed, target, rp, edit)
	var res engine.PatchFileResult
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = client.PatchRemoteFile(runCtx, req)
		return rErr
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitSSHError, jsonOut, trace, err)
	}
	type patchView struct {
		OK           bool                 `json:"ok"`
		OperationID  security.OperationID `json:"operation_id,omitzero"`
		TraceID      security.TraceID     `json:"trace_id,omitzero"`
		Path         pathalg.RemotePath   `json:"path"`
		Replacements int                  `json:"replacements"`
		BytesWritten int64                `json:"bytes_written"`
		BeforeDigest security.Digest      `json:"before_digest"`
		AfterDigest  security.Digest      `json:"after_digest"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, patchView{
		OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, Path: rp, Replacements: res.Replacements, BytesWritten: res.BytesWritten,
		BeforeDigest: res.BeforeDigest, AfterDigest: res.AfterDigest,
	}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLISFTPPatch,
			i18n.BoundStr("path", xferfmt.SanitizeParam(st, rp.String())),
			i18n.Int("replacements", res.Replacements),
			i18n.Str("bytes", termkit.FormatIEC(res.BytesWritten)),
		)
		_, _ = fmt.Fprintln(w, st.Success(line))
	})
}

func runSFTPSimplePathOp(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	target, rp, err := requireTargetAndRemotePath(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := newSFTPPathOpReq(rt, parsed, target, rp, parsed.perm)
	type pathOpView struct {
		OK          bool                 `json:"ok"`
		OperationID security.OperationID `json:"operation_id,omitzero"`
		TraceID     security.TraceID     `json:"trace_id,omitzero"`
		Action      string               `json:"action"`
		Path        pathalg.RemotePath   `json:"path"`
		Result      string               `json:"result,omitzero"`
	}
	var resolved pathalg.RemotePath
	var link string
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		switch parsed.sub {
		case "mkdir":
			return client.MkdirRemoteAll(runCtx, req)
		case "rm":
			return client.RemoveRemoteFile(runCtx, req)
		case "rmdir":
			return client.RemoveRemoteDir(runCtx, req)
		case "realpath":
			var rErr error
			resolved, rErr = client.RealPathRemote(runCtx, req)
			return rErr
		case "readlink":
			var rErr error
			link, rErr = client.ReadLinkRemote(runCtx, req)
			return rErr
		default:
			return nil
		}
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitSSHError, jsonOut, trace, err)
	}
	switch parsed.sub {
	case "realpath":
		return rt.WriteResult(jsonOut, pathOpView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, Action: "realpath", Path: rp, Result: resolved.String()}, func(w io.Writer) {
			_, _ = fmt.Fprintf(w, "%s\n", resolved)
		})
	case "readlink":
		return rt.WriteResult(jsonOut, pathOpView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, Action: "readlink", Path: rp, Result: link}, func(w io.Writer) {
			_, _ = fmt.Fprintf(w, "%s\n", link)
		})
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, pathOpView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, Action: parsed.sub, Path: rp}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLISFTPActionOK,
			i18n.Str("action", parsed.sub),
			i18n.BoundStr("path", xferfmt.PaintParam(st, termstyle.RoleAccent, rp.String())),
		)
		_, _ = fmt.Fprintln(w, xferfmt.StyleCardLabels(line, st, termstyle.RoleSuccess))
	})
}

type renameWithResultClient interface {
	RenameRemoteFileWithResult(ctx context.Context, req engine.RemoteRenameRequest) (engine.RenameFileResult, error)
}

var _ renameWithResultClient = (*engine.TransferFacade)(nil)

func runSFTPRename(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	if len(parsed.pos) != 3 {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.BoundStr("cmd", "sftp "+parsed.sub), i18n.Int("count", 3), i18n.Str("usage", "<target> <old_path> <new_path>")),
		)
	}
	oldPath, err := pathalg.ParseRemotePath(parsed.pos[1])
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldOldPath)),
				i18n.BoundStr("value", parsed.pos[1]),
			),
		)
	}
	newPath, err := pathalg.ParseRemotePath(parsed.pos[2])
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldNewPath)),
				i18n.BoundStr("value", parsed.pos[2]),
			),
		)
	}
	req := newSFTPRenameReq(rt, parsed, parsed.pos[0], oldPath, newPath, jsonOut)
	var res engine.RenameFileResult
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		if rc, ok := client.(renameWithResultClient); ok {
			var rErr error
			res, rErr = rc.RenameRemoteFileWithResult(runCtx, req)
			return rErr
		}
		return client.RenameRemoteFile(runCtx, req)
	})
	if err != nil {
		return failTransferErrWithTrace(rt, clikit.ExitSSHError, jsonOut, false, trace, err)
	}
	type mvView struct {
		OK          bool                 `json:"ok"`
		OperationID security.OperationID `json:"operation_id,omitzero"`
		TraceID     security.TraceID     `json:"trace_id,omitzero"`
		OldPath     pathalg.RemotePath   `json:"old_path"`
		NewPath     pathalg.RemotePath   `json:"new_path"`
		Skipped     bool                 `json:"skipped,omitzero"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, mvView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, OldPath: oldPath, NewPath: newPath, Skipped: res.Skipped}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		if res.Skipped {
			_, _ = fmt.Fprintln(w, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", 1))))
			return
		}
		line := loc.T(
			i18n.KeyCLISFTPRenamed,
			i18n.BoundStr("old", xferfmt.SanitizeParam(st, oldPath.String())),
			i18n.BoundStr("new", xferfmt.SanitizeParam(st, newPath.String())),
		)
		_, _ = fmt.Fprintln(w, st.Success(line))
	})
}

func runSFTPChmod(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client sftpFileClient, parsed sftpArgs, jsonOut bool) int {
	if len(parsed.pos) != 3 {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "sftp chmod"), i18n.Int("count", 3), i18n.Str("usage", "<target> <mode> <remote_path>")),
		)
	}
	mode, err := clikit.ParseOctalPerm("mode", parsed.pos[1])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	rp, err := pathalg.ParseRemotePath(parsed.pos[2])
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemotePath)),
				i18n.BoundStr("value", parsed.pos[2]),
			),
		)
	}
	req := newSFTPPathOpReq(rt, parsed, parsed.pos[0], rp, algebraic.Some(mode))
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		return client.ChmodRemote(runCtx, req)
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitSSHError, jsonOut, trace, err)
	}
	type chmodView struct {
		OK          bool                 `json:"ok"`
		OperationID security.OperationID `json:"operation_id,omitzero"`
		TraceID     security.TraceID     `json:"trace_id,omitzero"`
		Path        pathalg.RemotePath   `json:"path"`
		Mode        string               `json:"mode"`
	}
	modeStr := fmt.Sprintf("%04o", mode)
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, chmodView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID, Path: rp, Mode: modeStr}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(i18n.KeyCLISFTPChmodOK, i18n.Str("mode", modeStr), i18n.BoundStr("path", xferfmt.SanitizeParam(st, rp.String())))
		_, _ = fmt.Fprintln(w, st.Success(line))
	})
}
