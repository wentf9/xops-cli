package sftpparse

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func AllShellCommands() []string {
	return []string{
		"bye", "cat", "cd", "chmod", "chtimes", "cp", "exec", "exit", "get", "glob",
		"help", "lcd", "lcp", "lexec", "ll", "lll", "lls", "lmkdir", "lmv", "lpwd",
		"lrm", "ls", "lshell", "lstat", "mkdir", "mv", "put", "pwd", "quit", "readlink",
		"realpath", "rename", "rm", "rmdir", "set", "shell", "stat", "write",
	}
}

func IsRemoteMutatingCmd(cmd string) bool {
	switch cmd {
	case "cd", "put", "write", "mv", "rename", "cp", "mkdir", "rm", "rmdir":
		return true
	default:
		return false
	}
}

func ReadBoundedLine(r *bufio.Reader, maxBytes int) (string, bool, bool, error) {
	var b strings.Builder
	tooLong := false
	for {
		chunk, isPrefix, err := r.ReadLine()
		if !tooLong && len(chunk) > 0 {
			if b.Len()+len(chunk) > maxBytes {
				tooLong = true
				b.Reset()
			} else {
				b.Write(chunk)
			}
		}
		if errors.Is(err, io.EOF) {
			return b.String(), true, tooLong, nil
		}
		if err != nil {
			return "", false, false, err
		}
		if !isPrefix {
			return b.String(), false, tooLong, nil
		}
	}
}

func ClassifyCommandError(sessionCtx, cmdCtx context.Context, err, errCanceled error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, engine.ErrEngineHalted) || errors.Is(err, engine.ErrEngineClosed) || errors.Is(err, engine.ErrOutcomeUnknown) {
		return err
	}
	if errors.Is(err, context.Canceled) && errors.Is(context.Cause(cmdCtx), errCanceled) && sessionCtx.Err() == nil {
		return errCanceled
	}
	return err
}

type PathContextError struct {
	Path string
	Err  error
}

func (e *PathContextError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err == nil {
		return e.Path
	}
	if e.Path == "" {
		return e.Err.Error()
	}
	return e.Path + ": " + e.Err.Error()
}

func (e *PathContextError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (e *PathContextError) LocalizableView() domi18n.ErrorNode {
	if e == nil {
		return domi18n.ErrorNode{}
	}
	if errors.Is(e.Err, engine.ErrNotFound) {
		return domi18n.ErrorNode{
			Sentinel: engine.ErrNotFound,
			Message:  i18n.NewMessage(i18n.KeySFTPMsgRemoteNotFound, i18n.BoundStr("path", lineedit.SanitizeDisplay(e.Path))),
		}
	}
	return domi18n.ErrorNode{Cause: e.Err}
}

func WrapRemotePathErr(path string, err error) error {
	if err == nil {
		return nil
	}
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return err
	}
	if _, ok := errors.AsType[*PathContextError](err); ok {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &PathContextError{Path: cleanPath, Err: err}
}

func FormatCommandError(loc *i18n.Localizer, err, errCanceled error) string {
	if pe, ok := errors.AsType[*PathContextError](err); ok {
		return formatPathContextError(loc, pe, errCanceled)
	}
	switch {
	case domi18n.HasErrorID(err, i18n.KeySFTPOverwriteAborted) || domi18n.HasErrorID(err, domi18n.KeyUCTransferOverwriteAborted):
		return loc.RenderError(err)
	case errors.Is(err, errCanceled):
		return loc.T(i18n.KeySFTPMsgCanceled)
	case errors.Is(err, context.DeadlineExceeded):
		return loc.T(i18n.KeySFTPMsgTimeout)
	case errors.Is(err, engine.ErrRemoteIsDir):
		if view, ok := domi18n.InspectNode(err); ok && view.Message.ID() == i18n.KeySFTPRemoveDirRequiresR {
			return loc.RenderError(err)
		}
		return loc.T(i18n.KeySFTPMsgRemoteIsDirHint, i18n.BoundStr("err", loc.RenderError(err)))
	case errors.Is(err, engine.ErrSymlinkRejected):
		return loc.T(i18n.KeySFTPMsgSymlinkRejectedHint, i18n.BoundStr("err", loc.RenderError(err)))
	case errors.Is(err, engine.ErrOutcomeUnknown):
		return loc.T(i18n.KeySFTPMsgOutcomeUnknown, i18n.BoundStr("err", loc.RenderError(err)))
	default:
		return loc.RenderError(err)
	}
}

func formatPathContextError(loc *i18n.Localizer, pe *PathContextError, errCanceled error) string {
	switch {
	case errors.Is(pe.Err, errCanceled),
		errors.Is(pe.Err, context.DeadlineExceeded),
		errors.Is(pe.Err, engine.ErrOutcomeUnknown),
		domi18n.HasErrorID(pe.Err, i18n.KeySFTPOverwriteAborted),
		domi18n.HasErrorID(pe.Err, domi18n.KeyUCTransferOverwriteAborted):
		return FormatCommandError(loc, pe.Err, errCanceled)
	case errors.Is(pe.Err, engine.ErrNotFound):
		return loc.T(i18n.KeySFTPMsgRemoteNotFound, i18n.BoundStr("path", lineedit.SanitizeDisplay(pe.Path)))
	default:
		cleanPath := lineedit.SanitizeDisplay(pe.Path)
		inner := FormatCommandError(loc, pe.Err, errCanceled)
		if cleanPath != "" && !strings.Contains(inner, cleanPath) {
			return cleanPath + ": " + inner
		}
		return inner
	}
}

func FormatStatOutput(loc *i18n.Localizer, st engine.RemoteFileStat) string {
	anchor := st.Anchor()
	anchorStr := anchor.FileType().String()
	if anchor.HasDevIno() {
		anchorStr = fmt.Sprintf("%s(dev=%d,ino=%d)", anchor.FileType().String(), anchor.Dev(), anchor.Ino())
	}
	return loc.T(i18n.KeySFTPOutputStat,
		i18n.BoundStr("path", lineedit.SanitizeDisplay(st.Path().String())),
		i18n.Str("type", st.FileType().String()),
		i18n.Str("mode", st.Mode().String()),
		i18n.Str("perm", fmt.Sprintf("%#04o", st.Perm())),
		i18n.Str("size", termkit.FormatIEC(st.Size())),
		i18n.Str("mtime", FormatMTime(st.ModTime())),
		i18n.BoundStr("anchor", anchorStr),
	)
}

func FormatHelpTopic(loc *i18n.Localizer, topic string) (string, bool) {
	if key, ok := helpTopicSpecificKey(topic); ok {
		return loc.T(key), true
	}
	switch topic {
	case "cd", "pwd", "ls", "lpwd", "lcd", "lls", "mkdir", "rmdir", "cat", "realpath", "readlink", "exit", "quit", "bye":
		return loc.T(i18n.KeySFTPHelpGeneric, i18n.BoundStr("cmd", topic)), true
	default:
		return "", false
	}
}

func helpTopicSpecificKey(topic string) (domi18n.MessageID, bool) {
	switch topic {
	case "put":
		return i18n.KeySFTPHelpPut, true
	case "get":
		return i18n.KeySFTPHelpGet, true
	case "cp":
		return i18n.KeySFTPHelpCP, true
	case "ll":
		return i18n.KeySFTPHelpLL, true
	case "lll":
		return i18n.KeySFTPHelpLLL, true
	case "rm":
		return i18n.KeySFTPHelpRM, true
	case "glob":
		return i18n.KeySFTPHelpGlob, true
	case "lmkdir", "lrm", "lcp", "lmv":
		return i18n.KeySFTPHelpLocalOps, true
	case "!", "lexec":
		return i18n.KeySFTPHelpLocalExec, true
	case "lshell":
		return i18n.KeySFTPHelpLShell, true
	case "shell":
		return i18n.KeySFTPHelpShell, true
	case "exec":
		return i18n.KeySFTPHelpExec, true
	case "mv", "rename":
		return i18n.KeySFTPHelpMV, true
	case "chmod":
		return i18n.KeySFTPHelpChmod, true
	case "chtimes":
		return i18n.KeySFTPHelpChtimes, true
	case "write":
		return i18n.KeySFTPHelpWrite, true
	case "stat":
		return i18n.KeySFTPHelpStat, true
	case "lstat":
		return i18n.KeySFTPHelpLstat, true
	case "set":
		return i18n.KeySFTPHelpSet, true
	default:
		return domi18n.MessageIDInvalid, false
	}
}
