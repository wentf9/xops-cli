package sftpshell

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpglob"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	historySaveTimeout    = 5 * time.Second
	remoteCompleteTimeout = 2 * time.Second
)

func (s *Shell) readEvalInteractiveLoop(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.isDisconnected() {
			return s.disconnectError(nil)
		}
		done, err := s.stepInteractiveLine(ctx)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

func (s *Shell) stepInteractiveLine(ctx context.Context) (bool, error) {
	res, err := s.readOneInteractiveLine(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return true, ctx.Err()
		}
		if errors.Is(err, ErrSyntax) {
			s.writeCommandErr(err)
			return false, nil
		}
		return true, err
	}
	if res.Disconnected {
		return true, s.disconnectError(nil)
	}
	if res.Interrupted {
		return false, nil
	}
	if res.EOF && strings.TrimSpace(res.Line) == "" {
		return true, nil
	}
	queued := strings.TrimSpace(res.Line) != "" && s.hist.QueuePending(res.Line)
	quit, fatalErr := s.handleInputLine(ctx, res.Line)
	if queued {
		s.flushPendingHistory(ctx)
	}
	if fatalErr == nil && s.isDisconnected() {
		return true, s.disconnectError(nil)
	}
	return quit || res.EOF, fatalErr
}

func (s *Shell) readOneInteractiveLine(ctx context.Context) (lineedit.Result, error) {
	cfg := lineedit.Config{
		Prompt: s.dynamicPrompt(), MaxLineBytes: maxLineBytes, History: s.hist,
		CompleteWorker: s.compWorker, ErrSyntax: ErrSyntax, Localizer: s.loc,
		Session: s.editSession, DisconnectCh: s.activeDisconnectCh(),
		Style: s.editStyle(), SuppressOutput: s.suppressEditOut,
	}
	var res lineedit.Result
	err := s.rawTerm.WithRaw(ctx, func(term RawTermHandle) error {
		var rErr error
		res, rErr = lineedit.ReadLine(ctx, cfg, term)
		return rErr
	})
	return res, err
}

func (s *Shell) readEvalBatchLoop(ctx context.Context) error {
	reader := bufio.NewReaderSize(s.stdin, 4096)
	for {
		if s.isDisconnected() {
			return s.disconnectError(nil)
		}
		line, eof, tooLong, err := s.readPromptLine(ctx, reader)
		if err != nil {
			return err
		}
		done, fatalErr := s.stepEvalLine(ctx, line, eof, tooLong)
		if fatalErr != nil {
			return fatalErr
		}
		if done {
			return nil
		}
	}
}

func (s *Shell) stepEvalLine(ctx context.Context, line string, eof, tooLong bool) (done bool, fatalErr error) {
	if tooLong {
		err := i18n.EF(ErrSyntax, i18n.KeySFTPLineTooLong, i18n.Int("max", maxLineBytes))
		s.writeCommandErr(err)
		if s.stopOnError {
			return true, err
		}
		return eof, nil
	}
	if eof && strings.TrimSpace(line) == "" {
		return true, nil
	}
	quit, err := s.handleInputLine(ctx, line)
	if err == nil && s.isDisconnected() {
		return true, s.disconnectError(nil)
	}
	return quit || eof, err
}

func (s *Shell) readPromptLine(ctx context.Context, reader *bufio.Reader) (string, bool, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, false, err
	}
	prompt := defaultPrompt
	if s.customPrompt != "" {
		prompt = lineedit.SanitizeDisplay(s.customPrompt)
	}
	_, _ = io.WriteString(s.stdout, prompt)
	line, eof, tooLong, err := sftpparse.ReadBoundedLine(reader, maxLineBytes)
	if err == nil {
		return line, eof, tooLong, nil
	}
	if ctx.Err() != nil {
		return "", false, false, ctx.Err()
	}
	return "", false, false, err
}

func MergeHistoryLines(diskLines, pending []string, maxLines int) []string {
	return history.MergeLines(diskLines, pending, maxLines)
}

func (s *Shell) loadHistory(ctx context.Context) error {
	if s.noHistory || s.historyStore == nil {
		return nil
	}
	ring, err := sftpxfer.LoadHistoryRing(ctx, s.historyStore.Load, history.DefaultMaxLines, s.stderr, s.loc, s.stderrStyle)
	if err != nil {
		return err
	}
	if ring != nil {
		s.hist = ring
	}
	return nil
}

func (s *Shell) flushPendingHistory(ctx context.Context) {
	if s.noHistory || s.historyStore == nil {
		return
	}
	sftpxfer.FlushPendingHistory(ctx, s.hist, s.historyStore.AppendAndMerge, historySaveTimeout, s.stderr, s.loc, s.stderrStyle)
}

func (s *Shell) initCompleter() {
	s.completer = complete.New(complete.Config{
		Commands:         sftpparse.AllShellCommands(),
		ListRemote:       s.listRemoteForComplete,
		ListLocal:        s.listLocalForComplete,
		ResolveRemoteDir: s.resolveRemoteCacheKey,
	})
	s.compWorker = complete.NewWorker(s.completer, remoteCompleteTimeout)
}

func (s *Shell) resolveRemoteCacheKey(dir string) string {
	cur := s.currentRemoteDir()
	if dir == "" {
		return cur.String()
	}
	target, err := sftpparse.ResolveRemotePath(cur, dir, ErrSyntax)
	if err != nil {
		return cur.String() + "\x00" + dir
	}
	return target.String()
}

func (s *Shell) listRemoteForComplete(ctx context.Context, dir string) ([]complete.Entry, error) {
	if s.sess == nil {
		return nil, nil
	}
	entries, err := sftpglob.ListRemoteEntries(ctx, s.currentRemoteDir(), dir, s.sess.ListDir, ErrSyntax)
	if err != nil {
		return nil, err
	}
	out := make([]complete.Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, complete.Entry{Name: e.Name, IsDir: e.IsDir})
	}
	return out, nil
}

func (s *Shell) listLocalForComplete(ctx context.Context, dir string) ([]complete.Entry, error) {
	if s.localFS == nil {
		return nil, nil
	}
	ref, err := s.resolveLocalRefFromSnapshot(s.dirSnapshot(), dir)
	if err != nil {
		return nil, err
	}
	entries, err := s.localReadDir(ctx, ref)
	if err != nil {
		return nil, err
	}
	out := make([]complete.Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, complete.Entry{Name: e.Name, IsDir: e.IsDir})
	}
	return out, nil
}
