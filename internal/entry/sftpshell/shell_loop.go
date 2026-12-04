package sftpshell

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	historySaveTimeout    = 5 * time.Second
	remoteCompleteTimeout = 2 * time.Second
)

// readEvalInteractiveLoop 驱动交互 TTY 行编辑主循环：
// 严格保证每次仅对单行调用 RawTerminal.WithRaw，读取完立即退场恢复 cooked 终端后再派发命令，
// 避免与 Confirm、gate 审批、--sudo --prompt-password、!、shell 或 progressui 发生嵌套 raw 死锁。
func (s *Shell) readEvalInteractiveLoop(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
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
		return s.classifyInteractiveReadErr(ctx, err)
	}
	if res.Interrupted {
		return false, nil
	}
	if res.EOF && strings.TrimSpace(res.Line) == "" {
		return true, nil
	}
	if strings.TrimSpace(res.Line) != "" {
		s.hist.Add(res.Line)
	}
	quit, fatalErr := s.handleInputLine(ctx, res.Line)
	return quit || res.EOF, fatalErr
}

func (s *Shell) classifyInteractiveReadErr(ctx context.Context, err error) (bool, error) {
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	if errors.Is(err, ErrSyntax) {
		s.writeCommandErr(err)
		return false, nil
	}
	return true, err
}

// readOneInteractiveLine 在单次 WithRaw 同步作用域内调用 lineedit.ReadLine 读取单行输入并在返回前无条件退出 raw 模式。
// 若 Tab 补全命中未缓存远端目录，必先退场 WithRaw 恢复 cooked 终端再以 2s 有界超时拉取目录（PrivilegePromptForce 强制提示模式直接跳过），
// 填充缓存后携带原 (buf, cursor) 重新进入 WithRaw，彻底杜绝原始终端下的 InteractionPort 死锁。
func (s *Shell) readOneInteractiveLine(ctx context.Context) (lineedit.Result, error) {
	var (
		initialBuf    []rune
		initialCursor int
		triggerTab    bool
	)
	for {
		cfg := lineedit.Config{
			Prompt:            s.dynamicPrompt(),
			MaxLineBytes:      maxLineBytes,
			History:           s.hist,
			Complete:          s.completer.Complete,
			ErrSyntax:         ErrSyntax,
			InitialBuf:        initialBuf,
			InitialCursor:     initialCursor,
			TriggerTabOnStart: triggerTab,
		}
		var res lineedit.Result
		err := s.rawTerm.WithRaw(ctx, func(term RawTermHandle) error {
			var rErr error
			res, rErr = lineedit.ReadLine(ctx, cfg, term)
			return rErr
		})
		if err != nil || !res.HasNeedRemoteDir {
			return res, err
		}
		s.prefetchRemoteCompleteCooked(ctx, res.NeedRemoteDir)
		initialBuf = res.PendingBuf
		initialCursor = res.PendingCursor
		triggerTab = true
	}
}

// prefetchRemoteCompleteCooked 仅在退场 raw 模式后的 cooked 终端下执行短超时远端目录列举并写入补全缓存。
func (s *Shell) prefetchRemoteCompleteCooked(ctx context.Context, dir string) {
	if s.privilege.PromptMode == engine.PrivilegePromptForce {
		// 显式强制提示提权口令（--prompt-password / PrivilegePromptForce）绝不在 Tab 补全时触发交互，写入空缓存占位避免重复退场。
		s.completer.PutRemoteCache(dir, nil)
		return
	}
	fetchCtx, cancel := context.WithTimeout(ctx, remoteCompleteTimeout)
	defer cancel()
	entries, err := s.listRemoteForComplete(fetchCtx, dir)
	if err != nil {
		s.completer.PutRemoteCache(dir, nil)
		return
	}
	s.completer.PutRemoteCache(dir, entries)
}

// readEvalBatchLoop 在非 TTY 或未注入 RawTerminal 场景下以行缓冲模式确定性执行命令流。
func (s *Shell) readEvalBatchLoop(ctx context.Context) error {
	reader := bufio.NewReaderSize(s.stdin, 4096)
	for {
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
	line, eof, tooLong, err := readBoundedLine(reader)
	if err == nil {
		return line, eof, tooLong, nil
	}
	if ctx.Err() != nil {
		return "", false, false, ctx.Err()
	}
	return "", false, false, err
}

// readBoundedLine 有界读取单行命令；若超长则继续排空至换行符或 EOF 后返回 tooLong=true，确保会话可恢复而非被撕毁。
func readBoundedLine(r *bufio.Reader) (string, bool, bool, error) {
	var b strings.Builder
	tooLong := false
	for {
		chunk, isPrefix, err := r.ReadLine()
		if !tooLong && len(chunk) > 0 {
			if b.Len()+len(chunk) > maxLineBytes {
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

func (s *Shell) loadHistory(ctx context.Context) {
	if s.noHistory || s.historyStore == nil {
		return
	}
	lines, err := s.historyStore.Load(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(s.stderr, "sftp: %s\n", s.loc.T(i18n.KeySFTPHistoryWarnLoad, i18n.BoundStr("err", s.loc.RenderError(err))))
		return
	}
	s.hist = history.New(history.DefaultMaxLines, lines)
}

func (s *Shell) saveHistory(ctx context.Context) {
	if s.noHistory || s.historyStore == nil || s.hist == nil {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), historySaveTimeout)
	defer cancel()
	if err := s.historyStore.Save(saveCtx, s.hist.Lines()); err != nil {
		_, _ = fmt.Fprintf(s.stderr, "sftp: %s\n", s.loc.T(i18n.KeySFTPHistoryWarnSave, i18n.BoundStr("err", s.loc.RenderError(err))))
	}
}

func (s *Shell) initCompleter() {
	s.completer = complete.New(complete.Config{
		Commands:         allShellCommands(),
		ListRemote:       s.listRemoteForComplete,
		ListLocal:        s.listLocalForComplete,
		DeferRemoteFetch: true,
	})
}

func allShellCommands() []string {
	return []string{
		"bye", "cat", "cd", "chmod", "chtimes", "cp", "exec", "exit", "get", "glob",
		"help", "lcd", "lcp", "lexec", "ll", "lls", "lmkdir", "lmv", "lpwd", "lrm",
		"ls", "lstat", "mkdir", "mv", "put", "pwd", "quit", "readlink", "realpath",
		"rename", "rm", "rmdir", "shell", "stat", "write",
	}
}

// listRemoteForComplete 为 Tab 补全预取远端目录条目：直接复用会话 s.remoteCall(nil)
// （保留连接池热连接且零重复 DNS/配置解析，同时兼容 TargetSpec 与预解析 Target 双启动模式），
// 并在提权选项副本上显式置 PromptMode=PrivilegePromptDeny，物理阻断任何按需提权弹窗与锁库/拒密降级弹窗。
func (s *Shell) listRemoteForComplete(ctx context.Context, dir string) ([]complete.Entry, error) {
	target := s.remoteDir
	if dir != "" {
		var err error
		target, err = resolveRemotePath(s.remoteDir, dir)
		if err != nil {
			return nil, err
		}
	}
	priv := s.privilege
	priv.PromptMode = engine.PrivilegePromptDeny
	res, err := s.eng.ListRemoteDir(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Privilege:  priv,
		Path:       target,
	})
	if err != nil {
		return nil, err
	}
	out := make([]complete.Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		out = append(out, complete.Entry{
			Name:  e.Name().String(),
			IsDir: e.FileType() == engine.RemoteFileDir,
		})
	}
	return out, nil
}

func (s *Shell) listLocalForComplete(ctx context.Context, dir string) ([]complete.Entry, error) {
	if s.localFS == nil {
		return nil, nil
	}
	target := s.localDir
	if dir != "" {
		var err error
		if target, _, err = s.resolveLocalDirArg(dir); err != nil {
			return nil, err
		}
	}
	entries, err := s.localFS.ReadDir(ctx, target)
	if err != nil {
		return nil, err
	}
	out := make([]complete.Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, complete.Entry{Name: e.Name, IsDir: e.IsDir})
	}
	return out, nil
}
