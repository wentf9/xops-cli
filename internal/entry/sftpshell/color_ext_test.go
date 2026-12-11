package sftpshell_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func stripSGRLines(s string) string {
	return security.StripTerminalEscapes(s, security.TerminalStripOptions{PreserveNewlines: true})
}

func TestSFTPShell_IndependentStdoutStderrColorAndDisabledParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	runScript := func(outSt, errSt termstyle.Styler) (string, string) {
		sess := newFakeSessionBackend()
		now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
		sess.objs["/home/alice/run.sh"] = &fakeRemoteObj{
			fileType: engine.RemoteFileRegular,
			data:     []byte("#!/bin/sh\necho hi\n"),
			mode:     0o755,
			mtime:    now,
			ino:      20,
		}
		sess.objs["/home/alice/raw.txt"] = &fakeRemoteObj{
			fileType: engine.RemoteFileRegular,
			data:     []byte("raw-file-body\n"),
			mode:     0o644,
			mtime:    now,
			ino:      21,
		}

		script := strings.Join([]string{
			"ls",
			"ll",
			"stat note.txt",
			"set",
			"write -f created.txt hello",
			"cp -f note.txt copy.txt",
			"cat raw.txt",
			"badcmd",
			"quit",
		}, "\n") + "\n"

		var stdout, stderr bytes.Buffer
		err := sftpshell.Run(context.Background(), sftpshell.Config{
			Session:     sess,
			Stdin:       strings.NewReader(script),
			Stdout:      &stdout,
			Stderr:      &stderr,
			StdoutStyle: outSt,
			StderrStyle: errSt,
		})
		if err != nil {
			t.Fatalf("sftpshell.Run 失败: %v", err)
		}
		return stdout.String(), stderr.String()
	}

	plainOut, plainErr := runScript(termstyle.Disabled(), termstyle.Disabled())
	if strings.Contains(plainOut, "\x1b[") || strings.Contains(plainErr, "\x1b[") {
		t.Fatalf("零值 Disabled 不得输出 ANSI: stdout=%q stderr=%q", plainOut, plainErr)
	}

	onlyOut, onlyOutErr := runScript(colorSt, termstyle.Disabled())
	if strings.Contains(onlyOutErr, "\x1b[") {
		t.Fatalf("StderrStyle 禁用时 stderr 不得含 ANSI: %q", onlyOutErr)
	}
	if onlyOutErr != plainErr {
		t.Fatalf("StderrStyle 禁用时 stderr 与全禁态失配: got=%q want=%q", onlyOutErr, plainErr)
	}
	for _, want := range []string{
		"\x1b[1;34msub/\x1b[0m",
		"\x1b[36mcur@\x1b[0m",
		"\x1b[32mrun.sh\x1b[0m",
		"\x1b[2mPath:\x1b[0m",
		"\x1b[2msymlink-policy\x1b[0m = \x1b[36mreject\x1b[0m",
		"\x1b[32mwrote /home/alice/created.txt (5 B)\x1b[0m",
		"\x1b[32mcopied /home/alice/note.txt -> /home/alice/copy.txt (12 B)\x1b[0m",
		"raw-file-body\n",
	} {
		if !strings.Contains(onlyOut, want) {
			t.Fatalf("彩色 stdout 缺少期望片段 %q\nstdout=%q", want, onlyOut)
		}
	}
	if stripped := stripSGRLines(onlyOut); stripped != plainOut {
		t.Fatalf("彩色 stdout 剥离 SGR 后与禁用态不一致:\nstripped=%q\nplain   =%q", stripped, plainOut)
	}

	onlyErrOut, onlyErr := runScript(termstyle.Disabled(), colorSt)
	if strings.Contains(onlyErrOut, "\x1b[") || onlyErrOut != plainOut {
		t.Fatalf("StdoutStyle 禁用时 stdout 不得含 ANSI 且须逐字节一致: %q", onlyErrOut)
	}
	if !strings.Contains(onlyErr, "\x1b[1;31msftp:\x1b[0m \x1b[31m") {
		t.Fatalf("彩色 stderr 缺少 ErrorStrong 前缀与 Error 正文: %q", onlyErr)
	}
	if stripped := stripSGRLines(onlyErr); stripped != plainErr {
		t.Fatalf("彩色 stderr 剥离 SGR 后与禁用态不一致:\nstripped=%q\nplain   =%q", stripped, plainErr)
	}
}

func TestSFTPShell_SanitizeUntrustedErrorAndTermDumbProgress(t *testing.T) {
	defer goleak.VerifyNone(t)

	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)

	sess := newFakeSessionBackend()
	sess.onRead = func(context.Context, pathalg.RemotePath) error {
		return errors.New("boom \x1b[32m\u202efake-ok")
	}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     sess,
		Stdin:       strings.NewReader("cat note.txt\nquit\n"),
		Stdout:      &stdout,
		Stderr:      &stderr,
		StderrStyle: colorSt,
	})
	if err != nil {
		t.Fatalf("sftpshell.Run: %v", err)
	}
	errOut := stderr.String()
	if strings.Contains(errOut, "\x1b[32m") || strings.Contains(errOut, "\u202e") {
		t.Fatalf("错误消息未在着色前净化不可信转义/Bidi: %q", errOut)
	}
	if !strings.Contains(errOut, "\x1b[1;31msftp:\x1b[0m \x1b[31m") || !strings.Contains(errOut, "boom fake-ok") {
		t.Fatalf("净化后的错误未按 RoleError 渲染: %q", errOut)
	}

	sessDumb := newFakeSessionBackend()
	initRemote, _ := pathalg.ParseRemotePath("/home/alice")
	sessDumb.onUpload = func(ctx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		if req.OperationStream != nil {
			_ = req.OperationStream.Emit(ctx, mustShellDualProgressEvent(t, req.OperationStream, 512, 1024, 512, 1024, 1, 1, "uploading", "a.bin"))
		}
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 1, BytesTransferred: 1024}, nil
	}
	var dumbOut, dumbErr bytes.Buffer
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sessDumb,
		Stdin:            strings.NewReader("put -f a.bin /home/alice/a.bin\nquit\n"),
		Stdout:           &dumbOut,
		Stderr:           &dumbErr,
		StderrIsTTY:      true,
		ShowProgress:     true,
		TermDumb:         true,
		StderrStyle:      colorSt,
		InitialRemoteDir: algebraic.Some(initRemote),
	})
	if err != nil {
		t.Fatalf("TermDumb sftpshell.Run: %v", err)
	}
	if dumbErr.Len() != 0 {
		t.Fatalf("TermDumb=true 禁止向 stderr 输出进度条或控制序列: %q", dumbErr.String())
	}

	rec := newFrameRecorder()
	sessBar := newFakeSessionBackend()
	sessBar.onUpload = func(ctx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		if req.OperationStream != nil {
			_ = req.OperationStream.Emit(ctx, mustShellDualProgressEvent(t, req.OperationStream, 512, 1024, 512, 1024, 1, 1, "uploading", "a.bin"))
			rec.waitCount(t, 1, 2*time.Second)
		}
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 1, BytesTransferred: 1024}, nil
	}
	var barOut bytes.Buffer
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sessBar,
		Stdin:            strings.NewReader("put -f a.bin /home/alice/a.bin\nquit\n"),
		Stdout:           &barOut,
		Stderr:           rec,
		StderrIsTTY:      true,
		ShowProgress:     true,
		TermDumb:         false,
		StderrStyle:      colorSt,
		InitialRemoteDir: algebraic.Some(initRemote),
	})
	if err != nil {
		t.Fatalf("colored progress sftpshell.Run: %v", err)
	}
	frames := rec.snapshot()
	if len(frames) == 0 || !strings.Contains(frames[0], "\x1b[36m") {
		t.Fatalf("彩色进度条缺少 Accent 着色: %q", frames)
	}
}
