package sftpshell_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func seedRemoteDir(eng *fakeExtendedClient, dir string) {
	eng.objs[dir] = &fakeRemoteObj{
		fileType: engine.RemoteFileDir,
		mode:     fs.ModeDir | 0o755,
		mtime:    time.Now().UTC(),
		ino:      9000,
	}
}

func seedRemoteRegular(eng *fakeExtendedClient, fullPath, content string, ino uint64) {
	eng.objs[fullPath] = &fakeRemoteObj{
		fileType: engine.RemoteFileRegular,
		data:     []byte(content),
		mode:     0o644,
		mtime:    time.Now().UTC(),
		ino:      ino,
	}
}

// TestSFTPShell_TabCompletionRunsOutsideWithRawAndSkipsPromptPassword 验证 P4-sec P0 #1：
//  1. 交互模式下按 Tab 触发未缓存远端目录列举时，必须先退场 RawTerminal.WithRaw（inRaw == false）再在 cooked 态调用 ListRemoteDir，
//     填充缓存后携带原 (buf, cursor) 重新进入 WithRaw 完成补全与执行；
//  2. 开启 --sudo --prompt-password 时，Tab 补全直接跳过远端 ListRemoteDir（0 次远端列举），彻底阻断 raw 终端下提权口令死锁。
func TestSFTPShell_TabCompletionRunsOutsideWithRawAndSkipsPromptPassword(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 场景 1：正常交互会话 Tab 补全远端文件，断言 ListRemoteDir 绝不在 WithRaw 内执行。
	eng := newFakeExtendedClient()
	seedRemoteDir(eng, "/work")
	seedRemoteRegular(eng, "/work/alpha.txt", "hello-alpha", 9001)
	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat al\t\rquit\r")}

	var listCalls atomic.Int32
	eng.inRawCheck = func(op string) {
		if rawTerm.inRaw.Load() {
			t.Errorf("引擎调用 %q 绝不可在 RawTerminal.WithRaw 内部执行", op)
		}
		if op == "ls" {
			listCalls.Add(1)
		}
	}

	var stdout, stderr bytes.Buffer
	initRemote, _ := pathalg.ParseRemotePath("/work")
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           eng,
		TargetSpec:       "web-1",
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		InitialRemoteDir: algebraic.Some(initRemote),
	})
	if err != nil {
		t.Fatalf("Tab 补全交互运行失败: %v (stderr=%q)", err, stderr.String())
	}
	if listCalls.Load() != 1 {
		t.Fatalf("Tab 远端目录预取期望恰好调用 1 次 ListRemoteDir，实际=%d", listCalls.Load())
	}
	if !strings.Contains(stdout.String(), "hello-alpha") {
		t.Fatalf("Tab 补全后执行 cat alpha.txt 应输出内容，实际 stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if rawTerm.enterCount.Load() != rawTerm.exitCount.Load() || rawTerm.inRaw.Load() {
		t.Fatalf("WithRaw 进出计数不平衡: enter=%d exit=%d inRaw=%v", rawTerm.enterCount.Load(), rawTerm.exitCount.Load(), rawTerm.inRaw.Load())
	}

	// 场景 2：开启 --sudo --prompt-password 时，Tab 补全必须立即跳过远端 ListRemoteDir。
	engPriv := newFakeExtendedClient()
	seedRemoteDir(engPriv, "/work")
	seedRemoteRegular(engPriv, "/work/secret.txt", "top-secret", 9002)
	rawTermPriv := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat se\t\rquit\r")}
	var privListCalls atomic.Int32
	engPriv.inRawCheck = func(op string) {
		if rawTermPriv.inRaw.Load() {
			t.Errorf("PromptPassword 下引擎调用 %q 绝不可在 WithRaw 内执行", op)
		}
		if op == "ls" {
			privListCalls.Add(1)
		}
	}
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	var outPriv, errPriv bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           engPriv,
		TargetSpec:       "web-1",
		Privilege:        engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptPassword: true},
		Stdin:            strings.NewReader(""),
		Stdout:           &outPriv,
		Stderr:           &errPriv,
		RawTerminal:      rawTermPriv,
		InitialRemoteDir: algebraic.Some(initRemote),
	}); err != nil {
		t.Fatalf("PromptPassword 会话退出异常: %v", err)
	}
	if privListCalls.Load() != 0 {
		t.Fatalf("--sudo --prompt-password 下 Tab 补全必须跳过 ListRemoteDir，实际调用=%d", privListCalls.Load())
	}
}

// TestSFTPShell_ProgressBarStrictStderrIsTTYAndLMkdirPAndConfirmNoSteal 验证 P4-spec P1 #2/#3/#4：
//  1. 即使 RawTerminal.IsTTY()==true，只要 StderrIsTTY==false，进度条绝不向 stderr 写入 \r 或 ANSI \x1b[ 序列；
//  2. lmkdir -p sub/dir 被接受为无操作兼容标志，不报 ErrSyntax；
//  3. readConfirmLine 逐字节读取 y\n 后，stdin 中紧随其后的字节（"tail-cmd\n"）100% 完好保留，绝不被 bufio 预读窃取。
func TestSFTPShell_ProgressBarStrictStderrIsTTYAndLMkdirPAndConfirmNoSteal(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newFakeExtendedClient()
	seedRemoteDir(eng, "/work")
	seedRemoteRegular(eng, "/work/exist.txt", "old-data", 9003)
	seedRemoteRegular(eng, "/work/src.txt", "new-data", 9004)
	localRoot, _ := pathalg.ParseLocalDir(t.TempDir())
	initRemote, _ := pathalg.ParseRemotePath("/work")

	// stdin 中放 "y\nREMAINING-BYTES\n" 供 confirmRemoteOverwrite 读取，随后验证 "REMAINING-BYTES\n" 一字节未少！
	confirmStdin := bytes.NewBufferString("y\nREMAINING-BYTES\n")
	rawTerm := &fakeRawTerminal{
		tty: true,
		in:  bytes.NewBufferString("lmkdir -p sub/dir\rcp src.txt exist.txt\rget src.txt out.txt\rquit\r"),
	}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           eng,
		TargetSpec:       "web-1",
		Stdin:            confirmStdin,
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		StderrIsTTY:      false,
		ShowProgress:     true,
		InitialRemoteDir: algebraic.Some(initRemote),
		InitialLocalDir:  algebraic.Some(localRoot),
	})
	if err != nil {
		t.Fatalf("Shell.Run 失败: %v (stderr=%q)", err, stderr.String())
	}
	if strings.Contains(stderr.String(), "\x1b[") || strings.Contains(stderr.String(), "\r") {
		t.Fatalf("StderrIsTTY=false 时 stderr 绝不可包含 ANSI/CR 进度控制序列: %q", stderr.String())
	}
	if len(eng.localFsOps) != 1 || eng.localFsOps[0].Kind != engine.LocalFsOpMkdir {
		t.Fatalf("lmkdir -p 应成功派发 LocalFsOpMkdir，实际 ops=%+v", eng.localFsOps)
	}
	if confirmStdin.String() != "REMAINING-BYTES\n" {
		t.Fatalf("readConfirmLine 窃取了后续 stdin 字节: remaining=%q, want %q", confirmStdin.String(), "REMAINING-BYTES\n")
	}
}

// TestSFTPShell_CumulativeGlobLimitAcrossMultiArgs 验证多参数 glob / rm / cp 命令累计命中超过 1,000 条时失败关闭。
func TestSFTPShell_CumulativeGlobLimitAcrossMultiArgs(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newFakeExtendedClient()
	seedRemoteDir(eng, "/work")
	for i := range 600 {
		seedRemoteRegular(eng, fmt.Sprintf("/work/a-%03d.log", i), "a", uint64(10000+i))
		seedRemoteRegular(eng, fmt.Sprintf("/work/b-%03d.log", i), "b", uint64(20000+i))
	}
	initRemote, _ := pathalg.ParseRemotePath("/work")

	for _, cmdLine := range []string{
		"glob a-*.log b-*.log\n",
		"rm a-*.log b-*.log\n",
		"cp a-*.log b-*.log /work/dst\n",
	} {
		var stdout, stderr bytes.Buffer
		err := sftpshell.Run(context.Background(), sftpshell.Config{
			Engine:           eng,
			TargetSpec:       "web-1",
			Stdin:            strings.NewReader(cmdLine),
			Stdout:           &stdout,
			Stderr:           &stderr,
			BatchStopOnError: true,
			InitialRemoteDir: algebraic.Some(initRemote),
		})
		if !errors.Is(err, sftpshell.ErrSyntax) {
			t.Fatalf("命令 %q 超出累计 1000 上限期望 ErrSyntax，实际 err=%v", strings.TrimSpace(cmdLine), err)
		}
		if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobLimitExceeded {
			t.Fatalf("命令 %q 错误键期望 KeySFTPGlobLimitExceeded，实际 ok=%v id=%q err=%v", strings.TrimSpace(cmdLine), ok, id, err)
		}
	}
}
