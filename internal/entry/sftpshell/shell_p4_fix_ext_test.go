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
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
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

// TestSFTPShell_TabCompletionRunsOutsideWithRawAndPromptMode 验证交互 Tab 补全与提权口令模式契约：
//  1. 交互模式下按 Tab 触发未缓存远端目录列举时，必先退场 RawTerminal.WithRaw（inRaw == false）再在 cooked 态调用 ListRemoteDir，
//     且非提权场景携带 PromptMode=PrivilegePromptDeny 正常通过并复用会话 RemoteCall（不注入 BatchMode=yes）；
//  2. 开启 PrivilegePromptForce（--sudo --prompt-password）时，Tab 补全跳过 ListRemoteDir（0 次远端列举），
//     且后续 shell/exec 精确透传 PrivilegePromptForce；
//  3. --sudo（Unset/OnDemand）Tab 补全严格置 PromptMode=PrivilegePromptDeny、复用会话 RemoteCall（零重复解析、零 BatchMode 注入）
//     且保留原始 Policy/凭据字段与会话 s.privilege 状态，遇 ErrAuthFailed/ErrVaultLocked 时优雅降级不中断会话。
func TestSFTPShell_TabCompletionRunsOutsideWithRawAndPromptMode(t *testing.T) {
	defer goleak.VerifyNone(t)

	initRemote, _ := pathalg.ParseRemotePath("/work")
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	assertSFTPShellNonPrivTabCompletionPromptDeny(t, initRemote)
	assertSFTPShellForcePromptModeSkipsTabAndForwardsShellExec(t, initRemote, sudoPol)
	assertSFTPShellSudoTabCompletionPromptDenyTargetSpec(t, initRemote, sudoPol, engine.PrivilegePromptUnset)
	assertSFTPShellSudoTabCompletionPromptDenyTargetSpec(t, initRemote, sudoPol, engine.PrivilegePromptOnDemand)
	assertSFTPShellTabCompletionDenyFailureRecovers(t, initRemote, sudoPol, engine.ErrAuthFailed)
	assertSFTPShellTabCompletionDenyFailureRecovers(t, initRemote, sudoPol, engine.ErrVaultLocked)
}

func assertSFTPShellNonPrivTabCompletionPromptDeny(t *testing.T, initRemote pathalg.RemotePath) {
	t.Helper()
	var (
		capturedRealPath engine.RemotePathOpRequest
		capturedListReq  engine.RemotePathOpRequest
		capturedReadReq  engine.RemoteFileReadRequest
		listCalls        atomic.Int32
	)
	eng := &captureListReqClient{
		fakeExtendedClient: newFakeExtendedClient(),
		onRealPath:         func(req engine.RemotePathOpRequest) { capturedRealPath = req },
		onList:             func(req engine.RemotePathOpRequest) { capturedListReq = req },
		onRead:             func(req engine.RemoteFileReadRequest) { capturedReadReq = req },
	}
	seedRemoteDir(eng.fakeExtendedClient, "/work")
	seedRemoteRegular(eng.fakeExtendedClient, "/work/alpha.txt", "hello-alpha", 9001)
	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat al\t\rquit\r")}
	eng.inRawCheck = func(op string) {
		if rawTerm.inRaw.Load() {
			t.Errorf("引擎调用 %q 绝不可在 RawTerminal.WithRaw 内部执行", op)
		}
		if op == "ls" {
			listCalls.Add(1)
		}
	}

	var stdout, stderr bytes.Buffer
	cliOpts := option.UnsetOptionLayer().WithPort(2222)
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           eng,
		TargetSpec:       "web-1",
		CLIOptions:       cliOpts,
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		InitialRemoteDir: algebraic.Some(initRemote),
	})
	if err != nil {
		t.Fatalf("非提权 Tab 补全交互运行失败: %v (stderr=%q)", err, stderr.String())
	}
	if listCalls.Load() != 1 || eng.resolveCalls.Load() != 1 {
		t.Fatalf("期望 1 次 ListRemoteDir 与 1 次 ResolveTarget，实际 ls=%d resolve=%d", listCalls.Load(), eng.resolveCalls.Load())
	}
	if capturedListReq.Privilege.PromptMode != engine.PrivilegePromptDeny || capturedListReq.Privilege.Policy.IsSome() {
		t.Fatalf("非提权 Tab 补全期望 PromptMode=Deny 且无 Policy，实际=%+v", capturedListReq.Privilege)
	}
	assertRemoteCallReusedWithoutBatchMode(t, capturedRealPath.RemoteCall, capturedListReq.RemoteCall, "web-1", 2222)
	if capturedReadReq.Privilege.PromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("常规命令不得受 Tab 补全 Deny 污染，实际 PromptMode=%v", capturedReadReq.Privilege.PromptMode)
	}
	if !strings.Contains(stdout.String(), "hello-alpha") {
		t.Fatalf("Tab 补全后执行 cat alpha.txt 应输出内容，实际 stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if rawTerm.enterCount.Load() != rawTerm.exitCount.Load() || rawTerm.inRaw.Load() {
		t.Fatalf("WithRaw 进出计数不平衡: enter=%d exit=%d inRaw=%v", rawTerm.enterCount.Load(), rawTerm.exitCount.Load(), rawTerm.inRaw.Load())
	}
}

func assertSFTPShellForcePromptModeSkipsTabAndForwardsShellExec(
	t *testing.T,
	initRemote pathalg.RemotePath,
	sudoPol inventory.PrivilegePolicy,
) {
	t.Helper()
	engPriv := newFakeExtendedClient()
	seedRemoteDir(engPriv, "/work")
	seedRemoteRegular(engPriv, "/work/secret.txt", "top-secret", 9002)
	rawTermPriv := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat se\t\rshell\rexec id\rquit\r")}
	var privListCalls atomic.Int32
	engPriv.inRawCheck = func(op string) {
		if rawTermPriv.inRaw.Load() {
			t.Errorf("PrivilegePromptForce 下引擎调用 %q 绝不可在 WithRaw 内执行", op)
		}
		if op == "ls" {
			privListCalls.Add(1)
		}
	}
	var outPriv, errPriv bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           engPriv,
		TargetSpec:       "web-1",
		Privilege:        engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: engine.PrivilegePromptForce},
		Stdin:            strings.NewReader(""),
		Stdout:           &outPriv,
		Stderr:           &errPriv,
		RawTerminal:      rawTermPriv,
		InitialRemoteDir: algebraic.Some(initRemote),
	}); err != nil {
		t.Fatalf("PrivilegePromptForce 会话退出异常: %v (stderr=%q)", err, errPriv.String())
	}
	if privListCalls.Load() != 0 {
		t.Fatalf("PrivilegePromptForce 下 Tab 补全必须跳过 ListRemoteDir，实际调用=%d", privListCalls.Load())
	}
	if len(engPriv.shellReqs) != 1 || engPriv.shellReqs[0].PromptMode != engine.PrivilegePromptForce {
		t.Fatalf("shell 子命令未透传 PrivilegePromptForce: %+v", engPriv.shellReqs)
	}
	if len(engPriv.privExecReqs) != 1 || engPriv.privExecReqs[0].PromptMode != engine.PrivilegePromptForce {
		t.Fatalf("exec 子命令未透传 PrivilegePromptForce: %+v", engPriv.privExecReqs)
	}
}

func assertSFTPShellSudoTabCompletionPromptDenyTargetSpec(
	t *testing.T,
	initRemote pathalg.RemotePath,
	sudoPol inventory.PrivilegePolicy,
	sessionMode engine.PrivilegePromptMode,
) {
	t.Helper()
	var (
		capturedRealPath engine.RemotePathOpRequest
		capturedListReq  engine.RemotePathOpRequest
		capturedReadReq  engine.RemoteFileReadRequest
	)
	eng := &captureListReqClient{
		fakeExtendedClient: newFakeExtendedClient(),
		onRealPath:         func(req engine.RemotePathOpRequest) { capturedRealPath = req },
		onList:             func(req engine.RemotePathOpRequest) { capturedListReq = req },
		onRead:             func(req engine.RemoteFileReadRequest) { capturedReadReq = req },
	}
	seedRemoteDir(eng.fakeExtendedClient, "/work")
	seedRemoteRegular(eng.fakeExtendedClient, "/work/auto.txt", "auto-ok", 9003)
	targetUser, _ := option.ParseUsername("root")
	passRef, _ := secret.ParseRef("vault/sudo-pw")
	sftpSrv, _ := pathalg.ParseAbsRemotePath("/usr/libexec/sftp-server")
	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat au\t\rquit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:     eng,
		TargetSpec: "web-1",
		CLIOptions: option.UnsetOptionLayer().WithPort(2222),
		Privilege: engine.TransferPrivilegeOptions{
			Policy:         algebraic.Some(sudoPol),
			TargetUser:     algebraic.Some(targetUser),
			PasswordRef:    algebraic.Some(passRef),
			PromptMode:     sessionMode,
			SFTPServerPath: algebraic.Some(sftpSrv),
		},
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		InitialRemoteDir: algebraic.Some(initRemote),
	}); err != nil {
		t.Fatalf("--sudo(%v) Tab 补全会话退出异常: %v (stderr=%q)", sessionMode, err, stderr.String())
	}
	if eng.resolveCalls.Load() != 1 {
		t.Fatalf("--sudo Tab 补全不得触发重复 ResolveTarget，实际=%d", eng.resolveCalls.Load())
	}
	assertSudoListPrivilegeAndCall(t, capturedRealPath.RemoteCall, capturedListReq, capturedReadReq, sessionMode)
	if !strings.Contains(stdout.String(), "auto-ok") {
		t.Fatalf("--sudo Tab 补全后执行 cat auto.txt 期望输出 auto-ok，实际 stdout=%q", stdout.String())
	}
}

func assertSudoListPrivilegeAndCall(
	t *testing.T,
	sessionRC engine.RemoteCall,
	listReq engine.RemotePathOpRequest,
	readReq engine.RemoteFileReadRequest,
	sessionMode engine.PrivilegePromptMode,
) {
	t.Helper()
	if listReq.Privilege.PromptMode != engine.PrivilegePromptDeny {
		t.Fatalf("--sudo Tab 补全必须置 PromptMode=PrivilegePromptDeny，实际=%v", listReq.Privilege.PromptMode)
	}
	pol, ok := listReq.Privilege.Policy.Get()
	if !ok || pol.Method() != inventory.PrivilegePolicySudo || pol.NonInteractive() {
		t.Fatalf("--sudo Tab 补全不得改写 Policy 为 NonInteractive，实际=%+v", listReq.Privilege.Policy)
	}
	if listReq.Privilege.TargetUser.IsNone() || listReq.Privilege.PasswordRef.IsNone() || listReq.Privilege.SFTPServerPath.IsNone() {
		t.Fatalf("--sudo Tab 补全丢失会话提权子字段: %+v", listReq.Privilege)
	}
	assertRemoteCallReusedWithoutBatchMode(t, sessionRC, listReq.RemoteCall, "web-1", 2222)
	if readReq.Privilege.PromptMode != sessionMode {
		t.Fatalf("Tab 补全不得污染会话 s.privilege.PromptMode: got=%v want=%v", readReq.Privilege.PromptMode, sessionMode)
	}
}

func assertRemoteCallReusedWithoutBatchMode(
	t *testing.T,
	sessionRC engine.RemoteCall,
	listRC engine.RemoteCall,
	wantSpec string,
	wantPort uint16,
) {
	t.Helper()
	if listRC.TargetSpec != wantSpec || listRC.TargetSpec != sessionRC.TargetSpec {
		t.Fatalf("Tab 补全 TargetSpec 偏离会话 RemoteCall: got=%q session=%q want=%q", listRC.TargetSpec, sessionRC.TargetSpec, wantSpec)
	}
	if listRC.CLIOptions.BatchMode().IsSome() {
		t.Fatalf("Tab 补全严禁向 CLIOptions 注入 BatchMode（会击穿连接池 PlanDigest），实际=%+v", listRC.CLIOptions.BatchMode())
	}
	if listRC.CLIOptions.Port().OrElse(0) != wantPort {
		t.Fatalf("Tab 补全丢失会话 CLIOptions.Port: got=%d want=%d", listRC.CLIOptions.Port().OrElse(0), wantPort)
	}
	if !listRC.AllowDNSResolve || !listRC.AllowAdHocRules {
		t.Fatalf("Tab 补全未复用会话 TargetInput 解析开关: %+v", listRC.TargetInput)
	}
}

func assertSFTPShellTabCompletionDenyFailureRecovers(
	t *testing.T,
	initRemote pathalg.RemotePath,
	sudoPol inventory.PrivilegePolicy,
	injectedErr error,
) {
	t.Helper()
	var capturedListReq engine.RemotePathOpRequest
	eng := &captureListReqClient{
		fakeExtendedClient: newFakeExtendedClient(),
		listErr:            injectedErr,
		onList:             func(req engine.RemotePathOpRequest) { capturedListReq = req },
	}
	seedRemoteDir(eng.fakeExtendedClient, "/work")
	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat au\t\x15pwd\rquit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           eng,
		TargetSpec:       "web-1",
		Privilege:        engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol)},
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		InitialRemoteDir: algebraic.Some(initRemote),
	}); err != nil {
		t.Fatalf("Tab 补全遇 %v 应优雅降级继续会话，实际 err=%v", injectedErr, err)
	}
	if capturedListReq.Privilege.PromptMode != engine.PrivilegePromptDeny {
		t.Fatalf("Tab 补全期望 PromptMode=PrivilegePromptDeny，实际=%v", capturedListReq.Privilege.PromptMode)
	}
	if !strings.Contains(stdout.String(), "/work") {
		t.Fatalf("Tab 补全降级后后续 pwd 应正常输出 /work，实际 stdout=%q", stdout.String())
	}
	if rawTerm.enterCount.Load() != rawTerm.exitCount.Load() || rawTerm.inRaw.Load() {
		t.Fatalf("Tab 补全降级后 WithRaw 计数不平衡: enter=%d exit=%d inRaw=%v", rawTerm.enterCount.Load(), rawTerm.exitCount.Load(), rawTerm.inRaw.Load())
	}
}

type captureListReqClient struct {
	*fakeExtendedClient
	resolveCalls atomic.Int32
	listErr      error
	onRealPath   func(engine.RemotePathOpRequest)
	onList       func(engine.RemotePathOpRequest)
	onRead       func(engine.RemoteFileReadRequest)
}

func (c *captureListReqClient) ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error) {
	c.resolveCalls.Add(1)
	return c.fakeExtendedClient.ResolveTarget(ctx, req)
}

func (c *captureListReqClient) RealPathRemote(ctx context.Context, req engine.RemotePathOpRequest) (pathalg.RemotePath, error) {
	if c.onRealPath != nil {
		c.onRealPath(req)
	}
	return c.fakeExtendedClient.RealPathRemote(ctx, req)
}

func (c *captureListReqClient) ListRemoteDir(ctx context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error) {
	if c.onList != nil {
		c.onList(req)
	}
	if c.listErr != nil {
		return engine.ListDirResult{}, c.listErr
	}
	return c.fakeExtendedClient.ListRemoteDir(ctx, req)
}

func (c *captureListReqClient) ReadRemoteFile(ctx context.Context, req engine.RemoteFileReadRequest) (engine.ReadFileResult, error) {
	if c.onRead != nil {
		c.onRead(req)
	}
	return c.fakeExtendedClient.ReadRemoteFile(ctx, req)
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
