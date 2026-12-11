package memtree_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustScriptCommandPlan(t *testing.T, script string, argv ...string) execution.CommandPlan {
	t.Helper()
	prof, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	wd, err := pathalg.ParseRemotePath("/srv/app")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: prof,
		Command: script,
		Argv:    argv,
		WorkDir: algebraic.Some(wd),
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	return cmd
}

func mustPlainCommandPlan(t *testing.T, text string) execution.CommandPlan {
	t.Helper()
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: text,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(command): %v", err)
	}
	return cmd
}

func TestRemoteSession_PlanKindScriptConsumesStdinPayloadAndRejectsDuplicateStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	scriptCmd := mustScriptCommandPlan(t, "echo \"$1\"\n", "hello!")
	wantPayload, hasPayload := scriptCmd.StdinPayload()
	if !hasPayload {
		t.Fatal("PlanKindScript 必须返回 StdinPayload")
	}

	sessDup := memtree.NewRemoteSession(func() bool { return true }, memtree.SessionFaultConfig{Output: "ok\n"})
	defer func() { _ = sessDup.Close() }()
	if err := sessDup.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: strings.NewReader(wantPayload)}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("PlanKindScript 携带非空 streams.Stdin 期望 ErrInvalidArgument，实际=%v", err)
	}
	if _, ok := sessDup.LastScriptStdin(); ok {
		t.Fatal("被拒绝的 Start 不得记录已消费脚本载荷")
	}
	if _, err := sessDup.Wait(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("被拒绝的 Start 后 Wait 期望 ErrInvalidArgument，实际=%v", err)
	}

	sessPipe := memtree.NewRemoteSession(func() bool { return true }, memtree.SessionFaultConfig{Output: "ok\n"})
	defer func() { _ = sessPipe.Close() }()
	if _, err := sessPipe.StdinPipe(); err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := sessPipe.Start(ctx, scriptCmd, ports.ExecStreams{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("StdinPipe 与 PlanKindScript 混用期望 ErrInvalidArgument，实际=%v", err)
	}

	var outBuf bytes.Buffer
	sessOK := memtree.NewRemoteSession(func() bool { return true }, memtree.SessionFaultConfig{Output: "script-done\n"})
	defer func() { _ = sessOK.Close() }()
	if err := sessOK.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: nil, Stdout: &outBuf}); err != nil {
		t.Fatalf("Start(script, Stdin=nil): %v", err)
	}
	gotPayload, ok := sessOK.LastScriptStdin()
	if !ok || gotPayload != wantPayload {
		t.Fatalf("LastScriptStdin 失配: ok=%v got=%q want=%q", ok, gotPayload, wantPayload)
	}
	if outBuf.String() != "script-done\n" {
		t.Fatalf("Stdout 失配: got=%q", outBuf.String())
	}
	out, err := sessOK.Wait(ctx)
	if err != nil || out == nil || !out.IsValid() {
		t.Fatalf("Wait(script): out=%#v err=%v", out, err)
	}
}

func TestRemoteSession_PlainCommandAndZeroValueLastScriptStdin(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zero memtree.RemoteSession
	if got, ok := zero.LastScriptStdin(); ok || got != "" {
		t.Fatalf("零值 RemoteSession.LastScriptStdin 必须失败关闭: got=%q ok=%v", got, ok)
	}

	ctx := context.Background()
	sess := memtree.NewRemoteSession(func() bool { return true }, memtree.SessionFaultConfig{})
	defer func() { _ = sess.Close() }()
	cmd := mustPlainCommandPlan(t, "echo hi")
	if err := sess.Start(ctx, cmd, ports.ExecStreams{Stdin: strings.NewReader("plain-stdin")}); err != nil {
		t.Fatalf("Start(command with stdin): %v", err)
	}
	if got, ok := sess.LastScriptStdin(); ok || got != "" {
		t.Fatalf("PlanKindCommand 不应设置 LastScriptStdin: got=%q ok=%v", got, ok)
	}
}
