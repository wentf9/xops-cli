package sftpxfer_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestBuildCoreOverwritePrompt_StateTransitionsAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	errCanceled := i18n.Sentinel(i18n.KeySFTPCommandCanceled)
	ctx := context.Background()

	var out bytes.Buffer
	nonInt := sftpxfer.ConfirmEnv{IsInteractive: false, Stdout: &out, Loc: enLoc, ErrCanceled: errCanceled}
	if dec, pErr := sftpxfer.BuildCoreOverwritePrompt(nonInt, nil, false)(ctx, "/srv/a.txt", false); !errors.Is(pErr, engine.ErrAlreadyExists) || dec != engine.OverwriteDecisionInvalid {
		t.Fatalf("非交互期望 ErrAlreadyExists+Invalid: dec=%v err=%v", dec, pErr)
	}

	eofEnv := sftpxfer.ConfirmEnv{
		IsInteractive: true, Stdout: &out, Loc: enLoc, ErrCanceled: errCanceled,
		ReadConfirm: func(context.Context, string) (lineedit.ConfirmResult, error) {
			return lineedit.ConfirmResult{}, io.EOF
		},
	}
	if dec, pErr := sftpxfer.BuildCoreOverwritePrompt(eofEnv, nil, false)(ctx, "/srv/a.txt", false); dec != engine.OverwriteDecisionAbort || !errors.Is(pErr, errCanceled) {
		t.Fatalf("EOF 期望 Abort+errCanceled: dec=%v err=%v", dec, pErr)
	}

	var st sftpxfer.OverwriteBatchState
	st.Mode = sftpxfer.OverwriteBatchAll
	if dec, pErr := sftpxfer.BuildCoreOverwritePrompt(nonInt, &st, true)(ctx, "/srv/b.txt", true); pErr != nil || dec != engine.OverwriteDecisionOverwriteAll {
		t.Fatalf("OverwriteAll 短路失败: dec=%v err=%v", dec, pErr)
	}
	st = sftpxfer.OverwriteBatchState{Mode: sftpxfer.OverwriteBatchSkipAll}
	out.Reset()
	if dec, pErr := sftpxfer.BuildCoreOverwritePrompt(nonInt, &st, true)(
		ctx,
		"/srv/c.txt",
		true,
	); pErr != nil || dec != engine.OverwriteDecisionSkipAll || !strings.Contains(out.String(), "skipped /srv/c.txt") {
		t.Fatalf("SkipAll 短路失败: dec=%v err=%v out=%q", dec, pErr, out.String())
	}

	customEnv := sftpxfer.ConfirmEnv{
		Stdout: &out, Loc: enLoc, ErrCanceled: errCanceled,
		CustomOverwrite: func(context.Context, string) (bool, error) { return false, nil },
	}
	if dec, pErr := sftpxfer.BuildCoreOverwritePrompt(customEnv, nil, false)(ctx, "/srv/d.txt", false); dec != engine.OverwriteDecisionAbort || !errors.Is(pErr, errCanceled) {
		t.Fatalf("CustomOverwrite 单项拒绝期望 Abort+errCanceled: dec=%v err=%v", dec, pErr)
	}
	out.Reset()
	if dec, pErr := sftpxfer.BuildCoreOverwritePrompt(customEnv, nil, true)(
		ctx,
		"/srv/d.txt",
		false,
	); dec != engine.OverwriteDecisionSkip || pErr != nil || !strings.Contains(out.String(), "skipped /srv/d.txt") {
		t.Fatalf("CustomOverwrite 多项拒绝期望 Skip: dec=%v err=%v out=%q", dec, pErr, out.String())
	}
}

func TestBuildCoreOverwritePrompt_MultiItemAndSummaryFilesSkipped(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	var out bytes.Buffer
	var usedMulti bool
	env := sftpxfer.ConfirmEnv{
		IsInteractive: true,
		Stdout:        &out,
		Loc:           enLoc,
		ErrCanceled:   i18n.Sentinel(i18n.KeySFTPCommandCanceled),
		ReadConfirm: func(context.Context, string) (lineedit.ConfirmResult, error) {
			return lineedit.ConfirmResult{Outcome: lineedit.ConfirmNo}, nil
		},
		ReadConfirmMulti: func(context.Context, string) (lineedit.ConfirmResult, error) {
			usedMulti = true
			return lineedit.ConfirmResult{Outcome: lineedit.ConfirmNo}, nil
		},
	}
	var st sftpxfer.OverwriteBatchState
	promptFn := sftpxfer.BuildCoreOverwritePrompt(env, &st, true)
	dec, err := promptFn(context.Background(), "/srv/a.txt", false)
	if err != nil || dec != engine.OverwriteDecisionSkip || !usedMulti {
		t.Fatalf("multiItem=true 核心回调期望 Skip 且走 ReadConfirmMulti: dec=%v usedMulti=%v err=%v", dec, usedMulti, err)
	}

	out.Reset()
	rp, _ := pathalg.ParseAbsRemotePath("/srv/a.txt")
	ld, _ := pathalg.ParseLocalRootedDest("a.txt")
	sftpxfer.WriteUploadSummary(&out, enLoc, termstyle.Disabled(), "a.txt", engine.SCPUploadResult{RemotePath: rp, FilesUploaded: 1, FilesSkipped: 2})
	if !strings.Contains(out.String(), "skipped 2 existing file(s)") {
		t.Fatalf("WriteUploadSummary 缺失 FilesSkipped 统计: %q", out.String())
	}
	out.Reset()
	sftpxfer.WriteDownloadSummary(&out, enLoc, termstyle.Disabled(), "/srv/a.txt", engine.SCPDownloadResult{LocalDest: ld, FilesDownloaded: 1, FilesSkipped: 3})
	if !strings.Contains(out.String(), "skipped 3 existing file(s)") {
		t.Fatalf("WriteDownloadSummary 缺失 FilesSkipped 统计: %q", out.String())
	}
}

func TestConfirmAction_ZeroValueIsFailClosedInvalid(t *testing.T) {
	var zero sftpxfer.ConfirmAction
	if zero != sftpxfer.ConfirmActionInvalid {
		t.Fatalf("zero ConfirmAction = %v, want ConfirmActionInvalid", zero)
	}
	if zero == sftpxfer.ConfirmProceed {
		t.Fatal("zero ConfirmAction must not equal ConfirmProceed")
	}
}
