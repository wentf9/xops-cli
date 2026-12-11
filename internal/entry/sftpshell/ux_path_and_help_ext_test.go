package sftpshell_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
)

type strictRealPathSession struct {
	*fakeSessionBackend
}

func (s *strictRealPathSession) RealPath(ctx context.Context, p pathalg.RemotePath) (rp pathalg.RemotePath, err error) {
	if strings.HasPrefix(p.String(), "/nonexistent-") {
		return rp, engine.ErrNotFound
	}
	return s.fakeSessionBackend.RealPath(ctx, p)
}

func TestSFTPShell_RemoteNotFoundIncludesFailingPath(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := mustLoadCatalog(t)
	initLocal, _ := pathalg.ParseLocalDir("/work")

	script := strings.Join([]string{
		"ls /nonexistent-ls",
		"ll /nonexistent-ll",
		"stat /nonexistent-stat",
		"lstat /nonexistent-lstat",
		"cd /nonexistent-cd",
		"realpath /nonexistent-real",
		"readlink /nonexistent-link",
		"cat /nonexistent-cat",
		"quit",
	}, "\n") + "\n"

	cases := []struct {
		name   string
		locale domi18n.Locale
		suffix string
	}{
		{"zh", domi18n.LocaleZh, ": 远端路径不存在"},
		{"en", domi18n.LocaleEn, ": remote path does not exist"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := sftpshell.Run(context.Background(), sftpshell.Config{
				Session:         &strictRealPathSession{fakeSessionBackend: newFakeSessionBackend()},
				Stdin:           strings.NewReader(script),
				Stdout:          &stdout,
				Stderr:          &stderr,
				InitialLocalDir: algebraic.Some(initLocal),
				Localizer:       cat.For(tc.locale),
				NoHistory:       true,
			})
			if err != nil {
				t.Fatalf("sftpshell.Run: %v", err)
			}
			gotErr := stderr.String()
			for _, p := range []string{
				"/nonexistent-ls",
				"/nonexistent-ll",
				"/nonexistent-stat",
				"/nonexistent-lstat",
				"/nonexistent-cd",
				"/nonexistent-real",
				"/nonexistent-link",
				"/nonexistent-cat",
			} {
				wantLine := "sftp: " + p + tc.suffix
				if !strings.Contains(gotErr, wantLine) {
					t.Errorf("(%s) stderr 缺少带路径的报错 %q，实际输出:\n%s", tc.name, wantLine, gotErr)
				}
			}
		})
	}
}

func TestSFTPShell_HelpPurgesInternalJargon(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := mustLoadCatalog(t)
	initLocal, _ := pathalg.ParseLocalDir("/work")

	script := strings.Join([]string{
		"help",
		"help stat",
		"help lstat",
		"help lmkdir",
		"help lls",
		"help lll",
		"help put",
		"help get",
		"quit",
	}, "\n") + "\n"

	for _, loc := range []domi18n.Locale{domi18n.LocaleZh, domi18n.LocaleEn} {
		t.Run(loc.String(), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := sftpshell.Run(context.Background(), sftpshell.Config{
				Session:         &strictRealPathSession{fakeSessionBackend: newFakeSessionBackend()},
				Stdin:           strings.NewReader(script),
				Stdout:          &stdout,
				Stderr:          &stderr,
				InitialLocalDir: algebraic.Some(initLocal),
				Localizer:       cat.For(loc),
				NoHistory:       true,
			})
			if err != nil {
				t.Fatalf("sftpshell.Run: %v", err)
			}
			out := stdout.String()
			for _, forbidden := range []string{"LocalFS", "LocalFsOp", "FSTAT"} {
				if strings.Contains(out, forbidden) {
					t.Errorf("sftpshell help (%s) 仍残留内部术语 %q:\n%s", loc, forbidden, out)
				}
			}
		})
	}
}
