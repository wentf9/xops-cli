package cmdtransfer_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestSFTP_DedicatedPerSubcommandHelpAndWindowsPathNote(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	ctx := context.Background()

	runHelp := func(loc domi18n.Locale, cmd string, args []string) string {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		factoryCalls := 0
		rt := &clikit.Runtime{
			Stdin:     strings.NewReader(""),
			Stdout:    &outBuf,
			Stderr:    &errBuf,
			Catalog:   cat,
			Localizer: cat.For(loc),
			EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				factoryCalls++
				return clikit.EngineHandle{}, nil
			},
		}
		var code int
		if cmd == "sftp" {
			code = cmdtransfer.RunSFTP(ctx, rt, args)
		} else {
			code = cmdtransfer.RunSCP(ctx, rt, args)
		}
		if code != clikit.ExitOK || factoryCalls != 0 {
			t.Fatalf("%s %v (%s): code=%d factoryCalls=%d stderr=%q", cmd, args, loc, code, factoryCalls, errBuf.String())
		}
		return outBuf.String()
	}

	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		assertSFTPHelpForLocale(t, runHelp, loc)
	}
}

func assertSFTPHelpForLocale(t *testing.T, runHelp func(domi18n.Locale, string, []string) string, loc domi18n.Locale) {
	t.Helper()
	scpHelp := runHelp(loc, "scp", []string{"--help"})
	if !strings.Contains(scpHelp, "win:/C:/Users/") || !strings.Contains(scpHelp, "Windows") {
		t.Fatalf("scp --help (%s) missing Windows forward-slash note:\n%s", loc, scpHelp)
	}
	if !strings.Contains(scpHelp, "xops sftp mkdir") || !strings.Contains(scpHelp, "--create-parents") {
		t.Fatalf("scp --help (%s) missing remote parent directory / sftp mkdir note:\n%s", loc, scpHelp)
	}
	sftpHelp := runHelp(loc, "sftp", []string{"--help"})
	if !strings.Contains(sftpHelp, "/C:/Users/") || !strings.Contains(sftpHelp, "Windows") {
		t.Fatalf("sftp --help (%s) missing Windows forward-slash note:\n%s", loc, sftpHelp)
	}
	assertAllSFTPSubcommandHelps(t, runHelp, loc, sftpHelp)
	patchHelp := runHelp(loc, "sftp", []string{"patch", "--help"})
	for _, tok := range []string{"--old", "--new", "--all", "before_digest", "after_digest"} {
		if !strings.Contains(patchHelp, tok) {
			t.Errorf("sftp patch --help (%s) missing %q:\n%s", loc, tok, patchHelp)
		}
	}
}

func assertAllSFTPSubcommandHelps(t *testing.T, runHelp func(domi18n.Locale, string, []string) string, loc domi18n.Locale, genericHelp string) {
	t.Helper()
	subs := []struct {
		sub   string
		token string
	}{
		{"ls", "xops sftp"},
		{"stat", "--follow-symlinks"},
		{"cat", "--max-bytes"},
		{"read", "--max-bytes"},
		{"get", "--resume"},
		{"put", "--resume"},
		{"write", "--create-parents"},
		{"patch", "before_digest"},
		{"mkdir", "--perm"},
		{"mv", "--no-clobber"},
		{"rename", "--no-clobber"},
		{"rm", "rmdir"},
		{"rmdir", "xops sftp"},
		{"chmod", "0600"},
		{"realpath", "result"},
		{"readlink", "result"},
		{"recover", "do_not_retry"},
	}
	for _, tc := range subs {
		viaFlag := runHelp(loc, "sftp", []string{tc.sub, "--help"})
		viaHelp := runHelp(loc, "sftp", []string{"help", tc.sub})
		if viaFlag == genericHelp {
			t.Errorf("sftp %s --help (%s) fell back to generic sftp help", tc.sub, loc)
		}
		if viaFlag != viaHelp {
			t.Errorf("sftp %s --help != sftp help %s (%s)", tc.sub, tc.sub, loc)
		}
		if !strings.Contains(viaFlag, tc.token) {
			t.Errorf("sftp %s --help (%s) missing %q:\n%s", tc.sub, loc, tc.token, viaFlag)
		}
	}
}

type relayErrStub struct {
	p3TransferStub
	relayErr error
}

func (s *relayErrStub) RelayRemoteTransfer(_ context.Context, req engine.RelayRemoteTransferRequest) (engine.RelayRemoteTransferResult, error) {
	s.lastRelayReq = req
	return engine.RelayRemoteTransferResult{}, s.relayErr
}

func TestSCPRelay_MissingDestParentHintPreservesNotFoundInTextAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	ctx := context.Background()

	coreErr := domi18n.WrapSentinel(
		engine.ErrNotFound,
		domi18n.Wrap(
			engine.ErrNotFound,
			domi18n.KeyUCTransferRelayDestParentMissing,
			domi18n.BoundStr("target", "bsd"),
			domi18n.BoundStr("path", "/no/such/file.txt"),
			domi18n.BoundStr("parent", "/no/such"),
		),
	)

	newRT := func(loc domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
		var outBuf, errBuf bytes.Buffer
		stub := &relayErrStub{relayErr: coreErr}
		rt := &clikit.Runtime{
			Stdin:     strings.NewReader(""),
			Stdout:    &outBuf,
			Stderr:    &errBuf,
			Catalog:   cat,
			Localizer: cat.For(loc),
			EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				return transferHandle(stub), nil
			},
		}
		return rt, &outBuf, &errBuf
	}

	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		rt, _, errBuf := newRT(loc)
		code := cmdtransfer.RunSCP(ctx, rt, []string{"ubuntu:/tmp/src.txt", "bsd:/no/such/file.txt"})
		if code != clikit.ExitSSHError {
			t.Fatalf("text (%s) exit=%d, want ExitSSHError", loc, code)
		}
		if !strings.Contains(errBuf.String(), "xops sftp mkdir bsd /no/such") {
			t.Fatalf("text (%s) stderr missing mkdir hint: %q", loc, errBuf.String())
		}
	}

	rt, outBuf, errBuf := newRT(domi18n.LocaleEn)
	code := cmdtransfer.RunSCP(ctx, rt, []string{"--json", "ubuntu:/tmp/src.txt", "bsd:/no/such/file.txt"})
	if code != clikit.ExitSSHError {
		t.Fatalf("json exit=%d, want ExitSSHError", code)
	}
	if errBuf.Len() != 0 {
		t.Fatalf("json mode stderr must be empty, got: %q", errBuf.String())
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outBuf.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal json error: %v raw=%q", err, outBuf.String())
	}
	if env.OK || env.ErrorCode != "not_found" {
		t.Fatalf("json envelope expected error_code=not_found, got: %+v", env)
	}
	if !strings.Contains(env.Error, "xops sftp mkdir bsd /no/such") || !strings.Contains(env.Error, "bsd:/no/such/file.txt") {
		t.Fatalf("json error missing mkdir hint or dst context: %q", env.Error)
	}
}
