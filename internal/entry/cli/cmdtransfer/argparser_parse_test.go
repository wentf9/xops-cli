package cmdtransfer

import (
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	rooti18n "github.com/wentf9/xops-cli/internal/i18n"
)

func assertTransferUsageErrID(t *testing.T, label string, err error, want domi18n.MessageID) {
	t.Helper()
	if !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("%s 期望 ErrUsage，实际=%v", label, err)
	}
	got, ok := domi18n.ErrorID(err)
	if !ok || got != want {
		t.Fatalf("%s ErrorID=(%q,%v), want %q (err=%v)", label, got, ok, want, err)
	}
}

func transferOptUser(layer option.OptionLayer) string {
	if u, ok := layer.User().Get(); ok {
		return u.String()
	}
	return ""
}

func TestParseSCPArgs_LongAliasesOrderingAndPostTargetFlags(t *testing.T) {
	defer goleak.VerifyNone(t)

	got, err := parseSCPArgs([]string{
		"/tmp/src.bin", "web:/srv/dst.bin",
		"--port", "2222", "-P", "2200",
		"--user", "ops", "-l", "other",
		"--identity", "/keys/k1", "--identity-file", "/keys/k2",
		"--proxy-jump", "bastion1", "--jump", "bastion2",
		"--option", "ConnectTimeout=15", "-o", "ConnectTimeout=30",
		"--cipher", "aes256-gcm@openssh.com",
		"--ipv4", "--ipv6",
		"--verbose", "-v", "--preserve", "-r",
	})
	if err != nil {
		t.Fatalf("parseSCPArgs 长别名解析失败: %v", err)
	}
	assertTransferSSHOptions(t, got.cliOpts, 2222, "ops", []string{"/keys/k1", "/keys/k2"}, "bastion1", 15*time.Second, "aes256-gcm@openssh.com", option.AddressFamilyInet6)
	if got.diag.Verbosity != 2 || got.diag.Quiet || !got.preserve || !got.recursive {
		t.Fatalf("scp 诊断/布尔标志失配: diag=%+v preserve=%v recursive=%v", got.diag, got.preserve, got.recursive)
	}

	got2, err := parseSCPArgs([]string{"-p", "-P2201", "--ipv6", "-4", "-o", "AddressFamily=inet6", "/tmp/a", "web:/tmp/b"})
	if err != nil {
		t.Fatalf("parseSCPArgs -p/-P/-4 解析失败: %v", err)
	}
	if !got2.preserve || got2.cliOpts.Port().OrElse(0) != 2201 || got2.cliOpts.AddressFamily().OrElse(option.AddressFamilyUnset) != option.AddressFamilyInet {
		t.Fatalf("-p/-P/-4 语义失配: preserve=%v port=%v fam=%v", got2.preserve, got2.cliOpts.Port(), got2.cliOpts.AddressFamily())
	}

	for _, bad := range [][]string{
		{"--ipv4=false", "/tmp/a", "web:/tmp/b"},
		{"--ipv6=true", "/tmp/a", "web:/tmp/b"},
	} {
		_, err := parseSCPArgs(bad)
		assertTransferUsageErrID(t, "scp "+bad[0], err, rooti18n.KeyCLIInvalidBoolFlag)
	}
}

func TestParseSCPArgs_QuietVerboseInterleavingAndIFileReject(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name      string
		args      []string
		wantQuiet bool
		wantVerb  uint8
	}{
		{"long_quiet", []string{"--quiet", "a", "web:/b"}, true, 0},
		{"short_q", []string{"-q", "a", "web:/b"}, true, 0},
		{"short_q_then_quiet_false", []string{"-q", "--quiet=false", "a", "web:/b"}, false, 0},
		{"verbose_then_quiet", []string{"-vv", "--quiet", "a", "web:/b"}, true, 0},
		{"quiet_then_verbose", []string{"--quiet", "-vv", "a", "web:/b"}, false, 2},
		{"verbose_then_verbose_false", []string{"-vv", "--verbose=false", "a", "web:/b"}, false, 0},
		{"verbose_reset_then_v", []string{"-vv", "--verbose=false", "-v", "a", "web:/b"}, false, 1},
		{"quiet_then_verbose_false_keeps_quiet", []string{"--quiet", "--verbose=false", "a", "web:/b"}, true, 0},
		{"verbose_then_quiet_false_keeps_verbose", []string{"-vv", "--quiet=false", "a", "web:/b"}, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseSCPArgs(tc.args)
			if err != nil {
				t.Fatalf("parseSCPArgs(%v) 失败: %v", tc.args, err)
			}
			if got.diag.Quiet != tc.wantQuiet || got.isQuiet() != tc.wantQuiet || got.diag.Verbosity != tc.wantVerb {
				t.Fatalf("diag 失配: got=%+v isQuiet=%v wantQuiet=%v wantVerb=%d", got.diag, got.isQuiet(), tc.wantQuiet, tc.wantVerb)
			}
		})
	}

	for _, args := range [][]string{
		{"-I", "hosts.txt", "a", "web:/b"},
		{"-Ihosts.txt", "a", "web:/b"},
		{"--ifile", "hosts.txt", "a", "web:/b"},
		{"--ifile=hosts.txt", "a", "web:/b"},
		{"--ifile=", "a", "web:/b"},
	} {
		_, err := parseSCPArgs(args)
		assertTransferUsageErrID(t, "scp "+args[0], err, rooti18n.KeyCLISCPIFileForbidden)
	}
	_, err := parseSCPArgs([]string{"-I"})
	assertTransferUsageErrID(t, "scp -I missing", err, rooti18n.KeyCLIMissingShortValue)
	_, err = parseSCPArgs([]string{"--ifile"})
	assertTransferUsageErrID(t, "scp --ifile missing", err, rooti18n.KeyCLIMissingLongValue)
}

func TestParseSFTPArgs_LongAliasesSubcommandAndDiag(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertSFTPLongAliases(t)
	assertSFTPSubcommandTransitions(t)
	assertSFTPDiagAndNoValueEq(t)
}

func assertSFTPLongAliases(t *testing.T) {
	t.Helper()
	got, err := parseSFTPArgs([]string{
		"--port", "2222", "-p", "2200", "-P", "2201",
		"ls", "web", "/etc",
		"--user", "ops",
		"--identity-file", "/keys/a", "--identity", "/keys/b",
		"--jump", "jump1",
		"--option", "ConnectTimeout=12",
		"--cipher", "chacha20-poly1305@openssh.com",
		"-6", "--ipv4",
		"--verbose", "--verbose",
	})
	if err != nil {
		t.Fatalf("parseSFTPArgs 失败: %v", err)
	}
	if got.sub != "ls" || !slices.Equal(got.pos, []string{"web", "/etc"}) {
		t.Fatalf("sftp 子命令/位置参数失配: sub=%q pos=%v", got.sub, got.pos)
	}
	assertTransferSSHOptions(t, got.cliOpts, 2222, "ops", []string{"/keys/a", "/keys/b"}, "jump1", 12*time.Second, "chacha20-poly1305@openssh.com", option.AddressFamilyInet)
	if got.diag.Verbosity != 2 || got.diag.Quiet {
		t.Fatalf("sftp diag 失配: %+v", got.diag)
	}
}

func assertSFTPSubcommandTransitions(t *testing.T) {
	t.Helper()
	reentry, err := parseSFTPArgs([]string{"ls", "ls", "/etc"})
	if err != nil || reentry.sub != "ls" || !slices.Equal(reentry.pos, []string{"ls", "/etc"}) {
		t.Fatalf("sftp ls ls /etc 应单次跃迁且次词作主机名: got=(%q,%v) err=%v", reentry.sub, reentry.pos, err)
	}
	readAlias, err := parseSFTPArgs([]string{"read", "web", "/etc/hosts"})
	if err != nil || readAlias.sub != "cat" {
		t.Fatalf("sftp read 应归一化为 cat: got=%q err=%v", readAlias.sub, err)
	}
	renameAlias, err := parseSFTPArgs([]string{"rename", "web", "/a", "/b"})
	if err != nil || renameAlias.sub != "mv" {
		t.Fatalf("sftp rename 应归一化为 mv: got=%q err=%v", renameAlias.sub, err)
	}
	for _, host := range []string{"help", "ls"} {
		dashGot, dErr := parseSFTPArgs([]string{"--", host})
		if dErr != nil || dashGot.sub != "" || dashGot.common.ShowHelp || !slices.Equal(dashGot.pos, []string{host}) {
			t.Fatalf("sftp -- %s 应按交互目标保留而非子命令: sub=%q help=%v pos=%v err=%v", host, dashGot.sub, dashGot.common.ShowHelp, dashGot.pos, dErr)
		}
	}
}

func assertSFTPDiagAndNoValueEq(t *testing.T) {
	t.Helper()
	qCleared, err := parseSFTPArgs([]string{"-q", "--quiet=false", "web"})
	if err != nil || qCleared.diag.Quiet {
		t.Fatalf("sftp -q --quiet=false 应取消静默: diag=%+v err=%v", qCleared.diag, err)
	}
	qOverV, err := parseSFTPArgs([]string{"-vv", "--quiet", "web"})
	if err != nil || !qOverV.diag.Quiet || qOverV.diag.Verbosity != 0 {
		t.Fatalf("sftp -vv --quiet 应静默并清零 verbosity: diag=%+v err=%v", qOverV.diag, err)
	}
	_, err = parseSFTPArgs([]string{"--ipv4=false", "web"})
	assertTransferUsageErrID(t, "sftp --ipv4=false", err, rooti18n.KeyCLIInvalidBoolFlag)

	fParsed, err := parseSFTPArgs([]string{"-f", "--concurrency", "8", "--chunk-size", "1048576", "--preserve", "--resume", "-r", "web-01"})
	if err != nil || !fParsed.force || fParsed.noClobber || fParsed.concurrency != 8 || fParsed.chunkSize != 1048576 || !fParsed.preserve || !fParsed.resume || !fParsed.recursive {
		t.Fatalf("sftp -f 与会话默认传输参数解析失配: got=%+v err=%v", fParsed, err)
	}
	nParsed, err := parseSFTPArgs([]string{"-n", "web-01"})
	if err != nil || !nParsed.noClobber || nParsed.force {
		t.Fatalf("sftp -n 解析失配: got=%+v err=%v", nParsed, err)
	}
	clearedParsed, err := parseSFTPArgs([]string{"-f", "-n", "--no-clobber=false", "web-01"})
	if err != nil || !clearedParsed.force || clearedParsed.noClobber {
		t.Fatalf("sftp -f -n --no-clobber=false 应解除互斥: got=%+v err=%v", clearedParsed, err)
	}
	for _, conflict := range [][]string{
		{"-f", "-n", "web-01"},
		{"-fn", "web-01"},
		{"-f", "--no-clobber", "web-01"},
		{"--force", "-n", "web-01"},
		{"--force", "--no-clobber", "web-01"},
		{"put", "-f", "-n", "web-01", "/tmp/a", "/srv/a"},
	} {
		_, cErr := parseSFTPArgs(conflict)
		assertTransferUsageErrID(t, "sftp conflict", cErr, rooti18n.KeyCLIMutuallyExclusiveFlags)
	}
}

func TestParseTransfer_ShortHelpClusterRejectAndAttachedValue(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, bad := range [][]string{
		{"-vh", "a", "web:/b"},
		{"-hl", "ops", "a", "web:/b"},
		{"-rh", "a", "web:/b"},
		{"-hh", "a", "web:/b"},
	} {
		_, err := parseSCPArgs(bad)
		assertTransferUsageErrID(t, "scp "+bad[0], err, rooti18n.KeyCLIShortHelpNoCluster)
	}
	for _, bad := range [][]string{
		{"-vh", "web"},
		{"-hl", "ops", "web"},
		{"-rh", "ls", "web", "/etc"},
		{"-hh", "web"},
	} {
		_, err := parseSFTPArgs(bad)
		assertTransferUsageErrID(t, "sftp "+bad[0], err, rooti18n.KeyCLIShortHelpNoCluster)
	}

	scpLH, err := parseSCPArgs([]string{"-lh", "a", "web:/b"})
	if err != nil || transferOptUser(scpLH.cliOpts) != "h" {
		t.Fatalf("scp -lh 应解析 User=h: user=%v err=%v", scpLH.cliOpts.User(), err)
	}
	sftpLH, err := parseSFTPArgs([]string{"-lh", "web"})
	if err != nil || transferOptUser(sftpLH.cliOpts) != "h" {
		t.Fatalf("sftp -lh 应解析 User=h: user=%v err=%v", sftpLH.cliOpts.User(), err)
	}
}

func assertTransferSSHOptions(
	t *testing.T,
	layer option.OptionLayer,
	wantPort uint16,
	wantUser string,
	wantIDs []string,
	wantJumpHost string,
	wantTimeout time.Duration,
	wantCipher string,
	wantFam option.AddressFamily,
) {
	t.Helper()
	if got := layer.Port().OrElse(0); got != wantPort {
		t.Fatalf("Port 失配: got=%d want=%d", got, wantPort)
	}
	if got := transferOptUser(layer); got != wantUser {
		t.Fatalf("User 失配: got=%q want=%q", got, wantUser)
	}
	if !slices.Equal(layer.IdentityFiles().RawItems(), wantIDs) {
		t.Fatalf("IdentityFiles 失配: got=%v want=%v", layer.IdentityFiles().RawItems(), wantIDs)
	}
	jc, ok := layer.Proxy().(*option.ProxyJumpChain)
	if !ok || len(jc.Hops().Slice()) == 0 || jc.Hops().Slice()[0].Host() != wantJumpHost {
		t.Fatalf("ProxyJump 失配: got=%#v wantHost=%q", layer.Proxy(), wantJumpHost)
	}
	if ct, ok := layer.ConnectTimeout().Get(); !ok || ct.Std() != wantTimeout {
		t.Fatalf("ConnectTimeout 失配: got=%v want=%v", layer.ConnectTimeout(), wantTimeout)
	}
	if !slices.Equal(layer.Ciphers().Tokens(), []string{wantCipher}) {
		t.Fatalf("Ciphers 失配: got=%v want=%q", layer.Ciphers().Tokens(), wantCipher)
	}
	if got := layer.AddressFamily().OrElse(option.AddressFamilyUnset); got != wantFam {
		t.Fatalf("AddressFamily 失配: got=%v want=%v", got, wantFam)
	}
}
