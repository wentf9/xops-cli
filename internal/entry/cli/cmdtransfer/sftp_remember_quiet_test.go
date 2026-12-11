package cmdtransfer

import (
	"runtime"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestSFTPSubcommandRememberSuppressNoticeAndHostFlavor(t *testing.T) {
	parsedQuiet, err := parseSFTPArgs([]string{"-q", "--remember", "ls", "ops@10.0.0.1", "/tmp"})
	if err != nil {
		t.Fatalf("parseSFTPArgs(-q --remember ls): %v", err)
	}
	if !parsedQuiet.diag.Quiet || !parsedQuiet.remember.Enabled {
		t.Fatalf("sftp -q --remember 解析异常: quiet=%v rem=%+v", parsedQuiet.diag.Quiet, parsedQuiet.remember)
	}
	rcQuiet := sftpRemoteCall(&clikit.Runtime{}, "ops@10.0.0.1", parsedQuiet.cliOpts, parsedQuiet.remember)
	if m, ok := rcQuiet.RememberMode.Get(); !ok || m != engine.RememberAlways || !rcQuiet.RememberAllowNonInteractive {
		t.Fatalf("sftp -q --remember 必须向核心编排器透传 RememberAlways+AllowNonInteractive: %+v", rcQuiet.CallOptions)
	}

	parsedLoud, err := parseSFTPArgs([]string{"--remember", "ls", "ops@10.0.0.1", "/tmp"})
	if err != nil {
		t.Fatalf("parseSFTPArgs(--remember ls): %v", err)
	}
	if parsedLoud.diag.Quiet || !parsedLoud.remember.Enabled {
		t.Fatalf("常规模式应保持 Quiet=false 且 Enabled=true: quiet=%v rem=%+v", parsedLoud.diag.Quiet, parsedLoud.remember)
	}

	if runtime.GOOS != "windows" {
		assertPOSIXHostFlavorPaths(t)
	}
}

func assertPOSIXHostFlavorPaths(t *testing.T) {
	t.Helper()
	rootOpt, rErr := parseTransferLocalRootFlag("/tmp/sddm-:0")
	if rErr != nil || !rootOpt.IsSome() {
		t.Fatalf("POSIX parseTransferLocalRootFlag(/tmp/sddm-:0) 失败: opt=%v err=%v", rootOpt, rErr)
	}
	rt := &clikit.Runtime{Hooks: clikit.SubEntryHooks{
		ResolveWorkDir: func() (pathalg.LocalDir, error) {
			return pathalg.ParseLocalDirFor("/tmp/sddm-:0", pathalg.LocalPathFlavorPOSIX)
		},
	}}
	if _, uErr := buildUploadSource(rt, scpArgs{symlinkPolicy: pathalg.SymlinkReject}, "/tmp/sddm-:0/file.txt"); uErr != nil {
		t.Fatalf("POSIX buildUploadSource(/tmp/sddm-:0/file.txt) 失败: %v", uErr)
	}
	if _, _, dErr := resolveScopedRecursiveUploadSource(rt, "."); dErr != nil {
		t.Fatalf("POSIX resolveScopedRecursiveUploadSource(.) with colon wd 失败: %v", dErr)
	}
	if _, _, tErr := resolveDownloadTarget(rt, rootOpt, "sddm-:0/out.txt", mustRemotePathInline(t, "/srv/a.txt")); tErr != nil {
		t.Fatalf("POSIX resolveDownloadTarget(sddm-:0/out.txt) 失败: %v", tErr)
	}
}

func mustRemotePathInline(t *testing.T, raw string) pathalg.RemotePath {
	t.Helper()
	p, err := pathalg.ParseAbsRemotePath(raw)
	if err != nil {
		t.Fatalf("ParseAbsRemotePath(%q): %v", raw, err)
	}
	return p
}
