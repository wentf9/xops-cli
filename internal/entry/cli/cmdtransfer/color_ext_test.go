package cmdtransfer_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type colorTransferStub struct {
	uxTransferStub
	uploadRes   engine.SCPUploadResult
	downloadRes engine.SCPDownloadResult
	relayRes    engine.RelayRemoteTransferResult
	writeRes    engine.WriteFileResult
}

func (s *colorTransferStub) SCPUpload(ctx context.Context, req engine.SCPUploadRequest) (engine.SCPUploadResult, error) {
	s.emitOneProgress(ctx, req.OperationStream)
	if s.uploadRes.RemotePath.IsValid() || s.uploadRes.FilesUploaded > 0 || s.uploadRes.FilesSkipped > 0 || s.uploadRes.SymlinksSkipped > 0 {
		res := s.uploadRes
		if !res.RemotePath.IsValid() {
			res.RemotePath = req.RemoteDest
		}
		return res, nil
	}
	return s.uxTransferStub.SCPUpload(ctx, req)
}

func (s *colorTransferStub) SCPDownload(ctx context.Context, req engine.SCPDownloadRequest) (engine.SCPDownloadResult, error) {
	s.emitOneProgress(ctx, req.OperationStream)
	if s.downloadRes.FilesDownloaded > 0 || s.downloadRes.FilesSkipped > 0 || s.downloadRes.SymlinksSkipped > 0 {
		res := s.downloadRes
		if !res.LocalDest.IsValid() {
			res.LocalDest = req.LocalDest
		}
		return res, nil
	}
	return s.uxTransferStub.SCPDownload(ctx, req)
}

func (s *colorTransferStub) RelayRemoteTransfer(ctx context.Context, req engine.RelayRemoteTransferRequest) (engine.RelayRemoteTransferResult, error) {
	s.emitOneProgress(ctx, req.OperationStream)
	if s.relayRes.FilesTransferred > 0 || s.relayRes.FilesSkipped > 0 {
		res := s.relayRes
		if !res.SrcPath.IsValid() {
			res.SrcPath = req.SrcPath
		}
		if !res.DstPath.IsValid() {
			res.DstPath = req.DstPath
		}
		return res, nil
	}
	return s.uxTransferStub.RelayRemoteTransfer(ctx, req)
}

func (s *colorTransferStub) WriteRemoteFile(_ context.Context, req engine.RemoteFileWriteRequest) (engine.WriteFileResult, error) {
	if s.writeRes.Skipped || s.writeRes.BytesWritten > 0 {
		return s.writeRes, nil
	}
	return engine.WriteFileResult{BytesWritten: int64(len(req.Content))}, nil
}

func newColorRuntimeWithCatalog(t *testing.T, stub *colorTransferStub, loc domi18n.Locale, host termstyle.HostCaps, stderrTTY bool) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat := loadUXCatalog(t)
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader("payload"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		HostColor:       host,
		Catalog:         cat,
		Localizer:       cat.For(loc),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return transferHandle(stub), nil
		},
	}
	rt.Hooks.StderrIsTTY = func() bool { return stderrTTY }
	rt.Hooks.ResolveWorkDir = func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/home/ops/work") }
	return rt, &stdout, &stderr
}

func TestSCP_SingleAndRelayColorModesAndTermDumb(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	ttyHost := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	stub := &colorTransferStub{
		uxTransferStub: uxTransferStub{p3TransferStub: p3TransferStub{emitProgress: true}},
		uploadRes:      engine.SCPUploadResult{FilesUploaded: 2, BytesTransferred: 2048, SymlinksSkipped: 1, FilesSkipped: 1},
		downloadRes:    engine.SCPDownloadResult{FilesDownloaded: 1, BytesTransferred: 512, FilesSkipped: 1},
		relayRes:       engine.RelayRemoteTransferResult{FilesTransferred: 3, BytesTransferred: 4096, FilesSkipped: 1},
	}

	rtAlways, outAlways, errAlways := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, true)
	if code := cmdtransfer.RunSCP(ctx, rtAlways, []string{"--color=always", "hello.txt", "web:/tmp/hello.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp upload --color=always 失败: code=%d stderr=%q", code, errAlways.String())
	}
	assertContainsText(t, "scp_upload_always", outAlways.String(),
		st.Success("uploaded 2 file(s), 2.0 KiB"),
		st.Accent("web"),
		st.Warn("skipped 1 symlink(s) per --symlink-policy=skip"),
		st.Warn("skipped 1 existing file(s)"),
	)
	if !strings.Contains(errAlways.String(), "\x1b[32m") {
		t.Fatalf("stderr 进度条在 --color=always 下应包含 100%% 绿色 SGR: %q", errAlways.String())
	}

	rtNever, outNever, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, false)
	if code := cmdtransfer.RunSCP(ctx, rtNever, []string{"--color=never", "hello.txt", "web:/tmp/hello.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp upload --color=never 失败: code=%d", code)
	}
	noColorHost := ttyHost
	noColorHost.Env.NoColor = "1"
	rtNoColor, outNoColor, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, noColorHost, false)
	if code := cmdtransfer.RunSCP(ctx, rtNoColor, []string{"hello.txt", "web:/tmp/hello.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp upload NO_COLOR=1 失败: code=%d", code)
	}
	if strings.Contains(outNever.String(), "\x1b") || strings.Contains(outNoColor.String(), "\x1b") {
		t.Fatalf("--color=never 或 NO_COLOR=1 不得输出 ANSI: never=%q noColor=%q", outNever.String(), outNoColor.String())
	}
	if outNever.String() != outNoColor.String() {
		t.Fatalf("--color=never 与 NO_COLOR=1 应逐字节一致")
	}
	if stripANSIKeepNewlines(outAlways.String()) != outNever.String() {
		t.Fatalf("彩色输出剥离 ANSI 后应与纯文本逐字节一致:\nstripped=%q\nplain=%q", stripANSIKeepNewlines(outAlways.String()), outNever.String())
	}

	rtJSON, outJSON, errJSON := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, true)
	if code := cmdtransfer.RunSCP(ctx, rtJSON, []string{"--json", "--color=always", "hello.txt", "web:/tmp/hello.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp upload --json --color=always 失败: code=%d stderr=%q", code, errJSON.String())
	}
	assertCleanJSON(t, "scp_upload_json", outJSON.Bytes(), errJSON.String())

	dumbHost := ttyHost
	dumbHost.Env.Term = "dumb"
	rtDumb, _, errDumb := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, dumbHost, true)
	if code := cmdtransfer.RunSCP(ctx, rtDumb, []string{"--color=always", "hello.txt", "web:/tmp/hello.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp upload TERM=dumb 失败: code=%d stderr=%q", code, errDumb.String())
	}
	if errDumb.Len() != 0 {
		t.Fatalf("TERM=dumb 必须禁用进度条覆写动画（stderr 须为空），实际=%q", errDumb.String())
	}

	rtDown, outDown, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
	if code := cmdtransfer.RunSCP(ctx, rtDown, []string{"--color=always", "web:/tmp/a.txt", "./a.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp download --color=always 失败: code=%d", code)
	}
	assertContainsText(t, "scp_download_always", outDown.String(),
		st.Success("downloaded 1 file(s), 512 B"),
		st.Accent("/home/ops/work/a.txt"),
		st.Warn("skipped 1 existing file(s)"),
	)

	rtRelay, outRelay, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
	if code := cmdtransfer.RunSCP(ctx, rtRelay, []string{"--color=always", "src:/a.bin", "dst:/b.bin"}); code != clikit.ExitOK {
		t.Fatalf("scp relay --color=always 失败: code=%d", code)
	}
	assertContainsText(t, "scp_relay_always", outRelay.String(),
		st.Success("3"), st.Success("4.0 KiB"), st.Accent("src:/a.bin"), st.Accent("dst:/b.bin"), st.Warn("skipped 1 existing file(s)"),
	)
}

func TestSCP_BatchColorModesAndSanitize(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	nodeA := mustBatchTestNode(t, "node-a", "host-a", "web-a", "prod")
	nodeB := mustBatchTestNode(t, "node-b", "host-b", "web-b", "prod")
	rp, _ := pathalg.ParseRemotePath("/tmp/hello.txt")
	dur := algebraic.FromStdDuration(125 * time.Millisecond)

	stub := &colorTransferStub{
		uxTransferStub: uxTransferStub{
			p3TransferStub: p3TransferStub{nodes: []inventory.Node{nodeA, nodeB}},
			batchRep: engine.BatchSCPUploadReport{
				SucceededCount: 1,
				FailedCount:    1,
				Duration:       dur,
				Results: []engine.BatchSCPNodeResult{
					{
						NodeID:   nodeA.ID(),
						Duration: dur,
						Result:   engine.SCPUploadResult{RemotePath: rp, FilesUploaded: 1, FilesSkipped: 2, BytesTransferred: 1024},
					},
					{
						NodeID:   nodeB.ID(),
						Duration: dur,
						ErrMsg:   "\x1b]0;pwn\x07\x1b[32mpermission denied",
					},
				},
			},
		},
	}

	batchResolve := stubNodesBatchResolver(stub.nodes)
	rtEN, outEN, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtEN, []string{"--color=always", "--tags", "prod", "hello.txt", "/tmp/hello.txt"}, batchResolve); code != clikit.ExitSSHError {
		t.Fatalf("batch scp 期望 ExitSSHError，实际=%d", code)
	}
	assertContainsText(t, "batch_en", outEN.String(),
		st.Success("[ok]"), st.Accent("web-a"),
		st.Warn("skipped 2 existing file(s)"),
		st.Error("[fail]"), st.Accent("web-b"), st.Error("permission denied"),
		"succeeded="+st.Success("1"), "failed="+st.Error("1"), "duration="+st.Muted("125ms"),
	)
	if strings.Contains(outEN.String(), "\x1b]0;pwn") {
		t.Fatalf("批量失败错误中的 OSC 注入必须被剥离: %q", outEN.String())
	}

	rtZH, outZH, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleZh, termstyle.HostCaps{}, false)
	_ = cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtZH, []string{"--color=always", "--tags", "prod", "hello.txt", "/tmp/hello.txt"}, batchResolve)
	assertContainsText(t, "batch_zh", outZH.String(),
		st.Success("[成功]"), st.Accent("web-a"), st.Error("[失败]"), st.Accent("web-b"), st.Muted("125ms"),
	)

	ttyHost := termstyle.HostCaps{Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true}}
	rtNever, outNever, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, false)
	_ = cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtNever, []string{"--color=never", "--tags", "prod", "hello.txt", "/tmp/hello.txt"}, batchResolve)
	if strings.Contains(outNever.String(), "\x1b") {
		t.Fatalf("batch scp --color=never 不得残留任何 ANSI/OSC 转义: %q", outNever.String())
	}

	rtJSON, outJSON, errJSON := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, false)
	_ = cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtJSON, []string{"--json", "--color=always", "--tags", "prod", "hello.txt", "/tmp/hello.txt"}, batchResolve)
	assertCleanJSON(t, "batch_json", outJSON.Bytes(), errJSON.String())
}

func TestSFTP_LSStatMutationsAndCatRawPurity(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	ttyHost := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	var eDir, eLink, eExec, eReg, eSpec engine.RemoteDirEntry
	mustUnmarshalJSON(t, `{"name":"etc","size":4096,"mode":493,"file_type":"dir","mod_time":"2026-06-15T08:30:00Z"}`, &eDir)
	mustUnmarshalJSON(t, `{"name":"current","size":10,"mode":511,"file_type":"symlink"}`, &eLink)
	mustUnmarshalJSON(t, `{"name":"deploy.sh","size":256,"mode":493,"file_type":"regular","mod_time":"2026-06-15T08:30:00Z"}`, &eExec)
	mustUnmarshalJSON(t, `{"name":"notes.txt","size":64,"mode":420,"file_type":"regular"}`, &eReg)
	mustUnmarshalJSON(t, `{"name":"sock0","size":0,"mode":384,"file_type":"other"}`, &eSpec)

	var statObj engine.RemoteFileStat
	mustUnmarshalJSON(t, `{"path":"/srv/app.conf","size":1024,"mode":420,"mod_time":"2026-06-15T08:30:45Z","anchor":{"file_type":"regular"}}`, &statObj)

	rawCatPayload := []byte{0xff, 0xfe, 0x00, 0x80, 'h', 'e', 'l', 'l', 'o', '\n'}
	stub := &colorTransferStub{
		uxTransferStub: uxTransferStub{
			p3TransferStub: p3TransferStub{transferStub: transferStub{readData: rawCatPayload}},
			lsEntries:      []engine.RemoteDirEntry{eDir, eLink, eExec, eReg, eSpec},
			statResult:     statObj,
		},
	}

	rtLSAlways, outLSAlways, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
	if code := cmdtransfer.RunSFTP(ctx, rtLSAlways, []string{"ls", "--color=always", "web", "/srv"}); code != clikit.ExitOK {
		t.Fatalf("sftp ls --color=always 失败: code=%d", code)
	}
	assertContainsText(t, "sftp_ls_always", outLSAlways.String(),
		st.Dir("etc"), st.Symlink("current"), st.Executable("deploy.sh"), "notes.txt", st.Special("sock0"),
	)
	rtLSNever, outLSNever, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, false)
	_ = cmdtransfer.RunSFTP(ctx, rtLSNever, []string{"ls", "--color=never", "web", "/srv"})
	noColorHost := ttyHost
	noColorHost.Env.NoColor = "1"
	rtLSNoColor, outLSNoColor, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, noColorHost, false)
	_ = cmdtransfer.RunSFTP(ctx, rtLSNoColor, []string{"ls", "web", "/srv"})
	if strings.Contains(outLSNever.String(), "\x1b") || outLSNever.String() != outLSNoColor.String() {
		t.Fatalf("sftp ls --color=never/NO_COLOR=1 须纯文本且一致: never=%q noColor=%q", outLSNever.String(), outLSNoColor.String())
	}
	if stripANSIKeepNewlines(outLSAlways.String()) != outLSNever.String() {
		t.Fatalf("sftp ls 彩色剥离 ANSI 后须与纯文本一致:\nstripped=%q\nplain=%q", stripANSIKeepNewlines(outLSAlways.String()), outLSNever.String())
	}
	rtLSJSON, outLSJSON, errLSJSON := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, false)
	_ = cmdtransfer.RunSFTP(ctx, rtLSJSON, []string{"ls", "--json", "--color=always", "web", "/srv"})
	assertCleanJSON(t, "sftp_ls_json", outLSJSON.Bytes(), errLSJSON.String())

	rtStatEN, outStatEN, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
	if code := cmdtransfer.RunSFTP(ctx, rtStatEN, []string{"stat", "--color=always", "web", "/srv/app.conf"}); code != clikit.ExitOK {
		t.Fatalf("sftp stat EN 失败: code=%d", code)
	}
	assertContainsText(t, "sftp_stat_en", outStatEN.String(),
		st.Label("path:")+" "+st.Accent("/srv/app.conf"),
		st.Label("type:")+" regular",
		st.Label("size:"), st.Label("mode:"), st.Label("mtime:"),
	)
	rtStatZH, outStatZH, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleZh, termstyle.HostCaps{}, false)
	_ = cmdtransfer.RunSFTP(ctx, rtStatZH, []string{"stat", "--color=always", "web", "/srv/app.conf"})
	assertContainsText(t, "sftp_stat_zh", outStatZH.String(), st.Label("路径：")+st.Accent("/srv/app.conf"), st.Label("权限："))
	rtStatNever, outStatNever, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, false)
	_ = cmdtransfer.RunSFTP(ctx, rtStatNever, []string{"stat", "--color=never", "web", "/srv/app.conf"})
	if strings.Contains(outStatNever.String(), "\x1b") || stripANSIKeepNewlines(outStatEN.String()) != outStatNever.String() {
		t.Fatalf("sftp stat 纯文本/剥离一致性失配: never=%q en=%q", outStatNever.String(), outStatEN.String())
	}
	rtStatJSON, outStatJSON, errStatJSON := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, false)
	_ = cmdtransfer.RunSFTP(ctx, rtStatJSON, []string{"stat", "--json", "--color=always", "web", "/srv/app.conf"})
	assertCleanJSON(t, "sftp_stat_json", outStatJSON.Bytes(), errStatJSON.String())

	rtMkdir, outMkdir, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
	if code := cmdtransfer.RunSFTP(ctx, rtMkdir, []string{"mkdir", "--color=always", "web", "/srv/newdir"}); code != clikit.ExitOK {
		t.Fatalf("sftp mkdir 失败: code=%d", code)
	}
	assertContainsText(t, "sftp_mkdir", outMkdir.String(), st.Success("mkdir ok:"), st.Accent("/srv/newdir"))

	stub.writeRes = engine.WriteFileResult{Skipped: true}
	rtWriteSkip, outWriteSkip, _ := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
	if code := cmdtransfer.RunSFTP(ctx, rtWriteSkip, []string{"write", "--color=always", "-n", "web", "/srv/exist.txt"}); code != clikit.ExitOK {
		t.Fatalf("sftp write skipped 失败: code=%d", code)
	}
	assertContainsText(t, "sftp_write_skipped", outWriteSkip.String(), st.Warn("skipped 1 existing file(s)"))

	rtCat, outCat, errCat := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, ttyHost, true)
	if code := cmdtransfer.RunSFTP(ctx, rtCat, []string{"cat", "--color=always", "web", "/bin/blob"}); code != clikit.ExitOK {
		t.Fatalf("sftp cat 失败: code=%d stderr=%q", code, errCat.String())
	}
	if !bytes.Equal(outCat.Bytes(), rawCatPayload) {
		t.Fatalf("sftp cat 原始字节流遭到篡改: got=%x want=%x", outCat.Bytes(), rawCatPayload)
	}
}

func mustBatchTestNode(t *testing.T, idRaw, hostRaw, aliasRaw, tagRaw string) inventory.Node {
	t.Helper()
	nid, _ := inventory.ParseNodeID(idRaw)
	hid, _ := inventory.ParseHostID(hostRaw)
	alias, _ := inventory.ParseAlias(aliasRaw)
	tag, _ := inventory.ParseTag(tagRaw)
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, Aliases: []inventory.Alias{alias}, Tags: []inventory.Tag{tag}, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	return node
}

func mustUnmarshalJSON(t *testing.T, raw string, dst any) {
	t.Helper()
	if err := jsonv2.Unmarshal([]byte(raw), dst); err != nil {
		t.Fatalf("jsonv2.Unmarshal(%q): %v", raw, err)
	}
}

func assertContainsText(t *testing.T, label, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Fatalf("%s 缺少期望片段 %q: actual=%q", label, sub, s)
		}
	}
}

func stripANSIKeepNewlines(s string) string {
	return security.StripTerminalEscapes(s, security.TerminalStripOptions{PreserveNewlines: true})
}

func assertCleanJSON(t *testing.T, label string, stdout []byte, stderr string) {
	t.Helper()
	if strings.Contains(string(stdout), "\x1b") || strings.Contains(stderr, "\x1b") {
		t.Fatalf("%s --json --color=always 不得泄漏 ANSI: stdout=%q stderr=%q", label, string(stdout), stderr)
	}
	var obj map[string]any
	if err := jsonv2.Unmarshal(stdout, &obj); err != nil {
		t.Fatalf("%s 输出不是合法 JSON: err=%v raw=%q", label, err, string(stdout))
	}
}

func TestRunSFTP_InteractiveColorModePropagation(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name        string
		globalColor algebraic.Option[termstyle.Mode]
		args        []string
		wantMode    termstyle.Mode
	}{
		{name: "unset_default", args: []string{"web-01"}, wantMode: termstyle.ModeUnset},
		{name: "cli_never_after_target", args: []string{"web-01", "--color=never"}, wantMode: termstyle.ModeNever},
		{name: "cli_always_after_target", args: []string{"web-01", "--color=always"}, wantMode: termstyle.ModeAlways},
		{name: "cli_auto_before_target", args: []string{"--color=auto", "web-01"}, wantMode: termstyle.ModeAuto},
		{name: "global_never", globalColor: algebraic.Some(termstyle.ModeNever), args: []string{"web-01"}, wantMode: termstyle.ModeNever},
		{name: "local_always_overrides_global_never", globalColor: algebraic.Some(termstyle.ModeNever), args: []string{"web-01", "--color=always"}, wantMode: termstyle.ModeAlways},
	}

	stub := &colorTransferStub{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt, _, errBuf := newColorRuntimeWithCatalog(t, stub, domi18n.LocaleEn, termstyle.HostCaps{}, false)
			rt.Global.Color = tc.globalColor
			var got clikit.SFTPShellStartRequest
			called := false
			rt.Hooks.RunSFTPShell = func(_ context.Context, req clikit.SFTPShellStartRequest) error {
				called = true
				got = req
				return nil
			}
			if code := cmdtransfer.RunSFTP(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("RunSFTP(%v) exit=%d want=0 stderr=%q", tc.args, code, errBuf.String())
			}
			if !called {
				t.Fatal("RunSFTPShell hook 未被调用")
			}
			if got.ColorMode != tc.wantMode || got.InitOptions.ColorMode != tc.wantMode {
				t.Fatalf("ColorMode 透传失配: req=%v initOpts=%v want=%v", got.ColorMode, got.InitOptions.ColorMode, tc.wantMode)
			}
		})
	}
}
