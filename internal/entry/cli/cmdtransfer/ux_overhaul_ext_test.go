package cmdtransfer_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io/fs"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type uxTransferStub struct {
	p3TransferStub
	uploadErr   error
	downloadErr error
	writeErr    error
	renameErr   error
	lsEntries   []engine.RemoteDirEntry
	statResult  engine.RemoteFileStat
	batchRep    engine.BatchSCPUploadReport
	batchErr    error
}

func (s *uxTransferStub) SCPUpload(ctx context.Context, req engine.SCPUploadRequest) (engine.SCPUploadResult, error) {
	if s.uploadErr != nil {
		return engine.SCPUploadResult{}, s.uploadErr
	}
	return s.p3TransferStub.SCPUpload(ctx, req)
}

func (s *uxTransferStub) SCPDownload(ctx context.Context, req engine.SCPDownloadRequest) (engine.SCPDownloadResult, error) {
	if s.downloadErr != nil {
		return engine.SCPDownloadResult{}, s.downloadErr
	}
	return s.p3TransferStub.SCPDownload(ctx, req)
}

func (s *uxTransferStub) WriteRemoteFile(_ context.Context, _ engine.RemoteFileWriteRequest) (engine.WriteFileResult, error) {
	if s.writeErr != nil {
		return engine.WriteFileResult{}, s.writeErr
	}
	return engine.WriteFileResult{}, nil
}

func (s *uxTransferStub) RenameRemoteFile(_ context.Context, _ engine.RemoteRenameRequest) error {
	return s.renameErr
}

func (s *uxTransferStub) ListRemoteDir(_ context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error) {
	return engine.ListDirResult{Path: req.Path, Entries: s.lsEntries}, nil
}

func (s *uxTransferStub) StatRemoteFile(_ context.Context, _ engine.RemoteStatRequest) (engine.RemoteFileStat, error) {
	return s.statResult, nil
}

func (s *uxTransferStub) BatchSCPUpload(_ context.Context, _ engine.BatchSCPUploadRequest) (engine.BatchSCPUploadReport, error) {
	return s.batchRep, s.batchErr
}

func loadUXCatalog(t *testing.T) *i18n.Catalog {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return cat
}

func newUXRuntime(stub *uxTransferStub, cat *i18n.Catalog, loc domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	rt, stdout, stderr := newP3TransferRuntime(&stub.p3TransferStub, false)
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(stub), nil
	}
	rt.Catalog = cat
	rt.Localizer = cat.For(loc)
	return rt, stdout, stderr
}

func TestSCPAndSFTP_OverwriteRejectionRecoveryHint(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := loadUXCatalog(t)
	ctx := context.Background()

	cases := []struct {
		name string
		run  func(rt *clikit.Runtime, args []string) int
		args []string
		stub func() *uxTransferStub
	}{
		{
			name: "scp_upload",
			run:  func(rt *clikit.Runtime, a []string) int { return cmdtransfer.RunSCP(ctx, rt, a) },
			args: []string{"hello.txt", "ubuntu:/tmp/hello.txt"},
			stub: func() *uxTransferStub { return &uxTransferStub{uploadErr: engine.ErrAlreadyExists} },
		},
		{
			name: "scp_download",
			run:  func(rt *clikit.Runtime, a []string) int { return cmdtransfer.RunSCP(ctx, rt, a) },
			args: []string{"ubuntu:/tmp/hello.txt", "./hello.txt"},
			stub: func() *uxTransferStub { return &uxTransferStub{downloadErr: engine.ErrAlreadyExists} },
		},
		{
			name: "sftp_mv",
			run:  func(rt *clikit.Runtime, a []string) int { return cmdtransfer.RunSFTP(ctx, rt, a) },
			args: []string{"mv", "ubuntu", "/tmp/a.txt", "/tmp/b.txt"},
			stub: func() *uxTransferStub { return &uxTransferStub{renameErr: engine.ErrAlreadyExists} },
		},
	}

	for _, tc := range cases {
		assertOverwriteRejectionCase(t, cat, tc.name, tc.args, tc.stub, tc.run)
	}
}

func assertOverwriteRejectionCase(
	t *testing.T,
	cat *i18n.Catalog,
	name string,
	args []string,
	mkStub func() *uxTransferStub,
	run func(*clikit.Runtime, []string) int,
) {
	t.Helper()
	for _, loc := range []domi18n.Locale{domi18n.LocaleZh, domi18n.LocaleEn} {
		t.Run(name+"_"+loc.String(), func(t *testing.T) {
			rt, _, stderr := newUXRuntime(mkStub(), cat, loc)
			if code := run(rt, args); code != clikit.ExitSSHError {
				t.Fatalf("期望 ExitSSHError，实际=%d stderr=%q", code, stderr.String())
			}
			errText := stderr.String()
			if !strings.Contains(errText, "-f/--force") || !strings.Contains(errText, "-n/--no-clobber") {
				t.Fatalf("非 TTY 覆盖拒绝缺少 -f/--force 与 -n/--no-clobber 提示: %q", errText)
			}
		})
	}
	t.Run(name+"_json", func(t *testing.T) {
		rt, stdout, stderr := newUXRuntime(mkStub(), cat, domi18n.LocaleZh)
		if code := run(rt, append([]string{"--json"}, args...)); code != clikit.ExitSSHError {
			t.Fatalf("--json 期望 ExitSSHError，实际=%d", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("--json 模式 stderr 不得输出覆盖提示: %q", stderr.String())
		}
		var env map[string]any
		if err := jsonv2.Unmarshal(stdout.Bytes(), &env); err != nil || env["ok"] != false {
			t.Fatalf("--json 错误信封非法: err=%v out=%q", err, stdout.String())
		}
	})
}

func TestBatchSCP_AliasPreservationDurationAndOverwriteHint(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := loadUXCatalog(t)
	ctx := context.Background()

	nid, err := inventory.ParseNodeID("wuyue-10-0-0-50-22")
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}
	hid, _ := inventory.ParseHostID("host-ubuntu")
	alias, _ := inventory.ParseAlias("ubuntu")
	tagProd, _ := inventory.ParseTag("prod")
	nodeWithAlias, err := inventory.NewNode(inventory.NodeSpec{
		ID:      nid,
		HostRef: hid,
		Aliases: []inventory.Alias{alias},
		Tags:    []inventory.Tag{tagProd},
		Origin:  inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	remotePath, _ := pathalg.ParseRemotePath("/tmp/hello.txt")
	dur := algebraic.FromStdDuration(116_432_198 * time.Nanosecond)

	stubOK := &uxTransferStub{
		p3TransferStub: p3TransferStub{nodes: []inventory.Node{nodeWithAlias}},
		batchRep: engine.BatchSCPUploadReport{
			SucceededCount: 1,
			Duration:       dur,
			Results: []engine.BatchSCPNodeResult{{
				NodeID:   nid,
				Duration: dur,
				Result:   engine.SCPUploadResult{RemotePath: remotePath, FilesUploaded: 1, BytesTransferred: 512},
			}},
		},
	}
	batchResolve := stubNodesBatchResolver(stubOK.nodes)
	rtText, stdout, stderr := newUXRuntime(stubOK, cat, domi18n.LocaleZh)
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtText, []string{"--tags", "prod", "hello.txt", "/tmp/hello.txt"}, batchResolve); code != clikit.ExitOK {
		t.Fatalf("batch scp 失败: code=%d stderr=%q", code, stderr.String())
	}
	textOut := stdout.String()
	if !strings.Contains(textOut, "ubuntu") {
		t.Fatalf("批量 SCP 文本输出未保留别名 ubuntu: %q", textOut)
	}
	if !strings.Contains(textOut, "116ms") || strings.Contains(textOut, "116.432198ms") {
		t.Fatalf("批量 SCP 耗时未舍入为简洁人类格式 116ms: %q", textOut)
	}

	rtJSON, jsonOut, _ := newUXRuntime(stubOK, cat, domi18n.LocaleEn)
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtJSON, []string{"--json", "--tags", "prod", "hello.txt", "/tmp/hello.txt"}, batchResolve); code != clikit.ExitOK {
		t.Fatalf("batch scp --json 失败: code=%d", code)
	}
	var payload struct {
		OK      bool `json:"ok"`
		Results []struct {
			NodeID        string `json:"node_id"`
			DisplayTarget string `json:"display_target"`
		} `json:"results"`
	}
	if err := jsonv2.Unmarshal(jsonOut.Bytes(), &payload); err != nil {
		t.Fatalf("解析批量 SCP JSON 失败: %v out=%q", err, jsonOut.String())
	}
	if !payload.OK || len(payload.Results) != 1 || payload.Results[0].NodeID != nid.String() || payload.Results[0].DisplayTarget != "ubuntu" {
		t.Fatalf("批量 SCP JSON 别名字段失配: %+v", payload)
	}

	stubFail := &uxTransferStub{
		p3TransferStub: p3TransferStub{nodes: []inventory.Node{nodeWithAlias}},
		batchRep: engine.BatchSCPUploadReport{
			FailedCount: 1,
			Duration:    dur,
			Results: []engine.BatchSCPNodeResult{{
				NodeID:   nid,
				Duration: dur,
				Err:      engine.ErrAlreadyExists,
			}},
		},
	}
	rtFail, _, failStderr := newUXRuntime(stubFail, cat, domi18n.LocaleEn)
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtFail, []string{"--tags", "prod", "hello.txt", "/tmp/hello.txt"}, batchResolve); code != clikit.ExitSSHError {
		t.Fatalf("batch scp overwrite reject 退出码=%d", code)
	}
	if !strings.Contains(failStderr.String(), "-f/--force") || !strings.Contains(failStderr.String(), "-n/--no-clobber") {
		t.Fatalf("批量 SCP 覆盖拒绝缺少恢复提示: %q", failStderr.String())
	}
}

func TestSFTP_LSAndStatRenderMTime(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := loadUXCatalog(t)
	ctx := context.Background()

	mtime := time.Date(2026, 6, 15, 8, 30, 45, 0, time.UTC)
	wantLSDate := mtime.Local().Format("2006-01-02 15:04")
	wantStatTime := mtime.Local().Format("2006-01-02 15:04:05 -0700")

	var entryWithTime, entryZeroTime engine.RemoteDirEntry
	rawA := `{"name":"hello.txt","size":1024,"mode":420,"file_type":"regular","mod_time":"2026-06-15T08:30:45Z"}`
	rawB := `{"name":"zero.txt","size":0,"mode":384,"file_type":"regular"}`
	if err := jsonv2.Unmarshal([]byte(rawA), &entryWithTime); err != nil {
		t.Fatalf("Unmarshal entryWithTime: %v", err)
	}
	if err := jsonv2.Unmarshal([]byte(rawB), &entryZeroTime); err != nil {
		t.Fatalf("Unmarshal entryZeroTime: %v", err)
	}
	var statObj engine.RemoteFileStat
	rawStat := `{"path":"/tmp/hello.txt","size":1024,"mode":420,"mod_time":"2026-06-15T08:30:45Z","anchor":{"file_type":"regular"}}`
	if err := jsonv2.Unmarshal([]byte(rawStat), &statObj); err != nil {
		t.Fatalf("Unmarshal statObj: %v", err)
	}
	if statObj.Perm() != fs.FileMode(0o644) {
		t.Fatalf("statObj.Perm=%o 期望 0644", statObj.Perm())
	}

	stub := &uxTransferStub{
		lsEntries:  []engine.RemoteDirEntry{entryWithTime, entryZeroTime},
		statResult: statObj,
	}

	rtLS, lsOut, lsErr := newUXRuntime(stub, cat, domi18n.LocaleZh)
	if code := cmdtransfer.RunSFTP(ctx, rtLS, []string{"ls", "ubuntu", "/tmp"}); code != clikit.ExitOK {
		t.Fatalf("sftp ls 失败: code=%d stderr=%q", code, lsErr.String())
	}
	if !strings.Contains(lsOut.String(), wantLSDate) || !strings.Contains(lsOut.String(), "hello.txt") || !strings.Contains(lsOut.String(), " - ") {
		t.Fatalf("sftp ls 未正确渲染 MTIME 列或零值占位: %q", lsOut.String())
	}

	rtLSJSON, lsJSONOut, _ := newUXRuntime(stub, cat, domi18n.LocaleEn)
	if code := cmdtransfer.RunSFTP(ctx, rtLSJSON, []string{"--json", "ls", "ubuntu", "/tmp"}); code != clikit.ExitOK {
		t.Fatalf("sftp ls --json 失败: code=%d", code)
	}
	if !strings.Contains(lsJSONOut.String(), `"mod_time"`) {
		t.Fatalf("sftp ls --json 缺少 mod_time 字段: %q", lsJSONOut.String())
	}

	for _, tc := range []struct {
		loc   domi18n.Locale
		label string
	}{
		{domi18n.LocaleZh, "修改时间：" + wantStatTime},
		{domi18n.LocaleEn, "mtime: " + wantStatTime},
	} {
		rtStat, statOut, statErr := newUXRuntime(stub, cat, tc.loc)
		if code := cmdtransfer.RunSFTP(ctx, rtStat, []string{"stat", "ubuntu", "/tmp/hello.txt"}); code != clikit.ExitOK {
			t.Fatalf("sftp stat (%s) 失败: code=%d stderr=%q", tc.loc, code, statErr.String())
		}
		if !strings.Contains(statOut.String(), tc.label) {
			t.Fatalf("sftp stat (%s) 缺少修改时间 %q，实际=%q", tc.loc, tc.label, statOut.String())
		}
	}
}
