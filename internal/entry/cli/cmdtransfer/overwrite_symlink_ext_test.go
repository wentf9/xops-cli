package cmdtransfer_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
)

type overwriteSpyStub struct {
	p3TransferStub
	uploadRes    engine.SCPUploadResult
	uploadErr    error
	downloadRes  engine.SCPDownloadResult
	downloadErr  error
	lastRename   engine.RemoteRenameRequest
	uploadCalls  int
	downloadCall int
}

func (s *overwriteSpyStub) SCPUpload(_ context.Context, req engine.SCPUploadRequest) (engine.SCPUploadResult, error) {
	s.uploadCalls++
	s.lastUpload = req
	if s.uploadErr != nil {
		return engine.SCPUploadResult{}, s.uploadErr
	}
	res := s.uploadRes
	if !res.RemotePath.IsValid() {
		res.RemotePath = req.RemoteDest
	}
	return res, nil
}

func (s *overwriteSpyStub) SCPDownload(_ context.Context, req engine.SCPDownloadRequest) (engine.SCPDownloadResult, error) {
	s.downloadCall++
	s.lastDownload = req
	if s.downloadErr != nil {
		return engine.SCPDownloadResult{}, s.downloadErr
	}
	res := s.downloadRes
	if !res.LocalDest.IsValid() {
		res.LocalDest = req.LocalDest
	}
	return res, nil
}

func (s *overwriteSpyStub) WriteRemoteFile(_ context.Context, req engine.RemoteFileWriteRequest) (engine.WriteFileResult, error) {
	s.lastWriteReq = req
	var st engine.RemoteFileStat
	_ = jsonv2.Unmarshal([]byte(`{"path":"/srv/a.txt","size":7,"mode":420,"anchor":{"file_type":"regular"}}`), &st)
	return engine.WriteFileResult{
		Stat:         st,
		BytesWritten: int64(len(req.Content)),
		Digest:       security.DigestBytes(req.Content),
	}, nil
}

func (s *overwriteSpyStub) RenameRemoteFile(_ context.Context, req engine.RemoteRenameRequest) error {
	s.lastRename = req
	return nil
}

func newOverwriteSpyRuntime(stub *overwriteSpyStub) (*clikit.Runtime, *strings.Builder, *strings.Builder) {
	rt, _, _ := newP3TransferRuntime(&stub.p3TransferStub, false)
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(stub), nil
	}
	rt.Hooks.StdinIsTTY = func() bool { return true }
	var sbOut, sbErr strings.Builder
	rt.Stdout = &sbOut
	rt.Stderr = &sbErr
	return rt, &sbOut, &sbErr
}

func TestRunSCP_OverwriteFlagsMutualExclusionAndForwarding(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertSCPFlagMutualExclusion(t)
	assertSCPUploadOverwritePolicies(t)
	assertSCPDownloadBatchRelayAndFilesSkipped(t)
}

func assertSCPFlagMutualExclusion(t *testing.T) {
	t.Helper()
	for _, args := range [][]string{
		{"-f", "-n", "/tmp/a.txt", "web:/tmp/a.txt"},
		{"--force", "--no-clobber", "/tmp/a.txt", "web:/tmp/a.txt"},
		{"-fn", "/tmp/a.txt", "web:/tmp/a.txt"},
	} {
		stub := &overwriteSpyStub{}
		rt, _, errBuf := newOverwriteSpyRuntime(stub)
		if code := cmdtransfer.RunSCP(context.Background(), rt, args); code != clikit.ExitUsage || stub.uploadCalls != 0 {
			t.Fatalf("scp %v 期望 ExitUsage 且 0 调用: code=%d calls=%d stderr=%q", args, code, stub.uploadCalls, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "--force") || !strings.Contains(errBuf.String(), "--no-clobber") {
			t.Fatalf("scp %v 互斥错误消息缺失标志名: %q", args, errBuf.String())
		}
	}
	stubJSONConflict := &overwriteSpyStub{}
	rtJC, outJC, _ := newOverwriteSpyRuntime(stubJSONConflict)
	if code := cmdtransfer.RunSCP(context.Background(), rtJC, []string{"--json", "-f", "-n", "/tmp/a.txt", "web:/tmp/a.txt"}); code != clikit.ExitUsage {
		t.Fatalf("scp --json -f -n 期望 ExitUsage，实际=%d", code)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal([]byte(outJC.String()), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
		t.Fatalf("scp --json -f -n 错误信封异常: err=%v raw=%q", err, outJC.String())
	}
}

func assertSCPUploadOverwritePolicies(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name    string
		args    []string
		wantPol engine.OverwritePolicy
		wantNC  bool
	}{
		{"default_ask", []string{"/tmp/a.txt", "web:/tmp/a.txt"}, engine.OverwriteAsk, false},
		{"force", []string{"-f", "/tmp/a.txt", "web:/tmp/a.txt"}, engine.OverwriteForce, false},
		{"no_clobber_short", []string{"-n", "/tmp/a.txt", "web:/tmp/a.txt"}, engine.OverwriteNoClobber, true},
		{"recursive_no_clobber", []string{"-r", "-n", "/tmp/dir", "web:/tmp/dir"}, engine.OverwriteSkip, false},
		{"json_noclobber", []string{"--json", "/tmp/a.txt", "web:/tmp/a.txt"}, engine.OverwriteNoClobber, false},
		{"batchmode_noclobber", []string{"-o", "BatchMode=yes", "/tmp/a.txt", "web:/tmp/a.txt"}, engine.OverwriteNoClobber, false},
		{"force_wins_json", []string{"-f", "--json", "/tmp/a.txt", "web:/tmp/a.txt"}, engine.OverwriteForce, false},
	} {
		t.Run("up_"+tc.name, func(t *testing.T) {
			stub := &overwriteSpyStub{}
			rt, _, errBuf := newOverwriteSpyRuntime(stub)
			if code := cmdtransfer.RunSCP(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("scp %v 失败: code=%d stderr=%q", tc.args, code, errBuf.String())
			}
			if stub.lastUpload.OverwritePolicy != tc.wantPol || stub.lastUpload.NoClobber != tc.wantNC {
				t.Fatalf("scp %v 透传失配: pol=%v nc=%v want=(%v,%v)", tc.args, stub.lastUpload.OverwritePolicy, stub.lastUpload.NoClobber, tc.wantPol, tc.wantNC)
			}
		})
	}
}

func assertSCPDownloadBatchRelayAndFilesSkipped(t *testing.T) {
	t.Helper()
	stubDL := &overwriteSpyStub{downloadRes: engine.SCPDownloadResult{FilesDownloaded: 1, FilesSkipped: 2, BytesTransferred: 12}}
	rtDL, outDL, errDL := newOverwriteSpyRuntime(stubDL)
	if code := cmdtransfer.RunSCP(context.Background(), rtDL, []string{"-f", "web:/tmp/a.txt", "."}); code != clikit.ExitOK {
		t.Fatalf("scp -f download 失败: code=%d stderr=%q", code, errDL.String())
	}
	if stubDL.lastDownload.OverwritePolicy != engine.OverwriteForce || !strings.Contains(outDL.String(), "skipped 2 existing file(s)") {
		t.Fatalf("scp -f download 失配: pol=%v stdout=%q", stubDL.lastDownload.OverwritePolicy, outDL.String())
	}

	stubUpJSON := &overwriteSpyStub{uploadRes: engine.SCPUploadResult{FilesUploaded: 1, FilesSkipped: 3, BytesTransferred: 8}}
	rtUJ, outUJ, errUJ := newOverwriteSpyRuntime(stubUpJSON)
	if code := cmdtransfer.RunSCP(context.Background(), rtUJ, []string{"--json", "/tmp/a.txt", "web:/tmp/a.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp --json upload 失败: code=%d stderr=%q", code, errUJ.String())
	}
	if !strings.Contains(outUJ.String(), `"files_skipped":3`) {
		t.Fatalf("scp --json upload 缺少 files_skipped: %q", outUJ.String())
	}

	nid, _ := inventory.ParseNodeID("web-1")
	hid, _ := inventory.ParseHostID("host-1")
	node, err := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, Origin: inventory.NewOriginManaged()})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	stubBatch := &overwriteSpyStub{}
	stubBatch.nodes = []inventory.Node{node}
	batchResolve := stubNodesBatchResolver(stubBatch.nodes)
	rtB1, _, errB1 := newOverwriteSpyRuntime(stubBatch)
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(context.Background(), rtB1, []string{"--all", "/tmp/a.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitOK {
		t.Fatalf("batch scp 默认失败: code=%d stderr=%q", code, errB1.String())
	}
	if stubBatch.lastBatchReq.OverwritePolicy != engine.OverwriteNoClobber {
		t.Fatalf("batch scp 默认策略期望 OverwriteNoClobber，实际=%v", stubBatch.lastBatchReq.OverwritePolicy)
	}
	rtB2, _, errB2 := newOverwriteSpyRuntime(stubBatch)
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(context.Background(), rtB2, []string{"--all", "-f", "/tmp/a.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitOK {
		t.Fatalf("batch scp -f 失败: code=%d stderr=%q", code, errB2.String())
	}
	if stubBatch.lastBatchReq.OverwritePolicy != engine.OverwriteForce {
		t.Fatalf("batch scp -f 策略期望 OverwriteForce，实际=%v", stubBatch.lastBatchReq.OverwritePolicy)
	}

	stubRelay := &overwriteSpyStub{}
	rtR, _, errR := newOverwriteSpyRuntime(stubRelay)
	if code := cmdtransfer.RunSCP(context.Background(), rtR, []string{"-f", "src:/a", "dst:/b"}); code != clikit.ExitOK {
		t.Fatalf("relay scp -f 失败: code=%d stderr=%q", code, errR.String())
	}
	if stubRelay.lastRelayReq.OverwritePolicy != engine.OverwriteForce {
		t.Fatalf("relay scp -f 策略期望 OverwriteForce，实际=%v", stubRelay.lastRelayReq.OverwritePolicy)
	}
}

func TestRunSFTP_OverwriteForwardingAndSymlinkHintIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &overwriteSpyStub{}
	rt, _, errBuf := newOverwriteSpyRuntime(stub)
	if code := cmdtransfer.RunSFTP(context.Background(), rt, []string{"put", "-f", "web", "/tmp/a.txt", "/srv/a.txt"}); code != clikit.ExitOK {
		t.Fatalf("sftp put -f 失败: code=%d stderr=%q", code, errBuf.String())
	}
	if stub.lastUpload.OverwritePolicy != engine.OverwriteForce {
		t.Fatalf("sftp put -f 期望 OverwriteForce，实际=%v", stub.lastUpload.OverwritePolicy)
	}

	if code := cmdtransfer.RunSFTP(context.Background(), rt, []string{"get", "-n", "web", "/srv/a.txt", "."}); code != clikit.ExitOK ||
		stub.lastDownload.OverwritePolicy != engine.OverwriteNoClobber || !stub.lastDownload.NoClobber {
		t.Fatalf("sftp get -n 透传失配: code=%d pol=%v nc=%v", code, stub.lastDownload.OverwritePolicy, stub.lastDownload.NoClobber)
	}
	rtW1, _, _ := newOverwriteSpyRuntime(stub)
	if code := cmdtransfer.RunSFTP(context.Background(), rtW1, []string{"write", "-f", "web", "/srv/a.txt"}); code != clikit.ExitOK ||
		stub.lastWriteReq.OverwritePolicy != engine.OverwriteForce {
		t.Fatalf("sftp write -f 失配: code=%d pol=%v", code, stub.lastWriteReq.OverwritePolicy)
	}
	rtW2, _, _ := newOverwriteSpyRuntime(stub)
	if code := cmdtransfer.RunSFTP(context.Background(), rtW2, []string{"write", "--json", "web", "/srv/a.txt"}); code != clikit.ExitOK ||
		stub.lastWriteReq.OverwritePolicy != engine.OverwriteNoClobber {
		t.Fatalf("sftp write --json 失配: code=%d pol=%v", code, stub.lastWriteReq.OverwritePolicy)
	}
	if code := cmdtransfer.RunSFTP(context.Background(), rt, []string{"mv", "-f", "web", "/srv/a", "/srv/b"}); code != clikit.ExitOK ||
		stub.lastRename.OverwritePolicy != engine.OverwriteForce {
		t.Fatalf("sftp mv -f 失配: code=%d pol=%v", code, stub.lastRename.OverwritePolicy)
	}
	if code := cmdtransfer.RunSFTP(context.Background(), rt, []string{"mv", "web", "/srv/a", "/srv/b"}); code != clikit.ExitOK ||
		stub.lastRename.OverwritePolicy != engine.OverwriteAsk {
		t.Fatalf("sftp mv 默认策略失配: code=%d pol=%v", code, stub.lastRename.OverwritePolicy)
	}

	assertSymlinkRejectedHintAndJSONClean(t, false)
	assertSymlinkRejectedHintAndJSONClean(t, true)
}

func assertSymlinkRejectedHintAndJSONClean(t *testing.T, isDownload bool) {
	t.Helper()
	stub := &overwriteSpyStub{uploadErr: engine.ErrSymlinkRejected, downloadErr: engine.ErrSymlinkRejected}
	args := []string{"/tmp/link.txt", "web:/srv/link.txt"}
	wantHint := "follow_operator_source"
	if isDownload {
		args = []string{"web:/srv/link.txt", "."}
		wantHint = "contained_relative"
	}

	rtHuman, _, errHuman := newOverwriteSpyRuntime(stub)
	if code := cmdtransfer.RunSCP(context.Background(), rtHuman, args); code != clikit.ExitSSHError {
		t.Fatalf("人类模式 ErrSymlinkRejected 期望 ExitSSHError，实际=%d", code)
	}
	if !strings.Contains(errHuman.String(), "--symlink-policy") || !strings.Contains(errHuman.String(), wantHint) {
		t.Fatalf("人类模式 stderr 缺少可操作软链提示 (%s): %q", wantHint, errHuman.String())
	}

	rtJSON, outJSON, errJSON := newOverwriteSpyRuntime(stub)
	jsonArgs := append([]string{"--json"}, args...)
	if code := cmdtransfer.RunSCP(context.Background(), rtJSON, jsonArgs); code != clikit.ExitSSHError {
		t.Fatalf("--json ErrSymlinkRejected 期望 ExitSSHError，实际=%d", code)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal([]byte(outJSON.String()), &env); err != nil || env.OK {
		t.Fatalf("--json 输出被污染或非合法 ErrorEnvelope: err=%v raw=%q", err, outJSON.String())
	}
	if errJSON.Len() != 0 {
		t.Fatalf("--json 模式 stderr 不得输出人类软链提示: %q", errJSON.String())
	}
}

func TestRunSCP_ParentRelativeAnchoringAndRecursiveNoClobberParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	cwd, err := pathalg.ParseLocalDirFor("/tmp/work/sub", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalDirFor: %v", err)
	}
	stub := &overwriteSpyStub{}
	rt, _, errBuf := newOverwriteSpyRuntime(stub)
	rt.Hooks.ResolveWorkDir = func() (pathalg.LocalDir, error) { return cwd, nil }

	if code := cmdtransfer.RunSCP(context.Background(), rt, []string{"-r", "-n", "web:/srv/app", "../out"}); code != clikit.ExitOK {
		t.Fatalf("scp -r -n ../out 下载失败: code=%d stderr=%q", code, errBuf.String())
	}
	if stub.lastDownload.OverwritePolicy != engine.OverwriteSkip || stub.lastDownload.NoClobber {
		t.Fatalf("scp -r -n 下载应映射为 (OverwriteSkip, false)，实际=(%v, %v)", stub.lastDownload.OverwritePolicy, stub.lastDownload.NoClobber)
	}
	if stub.lastDownload.LocalRoot.String() != "/tmp/work" || stub.lastDownload.LocalDest.String() != "out" {
		t.Fatalf("scp ../out 本地锚定失配: root=%q dest=%q", stub.lastDownload.LocalRoot.String(), stub.lastDownload.LocalDest.String())
	}

	if code := cmdtransfer.RunSCP(context.Background(), rt, []string{"-r", "-n", "../sibling", "web:/srv/app"}); code != clikit.ExitOK {
		t.Fatalf("scp -r -n ../sibling 上传失败: code=%d stderr=%q", code, errBuf.String())
	}
	if stub.lastUpload.OverwritePolicy != engine.OverwriteSkip || stub.lastUpload.NoClobber {
		t.Fatalf("scp -r -n 上传应映射为 (OverwriteSkip, false)，实际=(%v, %v)", stub.lastUpload.OverwritePolicy, stub.lastUpload.NoClobber)
	}
	wantRoot, err := pathalg.ParseLocalDirFor("/tmp/work", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalDirFor(wantRoot): %v", err)
	}
	wantDest, err := pathalg.ParseLocalRootedDestFor("sibling", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalRootedDestFor(sibling): %v", err)
	}
	wantSrc, err := engine.NewScopedUploadSource(wantRoot, wantDest)
	if err != nil {
		t.Fatalf("NewScopedUploadSource: %v", err)
	}
	if stub.lastUpload.Source != wantSrc {
		t.Fatalf("scp -r ../sibling 沙箱源锚定失配: got=%+v want=%+v", stub.lastUpload.Source, wantSrc)
	}
}
