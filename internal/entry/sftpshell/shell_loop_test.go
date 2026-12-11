package sftpshell

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type listCaptureSession struct {
	SessionBackend
	listPaths []pathalg.RemotePath
	entries   []engine.RemoteDirEntry
}

func (c *listCaptureSession) ListDir(_ context.Context, p pathalg.RemotePath) (engine.ListDirResult, error) {
	c.listPaths = append(c.listPaths, p)
	return engine.ListDirResult{Path: p, Entries: c.entries}, nil
}

func mustWhiteboxDirEntry(t *testing.T, name string, fileType engine.RemoteFileType) engine.RemoteDirEntry {
	t.Helper()
	raw := `{"name":"` + name + `","file_type":"` + fileType.String() + `","size":4,"mode":420,"mod_time":"2026-06-01T10:00:00Z"}`
	var e engine.RemoteDirEntry
	if err := jsonv2.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatalf("Unmarshal RemoteDirEntry(%s): %v", name, err)
	}
	return e
}

func TestShell_PersistentSessionListCompleteAndOpenReq(t *testing.T) {
	initRemote, err := pathalg.ParseRemotePath("/work")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	entry := mustWhiteboxDirEntry(t, "app.conf", engine.RemoteFileRegular)
	subEntry := mustWhiteboxDirEntry(t, "sub", engine.RemoteFileDir)
	stub := &listCaptureSession{entries: []engine.RemoteDirEntry{entry, subEntry}}

	s := &Shell{sess: stub, remoteDir: initRemote, valid: true}
	got, err := s.listRemoteForComplete(context.Background(), "")
	if err != nil {
		t.Fatalf("listRemoteForComplete('') 失败: %v", err)
	}
	if len(got) != 2 || got[0].Name != "app.conf" || !got[1].IsDir || len(stub.listPaths) != 1 || stub.listPaths[0].String() != "/work" {
		t.Fatalf("返回条目或路径异常: got=%+v paths=%v", got, stub.listPaths)
	}
	if _, err := s.listRemoteForComplete(context.Background(), "sub"); err != nil {
		t.Fatalf("listRemoteForComplete('sub') 失败: %v", err)
	}
	if len(stub.listPaths) != 2 || stub.listPaths[1].String() != "/work/sub" {
		t.Fatalf("相对子目录补全路径异常: %v", stub.listPaths)
	}
	assertOpenBackendSessionRequest(t, stub)
}

func assertOpenBackendSessionRequest(t *testing.T, stub SessionBackend) {
	t.Helper()
	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	var capturedOpen engine.OpenSFTPSessionRequest
	cliOpts := option.UnsetOptionLayer().WithPort(2200).WithBatchMode(false)
	sOpen := &Shell{
		openSession: func(_ context.Context, req engine.OpenSFTPSessionRequest) (SessionBackend, error) {
			capturedOpen = req
			return stub, nil
		},
		targetSpec: "web-1",
		cliOptions: cliOpts,
		privilege: engine.TransferPrivilegeOptions{
			Policy:     algebraic.Some(sudoPol),
			PromptMode: engine.PrivilegePromptOnDemand,
		},
		valid: true,
	}
	sess, owned, err := sOpen.openBackendSession(context.Background())
	if err != nil || !owned || sess != stub {
		t.Fatalf("openBackendSession = (%v, %v, %v), want (stub, true, nil)", sess, owned, err)
	}
	if !capturedOpen.ExplicitCLI || capturedOpen.TargetSpec != "web-1" || capturedOpen.CLIOptions.Port().OrElse(0) != 2200 {
		t.Fatalf("OpenSFTPSessionRequest 透传失配: %+v", capturedOpen)
	}
	if bm, ok := capturedOpen.CLIOptions.BatchMode().Get(); !ok || bm {
		t.Fatalf("显式 CLI BatchMode=false 绝不可被篡改: (%v, %v)", bm, ok)
	}
	if capturedOpen.Privilege.PromptMode != engine.PrivilegePromptOnDemand || capturedOpen.Privilege.Policy.IsNone() {
		t.Fatalf("OpenSFTPSessionRequest 丢失提权配置: %+v", capturedOpen.Privilege)
	}
}

type panicFallbackLocalFS struct{ t *testing.T }

func (p panicFallbackLocalFS) ReadDir(context.Context, pathalg.LocalDir) ([]LocalDirEntry, error) {
	p.t.Fatal("ScopedLocalOnly 模式严禁回退调用未锚定 ReadDir")
	return nil, nil
}
func (p panicFallbackLocalFS) IsDir(context.Context, pathalg.LocalDir) (bool, error) {
	p.t.Fatal("ScopedLocalOnly 模式严禁回退调用未锚定 IsDir")
	return false, nil
}
func (p panicFallbackLocalFS) Stat(context.Context, pathalg.LocalDir) (LocalDirEntry, bool, error) {
	p.t.Fatal("ScopedLocalOnly 模式严禁回退调用未锚定 Stat")
	return LocalDirEntry{}, false, nil
}
func (p panicFallbackLocalFS) Lstat(context.Context, pathalg.LocalDir) (LocalDirEntry, bool, error) {
	p.t.Fatal("ScopedLocalOnly 模式严禁回退调用未锚定 Lstat")
	return LocalDirEntry{}, false, nil
}

func TestShell_ScopedLocalFSFailClosedZeroFallback(t *testing.T) {
	root, _ := pathalg.ParseLocalDir("/sandbox")
	s := &Shell{
		scopedLocalOnly: true,
		sandboxRoot:     root,
		localDir:        root,
		localFS:         panicFallbackLocalFS{t: t},
		valid:           true,
	}
	ref := localTargetRef{dir: root, sandboxSub: []string{"escape"}}
	if _, err := s.localReadDir(context.Background(), ref); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("localReadDir 未失败关闭: %v", err)
	} else if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPScopedLocalFSRequired {
		t.Fatalf("localReadDir ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPScopedLocalFSRequired)
	}
	if _, _, err := s.localStat(context.Background(), ref); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("localStat 未失败关闭: %v", err)
	} else if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPScopedLocalFSRequired {
		t.Fatalf("localStat ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPScopedLocalFSRequired)
	}
	if _, _, err := s.localLstat(context.Background(), ref); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("localLstat 未失败关闭: %v", err)
	} else if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPScopedLocalFSRequired {
		t.Fatalf("localLstat ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPScopedLocalFSRequired)
	}
}
