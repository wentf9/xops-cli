package sftpshell_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"go.uber.org/goleak"
)

type fakeRemoteObj struct {
	fileType engine.RemoteFileType
	data     []byte
	mode     fs.FileMode
	atime    time.Time
	mtime    time.Time
	linkTo   string
	ino      uint64
}

type fakeSessionBackend struct {
	mu              sync.Mutex
	objs            map[string]*fakeRemoteObj
	homeDir         string
	nodeID          string
	privileged      bool
	nextIno         uint64
	halted          bool
	discCh          chan struct{}
	disconnectErr   error
	closeCalls      atomic.Int32
	inRawCheck      func(op string)
	lastUpload      engine.SFTPUploadRequest
	uploads         []engine.SFTPUploadRequest
	lastDownload    engine.SFTPDownloadRequest
	downloads       []engine.SFTPDownloadRequest
	copyReqs        []engine.SFTPCopyFileRequest
	copyTreeReqs    []engine.SFTPCopyTreeRequest
	removeTreeReqs  []engine.SFTPRemoveTreeRequest
	renameReqs      []fakeRenameCall
	localFsOps      []engine.LocalFsOpRequest
	localExecReqs   []engine.InteractiveLocalShellCommandRequest
	localShellReqs  []engine.InteractiveLocalShellRequest
	shellReqs       []engine.SFTPOpenShellRequest
	execReqs        []engine.SFTPExecRequest
	statVFSPaths    []string
	onRealPath      func(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error)
	onList          func(ctx context.Context, p pathalg.RemotePath) error
	onRead          func(ctx context.Context, p pathalg.RemotePath) error
	onUpload        func(ctx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error)
	onDownload      func(ctx context.Context, req engine.SFTPDownloadRequest) (engine.SCPDownloadResult, error)
	onStatVFS       func(ctx context.Context, p pathalg.RemotePath) (engine.RemoteStatVFS, error)
	onShell         func(ctx context.Context, req engine.SFTPOpenShellRequest) (execution.ExecutionOutcome, error)
	onExec          func(ctx context.Context, req engine.SFTPExecRequest) (execution.ExecutionOutcome, error)
	onLocalExec     func(ctx context.Context, req engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error)
	onLocalShell    func(ctx context.Context, req engine.InteractiveLocalShellRequest) (execution.ExitStatus, error)
	onLocalFsOp     func(ctx context.Context, req engine.LocalFsOpRequest) (engine.LocalFsOpResult, error)
	localFS         sftpshell.LocalFS
	localFsOpErr    error
	localExecOutput string
	localExecErr    error
	remoteOutcome   execution.ExecutionOutcome
	remoteExecErr   error
}

type fakeRenameCall struct {
	oldPath         pathalg.RemotePath
	newPath         pathalg.RemotePath
	noClobber       bool
	overwritePolicy engine.OverwritePolicy
}

func decideFakeOverwrite(
	ctx context.Context,
	target string,
	policy engine.OverwritePolicy,
	noClobber bool,
	promptFn engine.OverwritePromptFunc,
	multi bool,
) (bool, error) {
	if noClobber || policy == engine.OverwriteNoClobber {
		return false, engine.ErrAlreadyExists
	}
	if policy == engine.OverwriteSkip {
		return false, nil
	}
	if policy == engine.OverwriteAsk {
		if promptFn == nil {
			return false, engine.ErrAlreadyExists
		}
		dec, err := promptFn(ctx, target, multi)
		if err != nil {
			return false, err
		}
		switch dec {
		case engine.OverwriteDecisionOverwrite, engine.OverwriteDecisionOverwriteAll:
			return true, nil
		case engine.OverwriteDecisionSkip, engine.OverwriteDecisionSkipAll:
			return false, nil
		default:
			return false, context.Canceled
		}
	}
	return true, nil
}

var _ sftpshell.SessionBackend = (*fakeSessionBackend)(nil)

func newFakeSessionBackend() *fakeSessionBackend {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	okExit, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return &fakeSessionBackend{
		homeDir:         "/home/alice",
		nodeID:          "node-test",
		nextIno:         100,
		localExecOutput: "local-ok\n",
		remoteOutcome:   okExit,
		objs: map[string]*fakeRemoteObj{
			"/":                    {fileType: engine.RemoteFileDir, mode: fs.ModeDir | 0o755, mtime: now, ino: 1},
			"/home":                {fileType: engine.RemoteFileDir, mode: fs.ModeDir | 0o755, mtime: now, ino: 2},
			"/home/alice":          {fileType: engine.RemoteFileDir, mode: fs.ModeDir | 0o755, mtime: now, ino: 3},
			"/home/alice/.hidden":  {fileType: engine.RemoteFileRegular, data: []byte("secret"), mode: 0o600, mtime: now, ino: 4},
			"/home/alice/note.txt": {fileType: engine.RemoteFileRegular, data: []byte("hello remote"), mode: 0o644, mtime: now, ino: 5},
			"/home/alice/sub":      {fileType: engine.RemoteFileDir, mode: fs.ModeDir | 0o755, mtime: now, ino: 6},
			"/home/alice/cur":      {fileType: engine.RemoteFileSymlink, linkTo: "/home/alice/note.txt", mode: fs.ModeSymlink | 0o777, mtime: now, ino: 7},
		},
	}
}

func (f *fakeSessionBackend) checkHalted() error {
	if f.halted {
		return engine.ErrEngineHalted
	}
	return nil
}

func (f *fakeSessionBackend) notifyOp(op string) {
	f.mu.Lock()
	cb := f.inRawCheck
	f.mu.Unlock()
	if cb != nil {
		cb(op)
	}
}

func (f *fakeSessionBackend) Close(_ context.Context) error {
	f.closeCalls.Add(1)
	return nil
}

func (f *fakeSessionBackend) Disconnected() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.discCh
}

func (f *fakeSessionBackend) DisconnectErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disconnectErr
}

func (f *fakeSessionBackend) NodeID() string { return f.nodeID }
func (f *fakeSessionBackend) Target() engine.ResolvedTarget {
	return algebraic.Zero[engine.ResolvedTarget]()
}
func (f *fakeSessionBackend) TargetSummary() engine.SFTPSessionSummary {
	return engine.SFTPSessionSummary{NodeID: f.nodeID}
}
func (f *fakeSessionBackend) IsPrivileged() bool { return f.privileged }

func (f *fakeSessionBackend) NewOperationStream(_ context.Context, buffer int) (*events.OperationStream, error) {
	tid, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	oid, _ := security.ParseOperationID("fedcba9876543210fedcba9876543210")
	return events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: max(buffer, 16)})
}

func (f *fakeSessionBackend) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	f.notifyOp("realpath")
	f.mu.Lock()
	cb := f.onRealPath
	haltedErr := f.checkHalted()
	homeDir := f.homeDir
	f.mu.Unlock()
	if haltedErr != nil {
		return algebraic.Zero[pathalg.RemotePath](), haltedErr
	}
	if cb != nil {
		return cb(ctx, p)
	}
	if p.String() == "." {
		return pathalg.ParseAbsRemotePath(homeDir)
	}
	return p, nil
}

func (f *fakeSessionBackend) Stat(_ context.Context, p pathalg.RemotePath, followSymlinks bool) (engine.RemoteFileStat, error) {
	f.notifyOp("stat")
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return algebraic.Zero[engine.RemoteFileStat](), err
	}
	key := p.String()
	obj, ok := f.objs[key]
	if !ok {
		return algebraic.Zero[engine.RemoteFileStat](), engine.ErrNotFound
	}
	if followSymlinks && obj.fileType == engine.RemoteFileSymlink {
		key = obj.linkTo
		obj, ok = f.objs[key]
		if !ok {
			return algebraic.Zero[engine.RemoteFileStat](), engine.ErrNotFound
		}
	}
	return makeStat(key, obj)
}

func (f *fakeSessionBackend) StatVFS(ctx context.Context, p pathalg.RemotePath) (engine.RemoteStatVFS, error) {
	f.mu.Lock()
	f.statVFSPaths = append(f.statVFSPaths, p.String())
	cb := f.onStatVFS
	f.mu.Unlock()
	if cb != nil {
		return cb(ctx, p)
	}
	return algebraic.Zero[engine.RemoteStatVFS](), engine.ErrUnsupported
}

func (f *fakeSessionBackend) ListDir(ctx context.Context, p pathalg.RemotePath) (engine.ListDirResult, error) {
	f.notifyOp("ls")
	f.mu.Lock()
	cb := f.onList
	f.mu.Unlock()
	if cb != nil {
		if err := cb(ctx, p); err != nil {
			return engine.ListDirResult{}, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return engine.ListDirResult{}, err
	}
	dir := p.String()
	obj, ok := f.objs[dir]
	if !ok {
		return engine.ListDirResult{}, engine.ErrNotFound
	}
	if obj.fileType != engine.RemoteFileDir {
		return engine.ListDirResult{}, engine.ErrInvalidRequest
	}
	var entries []engine.RemoteDirEntry
	for k, v := range f.objs {
		if k == dir || path.Dir(k) != dir {
			continue
		}
		entry, err := makeDirEntry(path.Base(k), v)
		if err != nil {
			return engine.ListDirResult{}, err
		}
		entries = append(entries, entry)
	}
	return engine.ListDirResult{Path: p, Entries: entries}, nil
}

func (f *fakeSessionBackend) ReadLink(_ context.Context, p pathalg.RemotePath) (string, error) {
	f.notifyOp("readlink")
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return "", err
	}
	obj, ok := f.objs[p.String()]
	if !ok {
		return "", engine.ErrNotFound
	}
	if obj.fileType != engine.RemoteFileSymlink {
		return "", engine.ErrInvalidRequest
	}
	return obj.linkTo, nil
}

func (f *fakeSessionBackend) ReadFile(ctx context.Context, p pathalg.RemotePath, _ int64) (engine.ReadFileResult, error) {
	f.notifyOp("cat")
	f.mu.Lock()
	cb := f.onRead
	f.mu.Unlock()
	if cb != nil {
		if err := cb(ctx, p); err != nil {
			return engine.ReadFileResult{}, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return engine.ReadFileResult{}, err
	}
	obj, ok := f.objs[p.String()]
	if !ok {
		return engine.ReadFileResult{}, engine.ErrNotFound
	}
	if obj.fileType == engine.RemoteFileDir {
		return engine.ReadFileResult{}, engine.ErrRemoteIsDir
	}
	st, err := makeStat(p.String(), obj)
	if err != nil {
		return engine.ReadFileResult{}, err
	}
	return engine.ReadFileResult{Stat: st, Content: bytes.Clone(obj.data), Digest: security.DigestBytes(obj.data)}, nil
}

func (f *fakeSessionBackend) WriteFile(ctx context.Context, req engine.SFTPWriteFileRequest) (engine.WriteFileResult, error) {
	f.notifyOp("write")
	f.mu.Lock()
	if err := f.checkHalted(); err != nil {
		f.mu.Unlock()
		return engine.WriteFileResult{}, err
	}
	p := req.Path.String()
	existing, exists := f.objs[p]
	f.mu.Unlock()
	if exists {
		if existing.fileType == engine.RemoteFileDir {
			return engine.WriteFileResult{}, engine.ErrRemoteIsDir
		}
		ok, oErr := decideFakeOverwrite(ctx, p, req.OverwritePolicy, req.NoClobber, req.OverwritePrompt, false)
		if oErr != nil {
			return engine.WriteFileResult{}, oErr
		}
		if !ok {
			return engine.WriteFileResult{Skipped: true}, nil
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextIno++
	obj := &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: bytes.Clone(req.Content), mode: 0o644, mtime: time.Now().UTC(), ino: f.nextIno}
	f.objs[p] = obj
	st, err := makeStat(p, obj)
	if err != nil {
		return engine.WriteFileResult{}, err
	}
	return engine.WriteFileResult{Stat: st, BytesWritten: int64(len(req.Content)), Digest: security.DigestBytes(req.Content)}, nil
}

func (f *fakeSessionBackend) MkdirAll(_ context.Context, p pathalg.RemotePath, perm algebraic.Option[fs.FileMode]) error {
	f.notifyOp("mkdir")
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return err
	}
	f.nextIno++
	f.objs[p.String()] = &fakeRemoteObj{fileType: engine.RemoteFileDir, mode: fs.ModeDir | perm.OrElse(0o755), mtime: time.Now().UTC(), ino: f.nextIno}
	return nil
}

func (f *fakeSessionBackend) Remove(_ context.Context, p pathalg.RemotePath) error {
	f.notifyOp("rm")
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return err
	}
	obj, ok := f.objs[p.String()]
	if !ok {
		return engine.ErrNotFound
	}
	if obj.fileType == engine.RemoteFileDir {
		return engine.ErrRemoteIsDir
	}
	delete(f.objs, p.String())
	return nil
}

func (f *fakeSessionBackend) RemoveDir(_ context.Context, p pathalg.RemotePath) error {
	f.notifyOp("rmdir")
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return err
	}
	obj, ok := f.objs[p.String()]
	if !ok {
		return engine.ErrNotFound
	}
	if obj.fileType != engine.RemoteFileDir {
		return engine.ErrInvalidRequest
	}
	delete(f.objs, p.String())
	return nil
}

func (f *fakeSessionBackend) RemoveTree(_ context.Context, req engine.SFTPRemoveTreeRequest) (engine.RemoveTreeResult, error) {
	f.notifyOp("rm_tree")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeTreeReqs = append(f.removeTreeReqs, req)
	if err := f.checkHalted(); err != nil {
		return engine.RemoveTreeResult{}, err
	}
	root := req.Path.String()
	if _, ok := f.objs[root]; !ok {
		return engine.RemoveTreeResult{}, engine.ErrNotFound
	}
	prefix := strings.TrimRight(root, "/") + "/"
	removed := 0
	for k := range f.objs {
		if k == root || strings.HasPrefix(k, prefix) {
			delete(f.objs, k)
			removed++
		}
	}
	return engine.RemoveTreeResult{Target: req.Path, TotalRemoved: removed}, nil
}

func (f *fakeSessionBackend) RenameWithOptions(
	ctx context.Context,
	oldPath, newPath pathalg.RemotePath,
	noClobber bool,
	overwritePolicy engine.OverwritePolicy,
	overwritePrompt engine.OverwritePromptFunc,
) (engine.RenameFileResult, error) {
	f.notifyOp("mv")
	oldP, newP := oldPath.String(), newPath.String()
	obj, dstObj, dstExists, err := f.probeFakeRename(oldP, newP)
	if err != nil {
		return engine.RenameFileResult{}, err
	}
	if dstExists {
		if proceed, cErr := f.checkFakeRenameConflict(ctx, oldPath, newPath, obj, dstObj, noClobber, overwritePolicy, overwritePrompt); cErr != nil || !proceed {
			return engine.RenameFileResult{Skipped: cErr == nil}, cErr
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renameReqs = append(f.renameReqs, fakeRenameCall{oldPath: oldPath, newPath: newPath, noClobber: noClobber, overwritePolicy: overwritePolicy})
	delete(f.objs, oldP)
	f.objs[newP] = obj
	return engine.RenameFileResult{}, nil
}

func (f *fakeSessionBackend) probeFakeRename(oldP, newP string) (*fakeRemoteObj, *fakeRemoteObj, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return nil, nil, false, err
	}
	obj, ok := f.objs[oldP]
	if !ok {
		return nil, nil, false, engine.ErrNotFound
	}
	if oldP == newP {
		return nil, nil, false, engine.ErrInvalidRequest
	}
	dstObj, dstExists := f.objs[newP]
	return obj, dstObj, dstExists, nil
}

func (f *fakeSessionBackend) checkFakeRenameConflict(
	ctx context.Context,
	oldPath, newPath pathalg.RemotePath,
	obj, dstObj *fakeRemoteObj,
	noClobber bool,
	overwritePolicy engine.OverwritePolicy,
	overwritePrompt engine.OverwritePromptFunc,
) (bool, error) {
	if (obj.fileType == engine.RemoteFileDir) != (dstObj.fileType == engine.RemoteFileDir) {
		if dstObj.fileType == engine.RemoteFileDir {
			return false, engine.ErrRemoteIsDir
		}
		return false, engine.ErrInvalidRequest
	}
	if noClobber || overwritePolicy == engine.OverwriteNoClobber {
		f.mu.Lock()
		f.renameReqs = append(f.renameReqs, fakeRenameCall{oldPath: oldPath, newPath: newPath, noClobber: noClobber, overwritePolicy: overwritePolicy})
		f.mu.Unlock()
		return false, engine.ErrAlreadyExists
	}
	return decideFakeOverwrite(ctx, newPath.String(), overwritePolicy, noClobber, overwritePrompt, false)
}

func (f *fakeSessionBackend) CopyFile(ctx context.Context, req engine.SFTPCopyFileRequest) (engine.CopyRemoteFileResult, error) {
	f.notifyOp("cp")
	f.mu.Lock()
	if err := f.checkHalted(); err != nil {
		f.mu.Unlock()
		return engine.CopyRemoteFileResult{}, err
	}
	srcP, dstP := req.SrcPath.String(), req.DstPath.String()
	srcObj, ok := f.objs[srcP]
	dstObj, dstExists := f.objs[dstP]
	f.mu.Unlock()
	if !ok {
		return engine.CopyRemoteFileResult{}, engine.ErrNotFound
	}
	if srcP == dstP {
		return engine.CopyRemoteFileResult{}, engine.ErrInvalidRequest
	}
	if dstExists {
		if dstObj.fileType == engine.RemoteFileDir {
			return engine.CopyRemoteFileResult{}, engine.ErrRemoteIsDir
		}
		proceed, oErr := decideFakeOverwrite(ctx, dstP, req.OverwritePolicy, req.NoClobber, req.OverwritePrompt, false)
		if oErr != nil {
			return engine.CopyRemoteFileResult{}, oErr
		}
		if !proceed {
			return engine.CopyRemoteFileResult{SrcPath: req.SrcPath, DstPath: req.DstPath, Skipped: true}, nil
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copyReqs = append(f.copyReqs, req)
	f.nextIno++
	copied := *srcObj
	copied.data = bytes.Clone(srcObj.data)
	copied.ino = f.nextIno
	f.objs[dstP] = &copied
	return engine.CopyRemoteFileResult{SrcPath: req.SrcPath, DstPath: req.DstPath, BytesCopied: int64(len(copied.data))}, nil
}

func (f *fakeSessionBackend) CopyTree(ctx context.Context, req engine.SFTPCopyTreeRequest) (engine.CopyTreeResult, error) {
	f.notifyOp("cp_tree")
	snapshot, existingDst, err := f.snapshotFakeCopyTree(req)
	if err != nil {
		return engine.CopyTreeResult{}, err
	}
	skipSet, filesSkipped, err := decideFakeCopyTreeSkips(ctx, req, snapshot, existingDst)
	if err != nil {
		return engine.CopyTreeResult{}, err
	}
	filesCopied, bytesCopied := f.commitFakeCopyTree(req.SrcPath.String(), req.DstPath.String(), snapshot, skipSet)
	return engine.CopyTreeResult{SrcPath: req.SrcPath, DstPath: req.DstPath, FilesCopied: filesCopied, FilesSkipped: filesSkipped, BytesCopied: bytesCopied}, nil
}

func (f *fakeSessionBackend) snapshotFakeCopyTree(req engine.SFTPCopyTreeRequest) (map[string]*fakeRemoteObj, map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copyTreeReqs = append(f.copyTreeReqs, req)
	if err := f.checkHalted(); err != nil {
		return nil, nil, err
	}
	srcRoot, dstRoot := req.SrcPath.String(), req.DstPath.String()
	if _, ok := f.objs[srcRoot]; !ok {
		return nil, nil, engine.ErrNotFound
	}
	if (req.NoClobber || req.OverwritePolicy == engine.OverwriteNoClobber) && f.objs[dstRoot] != nil {
		return nil, nil, engine.ErrAlreadyExists
	}
	prefix := strings.TrimRight(srcRoot, "/") + "/"
	snapshot := make(map[string]*fakeRemoteObj)
	existingDst := make(map[string]bool)
	for k, v := range f.objs {
		if k == srcRoot || strings.HasPrefix(k, prefix) {
			snapshot[k] = v
			dstKey := dstRoot + strings.TrimPrefix(k, srcRoot)
			if _, exists := f.objs[dstKey]; exists {
				existingDst[dstKey] = true
			}
		}
	}
	return snapshot, existingDst, nil
}

func decideFakeCopyTreeSkips(
	ctx context.Context,
	req engine.SFTPCopyTreeRequest,
	snapshot map[string]*fakeRemoteObj,
	existingDst map[string]bool,
) (map[string]bool, int, error) {
	srcRoot, dstRoot := req.SrcPath.String(), req.DstPath.String()
	skipSet := make(map[string]bool)
	filesSkipped := 0
	for k, v := range snapshot {
		dstKey := dstRoot + strings.TrimPrefix(k, srcRoot)
		if v.fileType != engine.RemoteFileRegular || !existingDst[dstKey] {
			continue
		}
		proceed, oErr := decideFakeOverwrite(ctx, dstKey, req.OverwritePolicy, req.NoClobber, req.OverwritePrompt, true)
		if oErr != nil {
			return nil, filesSkipped, oErr
		}
		if !proceed {
			skipSet[dstKey] = true
			filesSkipped++
		}
	}
	return skipSet, filesSkipped, nil
}

func (f *fakeSessionBackend) commitFakeCopyTree(srcRoot, dstRoot string, snapshot map[string]*fakeRemoteObj, skipSet map[string]bool) (int, int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	filesCopied := 0
	var bytesCopied int64
	for k, v := range snapshot {
		dstKey := dstRoot + strings.TrimPrefix(k, srcRoot)
		if skipSet[dstKey] {
			continue
		}
		f.nextIno++
		cpObj := *v
		cpObj.data = bytes.Clone(v.data)
		cpObj.ino = f.nextIno
		f.objs[dstKey] = &cpObj
		if v.fileType == engine.RemoteFileRegular {
			filesCopied++
			bytesCopied += int64(len(v.data))
		}
	}
	return filesCopied, bytesCopied
}

func (f *fakeSessionBackend) Chmod(_ context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	f.notifyOp("chmod")
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return err
	}
	obj, ok := f.objs[p.String()]
	if !ok {
		return engine.ErrNotFound
	}
	obj.mode = (obj.mode &^ fs.ModePerm) | perm
	return nil
}

func (f *fakeSessionBackend) Chtimes(_ context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	f.notifyOp("chtimes")
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkHalted(); err != nil {
		return err
	}
	obj, ok := f.objs[p.String()]
	if !ok {
		return engine.ErrNotFound
	}
	obj.atime, obj.mtime = atime, mtime
	return nil
}

func (f *fakeSessionBackend) Upload(ctx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
	f.notifyOp("put")
	if err := validateFakeUploadReq(f, req); err != nil {
		return engine.SCPUploadResult{}, err
	}
	if cb := f.takeUploadHook(req); cb != nil {
		return cb(ctx, req)
	}
	targetPath, targetExists, err := f.resolveFakeUploadTarget(req)
	if err != nil {
		return engine.SCPUploadResult{}, err
	}
	if !req.Recursive && targetExists {
		if proceed, oErr := decideFakeOverwrite(ctx, targetPath.String(), req.OverwritePolicy, req.NoClobber, req.OverwritePrompt, false); oErr != nil || !proceed {
			return engine.SCPUploadResult{RemotePath: targetPath, FilesSkipped: 1}, oErr
		}
	}
	f.mu.Lock()
	f.lastUpload = req
	f.uploads = append(f.uploads, req)
	f.mu.Unlock()
	if req.OperationStream != nil {
		emitFakeTransferProgress(req.OperationStream, 512, 1024)
	}
	return engine.SCPUploadResult{RemotePath: targetPath, FilesUploaded: 1, BytesTransferred: 1024}, nil
}

func validateFakeUploadReq(f *fakeSessionBackend, req engine.SFTPUploadRequest) error {
	if err := f.checkHalted(); err != nil {
		return err
	}
	if !req.Source.IsValid() {
		return engine.ErrInvalidRequest
	}
	if !req.Recursive {
		return nil
	}
	if req.Source.Kind() != engine.LocalUploadSourceScoped {
		return fmt.Errorf("%w: 递归目录上传仅支持 ScopedRootFS 沙箱源", engine.ErrInvalidRequest)
	}
	if req.SymlinkPolicy != pathalg.SymlinkReject && req.SymlinkPolicy != pathalg.SymlinkSkip {
		return engine.ErrSymlinkRejected
	}
	return nil
}

func (f *fakeSessionBackend) takeUploadHook(req engine.SFTPUploadRequest) func(context.Context, engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onUpload != nil {
		f.lastUpload = req
		f.uploads = append(f.uploads, req)
	}
	return f.onUpload
}

func (f *fakeSessionBackend) resolveFakeUploadTarget(req engine.SFTPUploadRequest) (pathalg.RemotePath, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	targetPath := req.RemoteDest
	if !req.Recursive && req.ExpandIntoDir {
		if dstObj, ok := f.objs[targetPath.String()]; ok && dstObj.fileType == engine.RemoteFileDir {
			name, nErr := pathalg.ParseRemoteName(req.Source.BaseName())
			if nErr != nil {
				return targetPath, false, nErr
			}
			joined, jErr := targetPath.Join(name)
			if jErr != nil {
				return targetPath, false, jErr
			}
			targetPath = joined
		}
	}
	_, exists := f.objs[targetPath.String()]
	return targetPath, exists, nil
}

func (f *fakeSessionBackend) Download(ctx context.Context, req engine.SFTPDownloadRequest) (engine.SCPDownloadResult, error) {
	f.notifyOp("get")
	if err := validateFakeDownloadReq(f, req); err != nil {
		return engine.SCPDownloadResult{}, err
	}
	f.mu.Lock()
	cb, lfs := f.onDownload, f.localFS
	if cb != nil {
		f.lastDownload = req
		f.downloads = append(f.downloads, req)
	}
	f.mu.Unlock()
	if cb != nil {
		return cb(ctx, req)
	}
	if !req.Recursive {
		full, exists, pErr := checkFakeLocalTargetExists(ctx, lfs, req.LocalRoot, req.LocalDest)
		if pErr != nil {
			return engine.SCPDownloadResult{}, pErr
		}
		if exists {
			if proceed, oErr := decideFakeOverwrite(ctx, full, req.OverwritePolicy, req.NoClobber, req.OverwritePrompt, false); oErr != nil || !proceed {
				return engine.SCPDownloadResult{LocalDest: req.LocalDest, FilesSkipped: 1}, oErr
			}
		}
	}
	f.mu.Lock()
	f.lastDownload = req
	f.downloads = append(f.downloads, req)
	f.mu.Unlock()
	return engine.SCPDownloadResult{LocalDest: req.LocalDest, FilesDownloaded: 1, BytesTransferred: 256}, nil
}

func validateFakeDownloadReq(f *fakeSessionBackend, req engine.SFTPDownloadRequest) error {
	if err := f.checkHalted(); err != nil {
		return err
	}
	if !req.LocalRoot.IsValid() || !req.LocalDest.IsValid() {
		return engine.ErrInvalidRequest
	}
	if !req.SymlinkPolicy.IsValid() || req.SymlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return engine.ErrSymlinkRejected
	}
	return nil
}

func checkFakeLocalTargetExists(ctx context.Context, lfs sftpshell.LocalFS, root pathalg.LocalDir, dest pathalg.LocalRootedDest) (string, bool, error) {
	if lfs == nil {
		return "", false, nil
	}
	full := strings.TrimRight(root.String(), "/") + "/" + dest.String()
	dir, err := pathalg.ParseLocalDir(full)
	if err != nil {
		return full, false, err
	}
	_, exists, sErr := lfs.Stat(ctx, dir)
	if sErr != nil {
		return full, false, sErr
	}
	return full, exists, nil
}

func (f *fakeSessionBackend) Exec(ctx context.Context, req engine.SFTPExecRequest) (execution.ExecutionOutcome, error) {
	f.notifyOp("exec")
	f.mu.Lock()
	f.execReqs = append(f.execReqs, req)
	cb, out, err := f.onExec, f.remoteOutcome, f.remoteExecErr
	f.mu.Unlock()
	if cb != nil {
		return cb(ctx, req)
	}
	return out, err
}

func (f *fakeSessionBackend) OpenShell(ctx context.Context, req engine.SFTPOpenShellRequest) (execution.ExecutionOutcome, error) {
	f.notifyOp("shell")
	f.mu.Lock()
	f.shellReqs = append(f.shellReqs, req)
	cb, out, err := f.onShell, f.remoteOutcome, f.remoteExecErr
	f.mu.Unlock()
	if cb != nil {
		return cb(ctx, req)
	}
	return out, err
}

func (f *fakeSessionBackend) LocalFsOp(ctx context.Context, req engine.LocalFsOpRequest) (engine.LocalFsOpResult, error) {
	f.notifyOp("localfs")
	f.mu.Lock()
	cb, err, lfs := f.onLocalFsOp, f.localFsOpErr, f.localFS
	if cb != nil || err != nil {
		f.localFsOps = append(f.localFsOps, req)
	}
	f.mu.Unlock()
	if cb != nil {
		return cb(ctx, req)
	}
	if err != nil {
		return engine.LocalFsOpResult{}, err
	}
	if skipped, oErr := f.checkFakeLocalFsOpOverwrite(ctx, lfs, req); oErr != nil || skipped {
		return engine.LocalFsOpResult{Kind: req.Kind, Target: req.Target, Dest: req.Dest, FilesSkipped: 1}, oErr
	}
	f.mu.Lock()
	f.localFsOps = append(f.localFsOps, req)
	f.mu.Unlock()
	return engine.LocalFsOpResult{Kind: req.Kind, Target: req.Target, Dest: req.Dest, ItemsRemoved: 2, ItemsCopied: 1}, nil
}

func (f *fakeSessionBackend) checkFakeLocalFsOpOverwrite(ctx context.Context, lfs sftpshell.LocalFS, req engine.LocalFsOpRequest) (bool, error) {
	if req.Kind != engine.LocalFsOpCopy && req.Kind != engine.LocalFsOpMove {
		return false, nil
	}
	anchor, okA := req.LocalDir.Get()
	if req.ScopedLocalOnly {
		anchor, okA = req.SandboxRoot.Get()
	}
	dest, okD := req.Dest.Get()
	if !okA || !okD {
		return false, nil
	}
	full, exists, pErr := checkFakeLocalTargetExists(ctx, lfs, anchor, dest)
	if pErr != nil {
		return false, pErr
	}
	if !exists {
		return false, nil
	}
	proceed, oErr := decideFakeOverwrite(ctx, full, req.OverwritePolicy, req.NoClobber, req.OverwritePrompt, req.Recursive)
	return !proceed, oErr
}

func (f *fakeSessionBackend) RunLocalShellCommand(ctx context.Context, req engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error) {
	f.notifyOp("lexec")
	f.mu.Lock()
	f.localExecReqs = append(f.localExecReqs, req)
	cb, out, err := f.onLocalExec, f.localExecOutput, f.localExecErr
	f.mu.Unlock()
	if cb != nil {
		return cb(ctx, req)
	}
	if err != nil {
		return algebraic.Zero[execution.ExitStatus](), err
	}
	if req.Stdout != nil && out != "" {
		_, _ = io.WriteString(req.Stdout, out)
	}
	return execution.NewExitCode(0), nil
}

func (f *fakeSessionBackend) RunInteractiveLocalShell(ctx context.Context, req engine.InteractiveLocalShellRequest) (execution.ExitStatus, error) {
	f.notifyOp("lshell")
	f.mu.Lock()
	f.localShellReqs = append(f.localShellReqs, req)
	cb := f.onLocalShell
	f.mu.Unlock()
	if cb != nil {
		return cb(ctx, req)
	}
	return execution.NewExitCode(0), nil
}

func makeStat(p string, obj *fakeRemoteObj) (engine.RemoteFileStat, error) {
	raw := fmt.Sprintf(`{"path":%q,"size":%d,"mode":%d,"mod_time":%q,"anchor":{"file_type":%q,"has_dev_ino":true,"dev":1,"ino":%d}}`,
		p, len(obj.data), uint32(obj.mode), obj.mtime.UTC().Format(time.RFC3339), obj.fileType.String(), obj.ino)
	var st engine.RemoteFileStat
	if err := jsonv2.Unmarshal([]byte(raw), &st); err != nil {
		return algebraic.Zero[engine.RemoteFileStat](), err
	}
	return st, nil
}

func makeDirEntry(name string, obj *fakeRemoteObj) (engine.RemoteDirEntry, error) {
	raw := fmt.Sprintf(`{"name":%q,"file_type":%q,"size":%d,"mode":%d,"mod_time":%q}`,
		name, obj.fileType.String(), len(obj.data), uint32(obj.mode), obj.mtime.UTC().Format(time.RFC3339))
	var e engine.RemoteDirEntry
	if err := jsonv2.Unmarshal([]byte(raw), &e); err != nil {
		return algebraic.Zero[engine.RemoteDirEntry](), err
	}
	return e, nil
}

func emitFakeTransferProgress(stream *events.OperationStream, done, total uint64) {
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID:     stream.TraceID(),
		OperationID: algebraic.Some(stream.OperationID()),
		OccurredAt:  time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		return
	}
	ev, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta:             meta,
		TransferID:       stream.OperationID(),
		Direction:        fsm.TransferDirectionUpload,
		BytesTransferred: done,
		TotalBytes:       total,
		Stage:            "upload",
	})
	if err == nil {
		_ = stream.Emit(context.Background(), ev)
	}
}

type fakeLocalFS struct {
	dirs map[string][]sftpshell.LocalDirEntry
}

func (l *fakeLocalFS) ReadDir(_ context.Context, dir pathalg.LocalDir) ([]sftpshell.LocalDirEntry, error) {
	entries, ok := l.dirs[dir.String()]
	if !ok {
		return nil, engine.ErrNotFound
	}
	return entries, nil
}

func (l *fakeLocalFS) IsDir(_ context.Context, dir pathalg.LocalDir) (bool, error) {
	_, ok := l.dirs[dir.String()]
	return ok, nil
}

func (l *fakeLocalFS) Stat(_ context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	return l.statPath(target.String())
}

func (l *fakeLocalFS) Lstat(_ context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	return l.statPath(target.String())
}

func (l *fakeLocalFS) ReadDirInRoot(_ context.Context, root pathalg.LocalDir, rel algebraic.Option[pathalg.LocalRootedDest]) ([]sftpshell.LocalDirEntry, error) {
	key := joinFakeRoot(root, rel)
	entries, ok := l.dirs[key]
	if !ok {
		return nil, engine.ErrNotFound
	}
	return entries, nil
}

func (l *fakeLocalFS) StatInRoot(_ context.Context, root pathalg.LocalDir, rel algebraic.Option[pathalg.LocalRootedDest]) (sftpshell.LocalDirEntry, bool, error) {
	return l.statPath(joinFakeRoot(root, rel))
}

func (l *fakeLocalFS) statPath(p string) (sftpshell.LocalDirEntry, bool, error) {
	if _, ok := l.dirs[p]; ok {
		return sftpshell.LocalDirEntry{Name: path.Base(p), IsDir: true, Mode: fs.ModeDir | 0o755}, true, nil
	}
	parent := path.Dir(p)
	base := path.Base(p)
	for _, e := range l.dirs[parent] {
		if e.Name == base {
			return e, true, nil
		}
	}
	return sftpshell.LocalDirEntry{}, false, nil
}

func joinFakeRoot(root pathalg.LocalDir, rel algebraic.Option[pathalg.LocalRootedDest]) string {
	base := strings.TrimRight(root.String(), "/")
	if d, ok := rel.Get(); ok {
		return base + "/" + d.String()
	}
	if base == "" {
		return "/"
	}
	return base
}

type unanchoredOnlyLocalFS struct{}

func (unanchoredOnlyLocalFS) ReadDir(context.Context, pathalg.LocalDir) ([]sftpshell.LocalDirEntry, error) {
	return nil, nil
}
func (unanchoredOnlyLocalFS) IsDir(context.Context, pathalg.LocalDir) (bool, error) { return true, nil }
func (unanchoredOnlyLocalFS) Stat(context.Context, pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	return sftpshell.LocalDirEntry{}, false, nil
}
func (unanchoredOnlyLocalFS) Lstat(context.Context, pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	return sftpshell.LocalDirEntry{}, false, nil
}

func staticOpener(sess sftpshell.SessionBackend) sftpshell.SessionOpener {
	return func(context.Context, engine.OpenSFTPSessionRequest) (sftpshell.SessionBackend, error) {
		return sess, nil
	}
}

func TestRun_ValidationFailClosed(t *testing.T) {
	var nilCtx context.Context
	if err := sftpshell.Run(nilCtx, sftpshell.Config{}); !errors.Is(err, sftpshell.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际=%v", err)
	}
	var zeroShell sftpshell.Shell
	if err := zeroShell.Run(context.Background()); !errors.Is(err, sftpshell.ErrNotInitialized) {
		t.Fatalf("零值 Shell 期望 ErrNotInitialized，实际=%v", err)
	}
	if !zeroShell.RemoteDir().IsZero() || !zeroShell.LocalDir().IsZero() {
		t.Fatalf("零值 Shell 目录必须返回零值")
	}
	if err := sftpshell.Run(context.Background(), sftpshell.Config{}); !errors.Is(err, sftpshell.ErrInvalidConfig) {
		t.Fatalf("空 Config 期望 ErrInvalidConfig，实际=%v", err)
	}
	var out, errBuf bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession: staticOpener(newFakeSessionBackend()),
		Stdout:      &out,
		Stderr:      &errBuf,
	}); !errors.Is(err, sftpshell.ErrInvalidConfig) {
		t.Fatalf("OpenSession 缺少 Target/TargetSpec 期望 ErrInvalidConfig，实际=%v", err)
	}
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     newFakeSessionBackend(),
		OpenSession: staticOpener(newFakeSessionBackend()),
		TargetSpec:  "alice@example.com",
		Stdout:      &out,
		Stderr:      &errBuf,
	}); !errors.Is(err, sftpshell.ErrInvalidConfig) {
		t.Fatalf("同时传入多个后端期望 ErrInvalidConfig，实际=%v", err)
	}
}

func TestShell_FullCommandSuiteNavigationTransfersMetadataAndErrors(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work":     {{Name: "a.bin", Size: 12, Mode: 0o644}, {Name: "out", IsDir: true, Mode: fs.ModeDir | 0o755}},
			"/work/out": {{Name: "kept.txt", Size: 5, Mode: 0o644}},
		},
	}

	script := strings.Join([]string{
		"pwd",
		"ls",
		"ls -la",
		"cd sub",
		"pwd",
		"cd ..",
		"lpwd",
		"lls -l",
		"lcd out",
		"lpwd",
		"lcd ..",
		"put -r -n --resume -p a.bin uploaded.bin",
		"get -p note.txt out/local_note.txt",
		"write -n fresh.txt 'hello atomic'",
		"cat fresh.txt",
		"mv -n fresh.txt moved.txt",
		"mkdir -m 0750 newdir",
		"chmod 0640 moved.txt",
		"chtimes 2026-06-02T03:04:05Z moved.txt",
		"stat moved.txt",
		"lstat cur",
		"readlink cur",
		"realpath moved.txt",
		"rm newdir",
		"rmdir newdir",
		"rm -f moved.txt",
		"help put",
		"quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession:     staticOpener(sess),
		TargetSpec:      "alice@example.com",
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
		ShowProgress:    true,
	})
	if err != nil {
		t.Fatalf("sftpshell.Run 失败: %v\nstderr=%s", err, stderr.String())
	}
	if sess.closeCalls.Load() != 1 {
		t.Fatalf("OpenSession 自建会话退出时应确定性 Close 1 次，实际=%d", sess.closeCalls.Load())
	}
	out := stdout.String()
	for _, want := range []string{
		"/home/alice",
		"/home/alice/sub",
		".hidden",
		"/work",
		"/work/out",
		"uploaded a.bin -> /home/alice/uploaded.bin",
		"downloaded /home/alice/note.txt -> out/local_note.txt",
		"hello atomic",
		"Mode: -rw-r----- (0640)",
		"ModTime: 2026-06-02T03:04:05Z",
		"Anchor: regular(dev=1,ino=",
		"Type: symlink",
		"/home/alice/note.txt",
		"StatVFS space check",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout 缺少 %q\n实际 stdout:\n%s\nstderr:\n%s", want, out, stderr.String())
		}
	}
	if !strings.Contains(stderr.String(), "use 'rm -r' or 'rmdir'") {
		t.Fatalf("对目录执行 rm 期望提示 rm -r 或 rmdir，实际 stderr:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "progress [upload] 512 B/1.0 KiB") {
		t.Fatalf("期望输出传输进度事件，实际 stderr:\n%s", stderr.String())
	}
	if !sess.lastUpload.Recursive || sess.lastUpload.NoClobber || sess.lastUpload.OverwritePolicy != engine.OverwriteSkip || !sess.lastUpload.Resume || !sess.lastUpload.PreserveMode {
		t.Fatalf("put -r -n 选项未正确透传至 SFTPUploadRequest（应映射为 OverwriteSkip + NoClobber=false）: %+v", sess.lastUpload)
	}
	if !sess.lastDownload.PreserveTimes || sess.lastDownload.LocalRoot.String() != "/work" || sess.lastDownload.LocalDest.String() != "out/local_note.txt" {
		t.Fatalf("get 参数未正确透传至 SFTPDownloadRequest: %+v", sess.lastDownload)
	}
}

func TestShell_PerCommandCancelRecoversCleanlyToPrompt_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	uploadStarted := make(chan struct{}, 1)
	sess.onUpload = func(ctx context.Context, _ engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		uploadStarted <- struct{}{}
		<-ctx.Done()
		return engine.SCPUploadResult{}, ctx.Err()
	}

	interruptCh := make(chan struct{}, 1)
	pr, pw := io.Pipe()
	var stdout, stderr bytes.Buffer

	runErrCh := make(chan error, 1)
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error {
			runErrCh <- sftpshell.Run(context.Background(), sftpshell.Config{
				Session:     sess,
				Stdin:       pr,
				Stdout:      &stdout,
				Stderr:      &stderr,
				InterruptCh: interruptCh,
			})
			return nil
		}); err != nil {
			return err
		}

		_, _ = io.WriteString(pw, "put local.bin /home/alice/slow.bin\n")
		<-uploadStarted
		interruptCh <- struct{}{}
		_, _ = io.WriteString(pw, "pwd\nexit\n")
		_ = pw.Close()
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("单命令取消恢复后正常 exit 期望返回 nil，实际=%v", runErr)
	}
	if !strings.Contains(stderr.String(), "command canceled (returned to prompt)") {
		t.Fatalf("期望 stderr 输出取消恢复提示，实际:\n%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "/home/alice") {
		t.Fatalf("取消后后续 pwd 命令未生效，stdout:\n%s", stdout.String())
	}
}

func TestShell_FatalHaltedAndLocalFSUnsupportedAndEOF(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	var out, errBuf bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess,
		Stdin:   strings.NewReader("lls\nchmod 9999 note.txt\npwd\n"),
		Stdout:  &out,
		Stderr:  &errBuf,
	})
	if err != nil {
		t.Fatalf("EOF 退出期望 nil，实际=%v", err)
	}
	if !strings.Contains(errBuf.String(), "LocalFS") || !strings.Contains(errBuf.String(), "invalid octal permission") {
		t.Fatalf("缺少预期错误提示，stderr:\n%s", errBuf.String())
	}
	if !strings.Contains(out.String(), "/home/alice") {
		t.Fatalf("错误恢复后 pwd 未执行，stdout:\n%s", out.String())
	}

	sess2 := newFakeSessionBackend()
	sess2.onUpload = func(_ context.Context, _ engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		return engine.SCPUploadResult{}, engine.ErrEngineHalted
	}
	out.Reset()
	errBuf.Reset()
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess2,
		Stdin:   strings.NewReader("put a.bin\npwd\n"),
		Stdout:  &out,
		Stderr:  &errBuf,
	})
	if !errors.Is(err, engine.ErrEngineHalted) {
		t.Fatalf("Halted 熔断态期望返回 ErrEngineHalted，实际=%v", err)
	}
	if strings.Contains(out.String(), "/home/alice") {
		t.Fatalf("Halted 后不应继续执行后续命令，stdout:\n%s", out.String())
	}
}

func TestShell_TimeoutOperatorFeaturesAndEdgeCases(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	sess.onUpload = func(ctx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		if strings.HasSuffix(req.RemoteDest.String(), "timeout.bin") {
			<-ctx.Done()
			return engine.SCPUploadResult{}, ctx.Err()
		}
		if strings.HasSuffix(req.RemoteDest.String(), "unknown.bin") {
			return engine.SCPUploadResult{}, engine.ErrOutcomeUnknown
		}
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 1, BytesTransferred: 64}, nil
	}

	initLocal, _ := pathalg.ParseLocalDir("C:/work/sub")
	script := strings.Join([]string{
		"lcd ..",
		"lpwd",
		"put ././nested/./file.bin",
		"put -r subdir",
		"put slow.bin timeout.bin",
		"put risky.bin unknown.bin",
		"get note.txt",
		"get note.txt .",
		"get note.txt out/",
		"get note.txt /tmp/abs_note.txt",
		"cd note.txt",
		"cd sub",
		"cd",
		"pwd",
		"write -p dir/a.txt '-n' -p --no-clobber",
		"cat dir/a.txt",
		"rename dir/a.txt dir/b.txt",
		"stat -L cur",
		"chtimes 1700000000 2026-06-03T01:02:03Z dir/b.txt",
		"chtimes 999999999999999 dir/b.txt",
		"help lstat",
		"quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(initLocal),
		SymlinkPolicy:   pathalg.SymlinkFollowOperatorSource,
		CommandTimeout:  algebraic.Some(algebraic.FromStdDuration(15 * time.Millisecond)),
	})
	if err != nil {
		t.Fatalf("Run 失败: %v\nstderr=%s", err, stderr.String())
	}
	assertContainsAll(t, stdout.String(), []string{
		"C:/work",
		"uploaded ././nested/./file.bin -> /home/alice/file.bin",
		"uploaded subdir -> /home/alice/subdir",
		"downloaded /home/alice/note.txt -> note.txt",
		"downloaded /home/alice/note.txt -> abs_note.txt",
		"-n -p --no-clobber",
		"Type: regular",
		"without following symlinks",
	})
	assertContainsAll(t, stderr.String(), []string{
		"command timed out (returned to prompt)",
		"CRITICAL OutcomeUnknown",
		"is not a directory",
		"outside RFC3339 year range",
	})
}

func TestShell_ScopedLocalOnlySandboxInescapableAndDisallowedPaths(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	sandbox, _ := pathalg.ParseLocalDir("/sandbox")
	var stdout, stderr bytes.Buffer

	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(sandbox),
		ScopedLocalOnly: true,
		SymlinkPolicy:   pathalg.SymlinkFollowOperatorSource,
	}); !errors.Is(err, sftpshell.ErrInvalidConfig) {
		t.Fatalf("ScopedLocalOnly + SymlinkFollowOperatorSource 期望 ErrInvalidConfig，实际=%v", err)
	}
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(sandbox),
		LocalFS:         unanchoredOnlyLocalFS{},
		ScopedLocalOnly: true,
	}); !errors.Is(err, sftpshell.ErrInvalidConfig) {
		t.Fatalf("ScopedLocalOnly + 非 ScopedLocalFS 期望 ErrInvalidConfig 失败关闭，实际=%v", err)
	}

	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/sandbox":     {{Name: "sub", IsDir: true, Mode: fs.ModeDir | 0o755}},
			"/sandbox/sub": {{Name: "f.bin", Size: 10, Mode: 0o644}},
		},
	}
	script := strings.Join([]string{
		"lcd ..",
		"lcd /etc",
		"lls /etc",
		"lls ..",
		`lcd \\server\share\x`,
		`lcd \rootrel`,
		`lcd C:relpath`,
		"put /etc/passwd",
		"put ../outside.txt",
		"put .",
		"get note.txt /tmp/escape.txt",
		"get note.txt ../escape.txt",
		"lcd sub",
		"lpwd",
		"put ./f.bin",
		"get note.txt .",
		"lcd ..",
		"lpwd",
		"get note.txt sub/",
		"quit",
	}, "\n") + "\n"

	stdout.Reset()
	stderr.Reset()
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(sandbox),
		LocalFS:         localFS,
		ScopedLocalOnly: true,
	})
	if err != nil {
		t.Fatalf("ScopedLocalOnly Run 失败: %v\nstderr=%s", err, stderr.String())
	}
	assertContainsAll(t, stdout.String(), []string{
		"/sandbox/sub",
		"uploaded ./f.bin -> /home/alice/f.bin",
		"downloaded /home/alice/note.txt -> sub/note.txt",
	})
	if sess.lastUpload.Source.Kind() != engine.LocalUploadSourceScoped {
		t.Fatalf("ScopedLocalOnly 上传必须使用 LocalUploadSourceScoped")
	}
	if sess.lastDownload.LocalRoot.String() != "/sandbox" || sess.lastDownload.LocalDest.String() != "sub/note.txt" {
		t.Fatalf("ScopedLocalOnly 下载必须锚定 /sandbox: root=%s dest=%s", sess.lastDownload.LocalRoot, sess.lastDownload.LocalDest)
	}
	assertContainsAll(t, stderr.String(), []string{
		"outside sandbox root",
		"is forbidden in ScopedLocalOnly mode",
		"forbidden UNC, device namespace, or root-relative backslash prefix",
		"forbidden drive-relative path",
		"cannot be sandbox root '.'",
	})
}

func TestShell_StaleInterruptDrainConcurrentFatalAndOversizedLineRecovery(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	staleCh := make(chan struct{}, 2)
	staleCh <- struct{}{}
	staleCh <- struct{}{}
	oversized := strings.Repeat("a", (1<<20)+128)
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     sess,
		Stdin:       strings.NewReader("pwd\n" + oversized + "\npwd\nquit\n"),
		Stdout:      &stdout,
		Stderr:      &stderr,
		InterruptCh: staleCh,
	})
	if err != nil {
		t.Fatalf("滞留中断与超长行恢复期望 nil，实际=%v", err)
	}
	if strings.Count(stdout.String(), "/home/alice") < 2 || !strings.Contains(stderr.String(), "exceeds maximum length") {
		t.Fatalf("滞留中断排空或超长行恢复异常:\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}

	sess2 := newFakeSessionBackend()
	intCh2 := make(chan struct{}, 1)
	sess2.onUpload = func(_ context.Context, _ engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		intCh2 <- struct{}{}
		return engine.SCPUploadResult{}, engine.ErrEngineHalted
	}
	stdout.Reset()
	stderr.Reset()
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     sess2,
		Stdin:       strings.NewReader("put a.bin\npwd\n"),
		Stdout:      &stdout,
		Stderr:      &stderr,
		InterruptCh: intCh2,
	})
	if !errors.Is(err, engine.ErrEngineHalted) {
		t.Fatalf("并发中断下 ErrEngineHalted 不得被掩盖，实际=%v", err)
	}

	sess3 := newFakeSessionBackend()
	intCh3 := make(chan struct{}, 2)
	sess3.onUpload = func(_ context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		intCh3 <- struct{}{}
		if strings.HasSuffix(req.RemoteDest.String(), "unk.bin") {
			return engine.SCPUploadResult{}, engine.ErrOutcomeUnknown
		}
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 1, BytesTransferred: 8}, nil
	}
	stdout.Reset()
	stderr.Reset()
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     sess3,
		Stdin:       strings.NewReader("put a.bin unk.bin\nput b.bin ok.bin\nquit\n"),
		Stdout:      &stdout,
		Stderr:      &stderr,
		InterruptCh: intCh3,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if !strings.Contains(stderr.String(), "CRITICAL OutcomeUnknown") || strings.Contains(stderr.String(), "command canceled") {
		t.Fatalf("并发中断掩盖了 OutcomeUnknown 或成功变更:\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "uploaded b.bin -> /home/alice/ok.bin") {
		t.Fatalf("已成功变更输出缺失: %s", stdout.String())
	}

	sess4 := newFakeSessionBackend()
	filePath, _ := pathalg.ParseAbsRemotePath("/home/alice/note.txt")
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession:      staticOpener(sess4),
		TargetSpec:       "alice@example.com",
		Stdin:            strings.NewReader("pwd\n"),
		Stdout:           &stdout,
		Stderr:           &stderr,
		InitialRemoteDir: algebraic.Some(filePath),
	}); !errors.Is(err, sftpshell.ErrInvalidConfig) {
		t.Fatalf("InitialRemoteDir 指向非目录期望 ErrInvalidConfig，实际=%v", err)
	}
	if sess4.closeCalls.Load() != 1 {
		t.Fatalf("initSession 失败后自建会话必须确定性 Close 1 次，实际=%d", sess4.closeCalls.Load())
	}
}

func assertContainsAll(t *testing.T, haystack string, needles []string) {
	t.Helper()
	for _, want := range needles {
		if !strings.Contains(haystack, want) {
			t.Fatalf("输出缺少 %q\n实际:\n%s", want, haystack)
		}
	}
}
