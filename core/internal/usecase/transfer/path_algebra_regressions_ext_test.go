package transfer_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestNilAndZeroTransferService_FailClosedNoPanic(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	p1 := mustRemotePath(t, "/srv/a.txt")
	p2 := mustRemotePath(t, "/srv/b.txt")

	var zeroSvc transfer.Service
	for _, tc := range []struct {
		name string
		svc  *transfer.Service
	}{
		{"nil_receiver", nil},
		{"zero_value", &zeroSvc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertServiceNotInitialized(t, ctx, tc.svc, p1, p2)
		})
	}
}

func assertServiceNotInitialized(t *testing.T, ctx context.Context, svc *transfer.Service, p1, p2 pathalg.RemotePath) {
	t.Helper()
	if _, err := svc.WriteFile(ctx, transfer.WriteFileRequest{Path: p1, Content: []byte("x")}); !errors.Is(err, transfer.ErrServiceNotInitialized) {
		t.Fatalf("WriteFile = %v, want ErrServiceNotInitialized", err)
	}
	if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{OldPath: p1, NewPath: p2}); !errors.Is(err, transfer.ErrServiceNotInitialized) {
		t.Fatalf("RenameFileWithResult = %v, want ErrServiceNotInitialized", err)
	}
	if _, err := svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{SrcPath: p1, DstPath: p2}); !errors.Is(err, transfer.ErrServiceNotInitialized) {
		t.Fatalf("CopyTree = %v, want ErrServiceNotInitialized", err)
	}
	if _, err := svc.CopyRemoteFile(ctx, transfer.CopyRemoteFileRequest{SrcPath: p1, DstPath: p2}); !errors.Is(err, transfer.ErrServiceNotInitialized) {
		t.Fatalf("CopyRemoteFile = %v, want ErrServiceNotInitialized", err)
	}
	if _, err := svc.RecoverAllTransfers(ctx, transfer.RecoverAllRequest{}); !errors.Is(err, transfer.ErrServiceNotInitialized) {
		t.Fatalf("RecoverAllTransfers = %v, want ErrServiceNotInitialized", err)
	}
	if _, err := svc.RecoverAllTransfersAuthorized(ctx, transfer.RecoverAllAuthorizedRequest{}); !errors.Is(err, transfer.ErrServiceNotInitialized) {
		t.Fatalf("RecoverAllTransfersAuthorized = %v, want ErrServiceNotInitialized", err)
	}
}

func TestRemoteRename_RootRejectedAndWinCaseOnlyRename(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertPOSIXRootAndDistinctCaseRename(t, ctx)
	assertWinSFTPRenameRelationsAndCaseOnly(t, ctx)
	assertWritePrecheckNonNotFoundFailClosed(t, ctx)
}

func assertPOSIXRootAndDistinctCaseRename(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	mustWriteRemote(t, rig.remoteFS, "/srv/Foo.txt", []byte("upper"))
	mustWriteRemote(t, rig.remoteFS, "/srv/foo.txt", []byte("lower"))

	root := mustRemotePath(t, "/")
	other := mustRemotePath(t, "/srv/x")
	for _, pol := range []transfer.OverwritePolicy{transfer.OverwriteAsk, transfer.OverwriteNoClobber, transfer.OverwriteForce} {
		for _, pair := range [][2]pathalg.RemotePath{{root, root}, {root, other}, {other, root}} {
			if _, err := rig.svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
				CallBase: rig.callBase(nil), OldPath: pair[0], NewPath: pair[1], OverwritePolicy: pol,
			}); !errors.Is(err, ports.ErrPermissionDenied) {
				t.Fatalf("POSIX 根目录重命名 (%s -> %s, pol=%s) = %v, want ErrPermissionDenied", pair[0], pair[1], pol, err)
			}
		}
	}

	if _, err := rig.svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/srv/Foo.txt"), NewPath: mustRemotePath(t, "/srv/foo.txt"), NoClobber: true,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("POSIX Foo.txt -> foo.txt NoClobber = %v, want ErrAlreadyExists", err)
	}
}

func assertWinSFTPRenameRelationsAndCaseOnly(t *testing.T, ctx context.Context) {
	t.Helper()
	winFS := newCaseInsensitiveWinRemoteFS("/C:/Users/alice")
	winFS.seedDir("/C:/Dir")
	winFS.seedDir("/C:/Dir/Sub")
	winFS.seedFile("/C:/Dir/Foo.txt", []byte("hello"))
	winFS.seedFile("/C:/Dir/Bar.txt", []byte("other"))

	svc, callBase, cleanup := newCustomRemoteFSRig(t, winFS)
	defer cleanup()

	assertWinSFTPRootAndSameEntryRename(t, ctx, svc, callBase, winFS)
	assertWinSFTPCaseOnlyAndConflictRename(t, ctx, svc, callBase, winFS)
}

func assertWinSFTPRootAndSameEntryRename(t *testing.T, ctx context.Context, svc *transfer.Service, callBase transfer.CallBase, winFS *caseInsensitiveWinRemoteFS) {
	t.Helper()
	for _, pol := range []transfer.OverwritePolicy{transfer.OverwriteAsk, transfer.OverwriteNoClobber, transfer.OverwriteForce} {
		for _, pair := range [][2]string{{"/C:/", "/C:/"}, {"C:/", "C:/"}, {"/C:/Dir/Foo.txt", "/C:/"}} {
			if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
				CallBase: callBase, OldPath: mustRemotePath(t, pair[0]), NewPath: mustRemotePath(t, pair[1]), OverwritePolicy: pol,
			}); !errors.Is(err, ports.ErrPermissionDenied) {
				t.Fatalf("WinSFTP 盘符根重命名 (%s -> %s, pol=%s) = %v, want ErrPermissionDenied", pair[0], pair[1], pol, err)
			}
		}
	}
	promptCalls := 0
	promptFn := func(context.Context, string, bool) (transfer.OverwriteDecision, error) {
		promptCalls++
		return transfer.OverwriteDecisionAbort, nil
	}
	resSame, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: callBase, OldPath: mustRemotePath(t, "/C:/Dir/Foo.txt"), NewPath: mustRemotePath(t, "/C:/dir/Foo.txt"),
		OverwritePolicy: transfer.OverwriteAsk, OverwritePrompt: promptFn,
	})
	requireNoErr(t, err, "WinSFTP 精确同叶重命名应无副作用成功")
	if resSame.Skipped || promptCalls != 0 || winFS.renameCount() != 0 {
		t.Fatalf("WinSFTP 精确同叶重命名异常: res=%+v prompts=%d renames=%d", resSame, promptCalls, winFS.renameCount())
	}
}

func assertWinSFTPCaseOnlyAndConflictRename(t *testing.T, ctx context.Context, svc *transfer.Service, callBase transfer.CallBase, winFS *caseInsensitiveWinRemoteFS) {
	t.Helper()
	promptCalls := 0
	promptFn := func(context.Context, string, bool) (transfer.OverwriteDecision, error) {
		promptCalls++
		return transfer.OverwriteDecisionAbort, nil
	}
	resCaseNC, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: callBase, OldPath: mustRemotePath(t, "/C:/Dir/Foo.txt"), NewPath: mustRemotePath(t, "/C:/Dir/foo.txt"),
		NoClobber: true,
	})
	requireNoErr(t, err, "WinSFTP NoClobber 仅大小写改名必须放行")
	if resCaseNC.Skipped || !winFS.hasExactPath("/C:/Dir/foo.txt") || winFS.lastRenameNoClobber() {
		t.Fatalf("WinSFTP NoClobber 仅大小写改名未落地: res=%+v exact=%v lastNC=%v", resCaseNC, winFS.hasExactPath("/C:/Dir/foo.txt"), winFS.lastRenameNoClobber())
	}
	resCaseAsk, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: callBase, OldPath: mustRemotePath(t, "/C:/Dir/foo.txt"), NewPath: mustRemotePath(t, "/C:/dir/FOO.txt"),
		OverwritePolicy: transfer.OverwriteAsk, OverwritePrompt: promptFn,
	})
	requireNoErr(t, err, "WinSFTP Ask 仅大小写改名必须零弹窗放行")
	if resCaseAsk.Skipped || promptCalls != 0 || !winFS.hasExactPath("/C:/dir/FOO.txt") {
		t.Fatalf("WinSFTP Ask 仅大小写改名异常: res=%+v prompts=%d", resCaseAsk, promptCalls)
	}
	resCaseMCP, err := svc.WithoutOperatorReadFS().RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: callBase, OldPath: mustRemotePath(t, "/C:/dir/FOO.txt"), NewPath: mustRemotePath(t, "/C:/Dir/Foo.txt"),
	})
	requireNoErr(t, err, "WinSFTP MCP 沙箱默认策略下仅大小写改名必须放行")
	if resCaseMCP.Skipped || !winFS.hasExactPath("/C:/Dir/Foo.txt") {
		t.Fatalf("WinSFTP MCP 沙箱仅大小写改名未落地: res=%+v", resCaseMCP)
	}
	resDirCase, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: callBase, OldPath: mustRemotePath(t, "/C:/Dir/Sub"), NewPath: mustRemotePath(t, "/C:/Dir/sub"),
		NoClobber: true,
	})
	requireNoErr(t, err, "WinSFTP 目录仅大小写改名必须成功")
	if resDirCase.Skipped || !winFS.hasExactPath("/C:/Dir/sub") {
		t.Fatalf("WinSFTP 目录仅大小写改名未落地: res=%+v", resDirCase)
	}
	if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: callBase, OldPath: mustRemotePath(t, "/C:/Dir"), NewPath: mustRemotePath(t, "/C:/dir/sub/nested"),
		OverwritePolicy: transfer.OverwriteAsk, OverwritePrompt: promptFn,
	}); !errors.Is(err, ports.ErrInvalidArgument) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSubtreeOverlap) || promptCalls != 0 {
		t.Fatalf("WinSFTP 子树重叠期望 ErrInvalidArgument+SubtreeOverlap 且 0 提示: err=%v prompts=%d", err, promptCalls)
	}
	if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: callBase, OldPath: mustRemotePath(t, "/C:/Dir/Foo.txt"), NewPath: mustRemotePath(t, "/C:/Dir/bar.txt"),
		NoClobber: true,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("WinSFTP 覆盖独立文件 NoClobber 期望 ErrAlreadyExists，实际=%v", err)
	}
}

func TestCopyRemoteFile_WinSFTPCaseFoldedSelfCopyBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	winFS := newCaseInsensitiveWinRemoteFS("/C:/Users/alice")
	winFS.seedDir("/C:/Dir")
	winFS.seedFile("/C:/Dir/Foo.txt", []byte("data"))

	svc, callBase, cleanup := newCustomRemoteFSRig(t, winFS)
	defer cleanup()

	if _, err := svc.CopyRemoteFile(ctx, transfer.CopyRemoteFileRequest{
		CallBase: callBase, SrcPath: mustRemotePath(t, "/C:/Dir/Foo.txt"), DstPath: mustRemotePath(t, "/C:/dir/foo.txt"),
		OverwritePolicy: transfer.OverwriteForce,
	}); !errors.Is(err, transfer.ErrInvalidRequest) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSelfCopyForbidden) {
		t.Fatalf("WinSFTP 大小写变体自拷贝期望 ErrInvalidRequest+SelfCopyForbidden，实际=%v", err)
	}
}

func assertWritePrecheckNonNotFoundFailClosed(t *testing.T, ctx context.Context) {
	t.Helper()
	winFS := newCaseInsensitiveWinRemoteFS("/srv")
	winFS.lstatErr = ports.ErrPermissionDenied
	svc, callBase, cleanup := newCustomRemoteFSRig(t, winFS)
	defer cleanup()

	promptCalls := 0
	if _, err := svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: callBase, Path: mustRemotePath(t, "/srv/secret.txt"), Content: []byte("x"),
		OverwritePolicy: transfer.OverwriteAsk,
		OverwritePrompt: func(context.Context, string, bool) (transfer.OverwriteDecision, error) {
			promptCalls++
			return transfer.OverwriteDecisionOverwrite, nil
		},
	}); !errors.Is(err, ports.ErrPermissionDenied) || promptCalls != 0 {
		t.Fatalf("WriteFile 写前 Lstat 非 NotFound 必须 Fail-Closed 透传且 0 提示: err=%v prompts=%d", err, promptCalls)
	}
}

type winEntry struct {
	exactPath string
	isDir     bool
	data      []byte
}

type caseInsensitiveWinRemoteFS struct {
	mu            sync.Mutex
	cwd           string
	entries       map[string]*winEntry
	renames       int
	lastNoClobber bool
	lstatErr      error
	fixedTime     time.Time
}

func newCaseInsensitiveWinRemoteFS(cwd string) *caseInsensitiveWinRemoteFS {
	f := &caseInsensitiveWinRemoteFS{
		cwd:       cwd,
		entries:   make(map[string]*winEntry),
		fixedTime: time.Unix(1700000000, 0).UTC(),
	}
	f.seedDir(cwd)
	return f
}

func (f *caseInsensitiveWinRemoteFS) normKey(p pathalg.RemotePath) string {
	if w, ok := p.AsSFTPWindowsAbs(); ok {
		return strings.ToLower(w.String())
	}
	return strings.ToLower(p.String())
}

func (f *caseInsensitiveWinRemoteFS) seedDir(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[strings.ToLower(p)] = &winEntry{exactPath: p, isDir: true}
}

func (f *caseInsensitiveWinRemoteFS) seedFile(p string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[strings.ToLower(p)] = &winEntry{exactPath: p, data: append([]byte(nil), data...)}
}

func (f *caseInsensitiveWinRemoteFS) hasExactPath(p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	ent, ok := f.entries[strings.ToLower(p)]
	return ok && ent.exactPath == p
}

func (f *caseInsensitiveWinRemoteFS) renameCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.renames
}

func (f *caseInsensitiveWinRemoteFS) lastRenameNoClobber() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastNoClobber
}

func (f *caseInsensitiveWinRemoteFS) toStat(p pathalg.RemotePath, ent *winEntry) (ports.RemoteFileStat, error) {
	ft := ports.RemoteFileRegular
	mode := fs.FileMode(0o644)
	if ent.isDir {
		ft = ports.RemoteFileDir
		mode = fs.ModeDir | 0o755
	}
	anc, err := ports.NewRemoteFileAnchor(ft, false, 0, 0)
	if err != nil {
		var zeroStat ports.RemoteFileStat
		return zeroStat, err
	}
	return ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: p, Size: int64(len(ent.data)), Mode: mode, ModTime: f.fixedTime, Anchor: anc,
	})
}

func (f *caseInsensitiveWinRemoteFS) RealPath(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.String() == "." {
		return pathalg.ParseAbsRemotePath(f.cwd)
	}
	if ent, ok := f.entries[f.normKey(p)]; ok {
		return pathalg.ParseAbsRemotePath(ent.exactPath)
	}
	if w, ok := p.AsSFTPWindowsAbs(); ok {
		return w, nil
	}
	return p, nil
}

func (f *caseInsensitiveWinRemoteFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return f.Lstat(ctx, p)
}

func (f *caseInsensitiveWinRemoteFS) Lstat(_ context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var zeroStat ports.RemoteFileStat
	if f.lstatErr != nil {
		return zeroStat, f.lstatErr
	}
	ent, ok := f.entries[f.normKey(p)]
	if !ok {
		return zeroStat, ports.ErrNotFound
	}
	return f.toStat(p, ent)
}

func (f *caseInsensitiveWinRemoteFS) ReadLink(context.Context, pathalg.RemotePath) (string, error) {
	return "", ports.ErrUnsupported
}

func (f *caseInsensitiveWinRemoteFS) ReadDir(context.Context, pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	return nil, nil
}

func (f *caseInsensitiveWinRemoteFS) WithReadFile(_ context.Context, p pathalg.RemotePath, _ ports.ReadLimits, fn func(io.Reader, int64) error) error {
	f.mu.Lock()
	ent, ok := f.entries[f.normKey(p)]
	f.mu.Unlock()
	if !ok {
		return ports.ErrNotFound
	}
	return fn(strings.NewReader(string(ent.data)), int64(len(ent.data)))
}

func (f *caseInsensitiveWinRemoteFS) ReadChunk(context.Context, pathalg.RemotePath, int64, io.Writer, int64) (int64, error) {
	return 0, ports.ErrUnsupported
}

func (f *caseInsensitiveWinRemoteFS) WriteFileAtomic(context.Context, pathalg.RemotePath, ports.RemoteWriteSpec, io.Reader) (ports.RemoteFileStat, error) {
	var zeroStat ports.RemoteFileStat
	return zeroStat, ports.ErrUnsupported
}

func (f *caseInsensitiveWinRemoteFS) WriteChunk(context.Context, pathalg.RemotePath, int64, io.Reader, int64) error {
	return ports.ErrUnsupported
}

func (f *caseInsensitiveWinRemoteFS) RenameAtomic(_ context.Context, oldPath, newPath pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renames++
	f.lastNoClobber = spec.NoClobber()
	oldKey := f.normKey(oldPath)
	newKey := f.normKey(newPath)
	ent, ok := f.entries[oldKey]
	if !ok {
		return ports.ErrNotFound
	}
	if spec.NoClobber() {
		if _, exists := f.entries[newKey]; exists {
			return ports.ErrAlreadyExists
		}
	}
	newExact := newPath.String()
	if w, okW := newPath.AsSFTPWindowsAbs(); okW {
		newExact = w.String()
	}
	delete(f.entries, oldKey)
	ent.exactPath = newExact
	f.entries[newKey] = ent
	return nil
}

func (f *caseInsensitiveWinRemoteFS) Chmod(context.Context, pathalg.RemotePath, fs.FileMode) error {
	return nil
}
func (f *caseInsensitiveWinRemoteFS) Chtimes(context.Context, pathalg.RemotePath, time.Time, time.Time) error {
	return nil
}
func (f *caseInsensitiveWinRemoteFS) MkdirAll(context.Context, pathalg.RemotePath, fs.FileMode) error {
	return nil
}
func (f *caseInsensitiveWinRemoteFS) Remove(context.Context, pathalg.RemotePath) error    { return nil }
func (f *caseInsensitiveWinRemoteFS) RemoveDir(context.Context, pathalg.RemotePath) error { return nil }
func (f *caseInsensitiveWinRemoteFS) StatVFS(context.Context, pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	var zeroVFS ports.RemoteStatVFS
	return zeroVFS, ports.ErrUnsupported
}
func (f *caseInsensitiveWinRemoteFS) Close() error { return nil }

type staticRemoteFSDialer struct {
	rfs ports.RemoteFSPort
}

func (d *staticRemoteFSDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	return &staticRemoteFSConn{rfs: d.rfs, dig: dig, ep: hop.Endpoint()}, nil
}

type staticRemoteFSConn struct {
	rfs ports.RemoteFSPort
	dig plan.HopDigest
	ep  netaddr.Endpoint
}

func (c *staticRemoteFSConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *staticRemoteFSConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *staticRemoteFSConn) IsAlive() bool                       { return true }
func (c *staticRemoteFSConn) SendKeepalive(context.Context) error { return nil }
func (c *staticRemoteFSConn) Close() error                        { return nil }
func (c *staticRemoteFSConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return nil, ports.ErrUnsupported
}
func (c *staticRemoteFSConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *staticRemoteFSConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *staticRemoteFSConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *staticRemoteFSConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *staticRemoteFSConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *staticRemoteFSConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return c.rfs, nil
}

func newCustomRemoteFSRig(t *testing.T, rfs ports.RemoteFSPort) (*transfer.Service, transfer.CallBase, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261206)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 16})
	requireNoErr(t, err, "NewSystemBus")
	cluster := sim.NewSimAuditCluster()
	auditSink, err := cluster.NewSinkFromEntropy(rng)
	requireNoErr(t, err, "NewSinkFromEntropy")
	pol, err := gate.NewGuardrailPolicyFromPatterns(security.RiskDangerous, nil)
	requireNoErr(t, err, "NewGuardrailPolicyFromPatterns")
	pl, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: &staticRemoteFSDialer{rfs: rfs}, Clock: clk, Entropy: rng, Bus: bus})
	requireNoErr(t, err, "NewPool")
	gt, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, Clock: clk, Entropy: rng, AuditSink: auditSink, SystemBus: bus,
		OnHalt: func(info gate.HaltInfo) { pl.GateHalted(info.Cause()) },
	})
	requireNoErr(t, err, "NewGate")
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: gt, Pool: pl, Clock: clk, Entropy: rng, SystemBus: bus,
	})
	requireNoErr(t, err, "NewService")
	sealed := mustTestPlanForNode(t, "win-node", "10.0.0.9")
	return svc, transfer.CallBase{Plan: sealed, NodeID: "win-node"}, func() {
		_ = pl.Close()
		_ = auditSink.Close()
		bus.Close()
	}
}
