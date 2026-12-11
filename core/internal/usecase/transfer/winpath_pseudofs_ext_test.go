package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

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

var (
	_ ports.DialerPort    = (*pseudoFSDialer)(nil)
	_ ports.TransportConn = (*pseudoFSConn)(nil)
	_ ports.RemoteFSPort  = (*pseudoFileRemoteFS)(nil)
)

func TestFinding1_POSIXDriveLikeSymlinkBlockedEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskDangerous,
	})
	defer rig.close()

	mustWriteRemote(t, rig.remoteFS, "/etc/shadow", []byte("root:hash"))
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/home/alice"), 0o755), "MkdirAll /home/alice")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/home/alice/x:"), "/etc"), "PutSymlink x: -> /etc")
	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
		if p.String() == "." {
			return mustRemotePath(t, "/home/alice"), true, nil
		}
		var z pathalg.RemotePath
		return z, false, nil
	}
	rig.dialer.mu.Unlock()

	target := mustRemotePath(t, "x:/shadow")
	if _, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: rig.callBase(nil), Path: target}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("POSIX ReadFile(x:/shadow -> /etc/shadow) = %v, want ErrApprovalRequired", err)
	}
	if _, err := rig.svc.WriteFile(ctx, transfer.WriteFileRequest{CallBase: rig.callBase(nil), Path: target, Content: []byte("pwn")}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("POSIX WriteFile(x:/shadow -> /etc/shadow) = %v, want ErrApprovalRequired", err)
	}
	if err := rig.svc.Remove(ctx, transfer.RemoveRequest{CallBase: rig.callBase(nil), Path: target}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("POSIX Remove(x:/shadow -> /etc/shadow) = %v, want ErrApprovalRequired", err)
	}
	if _, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "x:"), TreeDepth: 1}); !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("POSIX StatTree(x: -> /etc) = %v, want ErrApprovalRequired", err)
	}
	if string(mustReadRemote(t, rig.remoteFS, "/etc/shadow")) != "root:hash" {
		t.Fatal("/etc/shadow 不得被篡改")
	}
}

func hookWinCWD(t *testing.T, rig *transferTestRig) {
	t.Helper()
	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
		if p.String() == "." {
			return mustRemotePath(t, "/C:/Users/wentf"), true, nil
		}
		if p.String() == "/C:/users/wentf/Desktop" {
			return mustRemotePath(t, "/C:/Users/wentf/Desktop"), true, nil
		}
		var zeroPath pathalg.RemotePath
		return zeroPath, false, nil
	}
	rig.dialer.mu.Unlock()
}

func TestWindowsDrivePath_StatTreeAndUploadCanonicalizeWithoutFalseEscalation(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
	})
	defer rig.close()
	ctx := context.Background()

	mustWriteRemote(t, rig.remoteFS, "/C:/Users/wentf/Desktop/readme.txt", []byte("hello-win"))
	mustWriteRemote(t, rig.remoteFS, "/C:/Users/wentf/Desktop/sub/inner.log", []byte("nested"))
	mustWriteRemote(t, rig.remoteFS, "/c:/users/wentf/Desktop/readme.txt", []byte("hello-win"))
	mustWriteRemote(t, rig.remoteFS, "/c:/users/wentf/Desktop/sub/inner.log", []byte("nested"))
	hookWinCWD(t, rig)

	res, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{
		CallBase:  rig.callBase(nil),
		Path:      mustRemotePath(t, "C:/Users/wentf/Desktop"),
		TreeDepth: 1,
	})
	requireNoErr(t, err, "Windows C:/Users/wentf/Desktop StatTree(tree_depth=1) 应放行")
	if !res.Root.IsDir() || len(res.Entries) != 2 {
		t.Fatalf("StatTree 结果异常: isDir=%v entries=%d", res.Root.IsDir(), len(res.Entries))
	}

	resLower, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{
		CallBase:  rig.callBase(nil),
		Path:      mustRemotePath(t, "c:/users/wentf/Desktop"),
		TreeDepth: 1,
	})
	requireNoErr(t, err, "Windows c:/users/wentf/Desktop StatTree(tree_depth=1) 应放行")
	if len(resLower.Entries) != 2 {
		t.Fatalf("小写盘符 StatTree 条目数异常: %d", len(resLower.Entries))
	}

	upRig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskDangerous,
	})
	defer upRig.close()
	hookWinCWD(t, upRig)
	requireNoErr(t, upRig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/C:/Users/wentf/out"), 0o755), "MkdirAll win out")
	requireNoErr(t, upRig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/c:/Users/wentf/out"), 0o755), "MkdirAll win out lower")
	localFile := mustLocalSource(t, "/work/src/note.txt")
	requireNoErr(t, upRig.opReadFS.PutFile(localFile, []byte("win-upload")), "PutFile")
	src, err := transfer.NewOperatorUploadSource(localFile, pathalg.SymlinkReject)
	requireNoErr(t, err, "NewOperatorUploadSource")
	upRes, err := upRig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase:   upRig.callBase(nil),
		Source:     src,
		RemoteDest: mustRemotePath(t, "c:/Users/wentf/out/note.txt"),
	})
	requireNoErr(t, err, "Windows 小写盘符路径 SCPUpload 不应触发 VerifyPathAuthorized 误拒")
	if upRes.BytesTransferred != 10 || string(mustReadRemote(t, upRig.remoteFS, "/c:/Users/wentf/out/note.txt")) != "win-upload" {
		t.Fatalf("Windows 上传结果异常: %+v", upRes)
	}
}

func TestWindowsDrivePath_ProtectedAndSymlinkRedirectsStillBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
		omitScopedFS:   true,
	})
	defer rig.close()
	hookWinCWD(t, rig)

	mustWriteRemote(t, rig.remoteFS, "/C:/Windows/System32/cmd.exe", []byte("mz"))
	mustWriteRemote(t, rig.remoteFS, "/C:/OtherDir/item.txt", []byte("other"))
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/C:/Users/wentf"), 0o755), "MkdirAll user dir")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/C:/Users/wentf/link"), "/C:/Windows/System32"), "PutSymlink Windows")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/C:/Users/wentf/other-link"), "/C:/OtherDir"), "PutSymlink OtherDir")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/C:/Users/wentf/bs-link"), `C:\Windows\System32\evil.conf`), "PutSymlink backslash")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/C:/Users/wentf/nt-dev"), `\??\C:\Windows\win.ini`), "PutSymlink NT device")

	_, err := rig.svc.StatTree(ctx, transfer.StatTreeRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "C:/Windows/System32"), TreeDepth: 1})
	requireErrIs(t, err, gate.ErrApprovalRequired, "C:/Windows/System32 必须命中受保护路径规则")

	_, err = rig.svc.StatTree(ctx, transfer.StatTreeRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "C:/Users/wentf/link"), TreeDepth: 1})
	requireErrIs(t, err, gate.ErrApprovalRequired, "C:/Users/wentf/link -> /C:/Windows/System32 必须触发 ScopeEscalation")
	denyAppr := newTransferApprover(ports.ApprovalDecisionDenied)
	cbDeny := rig.callBase(nil)
	cbDeny.Approver = denyAppr
	_, err = rig.svc.StatTree(ctx, transfer.StatTreeRequest{CallBase: cbDeny, Path: mustRemotePath(t, "C:/Users/wentf/link"), TreeDepth: 1})
	requireErrIs(t, err, gate.ErrApprovalRejected, "C:/Users/wentf/link -> /C:/Windows/System32 审批请求必须送达 Approver")
	if !slices.Contains(denyAppr.LastRequest().Envelope().Binding().RecursivePaths(), "/C:/Windows/System32") {
		t.Fatalf("审批绑定必须包含重定向真实路径 /C:/Windows/System32，got=%v", denyAppr.LastRequest().Envelope().Binding().RecursivePaths())
	}

	_, err = rig.svc.StatTree(ctx, transfer.StatTreeRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "C:/Users/wentf/other-link"), TreeDepth: 1})
	requireErrIs(t, err, gate.ErrApprovalRequired, "C:/Users/wentf/other-link -> /C:/OtherDir 必须触发递归作用域升级")

	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "C:/Users/wentf/bs-link"), Content: []byte("pwn")})
	requireErrIs(t, err, gate.ErrApprovalRequired, "NTFS 反斜杠悬空软链指向 C:\\Windows\\** 必须被 Round-2 拦截")

	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "C:/Users/wentf/nt-dev"), Content: []byte("pwn")})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "NT 设备前缀软链 \\??\\C:\\Windows 必须失败关闭")
	if _, lErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/C:/Windows/System32/evil.conf")); !errors.Is(lErr, ports.ErrNotFound) {
		t.Fatalf("受保护路径下悬空目标不得被创建, lstat=%v", lErr)
	}

	for _, raw := range []string{
		`\Windows\System32\cmd.exe`,
		`C:\Users\wentf\link\cmd.exe`,
		`C:..\..\Windows\System32\cmd.exe`,
		`/??/C:/Windows/System32/cmd.exe`,
		`C:/Users/wentf/a:ads`,
	} {
		_, rErr := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, raw)})
		requireErrIs(t, rErr, ports.ErrInvalidArgument, "Windows 受禁调用方路径必须失败关闭: "+raw)
	}
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/Windows/System32/evil2.conf"), Content: []byte("pwn"),
	})
	requireErrIs(t, err, gate.ErrApprovalRequired, "Windows 无盘符前导 '/' 指向 /Windows/System32 必须锚定当前盘符根并拦截")
}

func TestVirtualPseudoFS_ProcAndSysReadAllowedPatchAndRaceRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	procPath := mustRemotePath(t, "/proc/version")
	procData := []byte("Linux version 6.8.0-xops (gcc 13.2.0)\n")
	sysPath := mustRemotePath(t, "/sys/devices/system/cpu/online")
	sysData := []byte("0-15\n")
	emptyPath := mustRemotePath(t, "/tmp/empty.txt")
	racePath := mustRemotePath(t, "/tmp/race0.txt")

	svc, pDialer, cleanup := newPseudoFSService(t, procPath, procData, sysPath, sysData, emptyPath, racePath)
	defer cleanup()
	base := transfer.CallBase{Plan: mustTestPlan(t, "198.51.100.77"), NodeID: "node-transfer-1"}

	rProc, err := svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: base, Path: procPath})
	requireNoErr(t, err, "ReadFile(/proc/version)")
	if !bytes.Equal(rProc.Content, procData) || !rProc.Digest.Equal(security.DigestBytes(procData)) || rProc.Stat.Size() != 0 {
		t.Fatalf("ReadFile(/proc/version) 异常: size=%d content=%q", rProc.Stat.Size(), rProc.Content)
	}

	rSys, err := svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: base, Path: sysPath, MaxBytes: 1024})
	requireNoErr(t, err, "ReadFile(/sys/..., MaxBytes=1024)")
	if !bytes.Equal(rSys.Content, sysData) || !rSys.Digest.Equal(security.DigestBytes(sysData)) || rSys.Stat.Size() != 4096 {
		t.Fatalf("ReadFile(/sys/...) 异常: size=%d content=%q", rSys.Stat.Size(), rSys.Content)
	}

	editProc, err := transfer.NewTextEdit("6.8.0", "9.9.9", false)
	requireNoErr(t, err, "NewTextEdit proc")
	_, err = svc.PatchFile(ctx, transfer.PatchFileRequest{CallBase: base, Path: procPath, Edits: []transfer.TextEdit{editProc}})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "PatchFile 必须拒绝 /proc/version")

	editSys, err := transfer.NewTextEdit("0-15", "0-1", false)
	requireNoErr(t, err, "NewTextEdit sys")
	_, err = svc.PatchFile(ctx, transfer.PatchFileRequest{CallBase: base, Path: sysPath, Edits: []transfer.TextEdit{editSys}})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "PatchFile 必须拒绝 /sys/...")
	if pDialer.writeAtomicCalls.Load() != 0 {
		t.Fatalf("PatchFile 拒绝虚拟伪文件后不得调用 WriteFileAtomic，实际=%d", pDialer.writeAtomicCalls.Load())
	}

	_, err = svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: base, Path: emptyPath})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "空常规文件并发覆写必须返回 ErrRemoteAnchorMismatch")

	_, err = svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: base, Path: racePath})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "0->5->0 常规文件竞态（无 dev/ino）必须返回 ErrRemoteAnchorMismatch")
}

func newPseudoFSService(
	t *testing.T,
	procPath pathalg.RemotePath,
	procData []byte,
	sysPath pathalg.RemotePath,
	sysData []byte,
	emptyPath, racePath pathalg.RemotePath,
) (*transfer.Service, *pseudoFSDialer, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261204)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 32})
	requireNoErr(t, err, "NewSystemBus")
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng)
	requireNoErr(t, err, "NewSinkFromEntropy")

	rfs := sim.NewSimRemoteFS(clk)
	mustWriteRemote(t, rfs, emptyPath.String(), nil)
	dialer := &pseudoFSDialer{
		inner: rfs, clock: clk, procPath: procPath, procData: procData,
		sysPath: sysPath, sysData: sysData, emptyPath: emptyPath, racePath: racePath,
	}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng, Bus: bus})
	requireNoErr(t, err, "NewPool")
	pol, err := gate.NewGuardrailPolicyFromPatterns(security.RiskDangerous, gate.StrictDefaultProtectedPatterns())
	requireNoErr(t, err, "NewGuardrailPolicyFromPatterns")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng, SystemBus: bus,
		OnHalt: func(info gate.HaltInfo) { p.GateHalted(info.Cause()) },
	})
	requireNoErr(t, err, "NewGate")
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng, SystemBus: bus,
	})
	requireNoErr(t, err, "NewService")
	return svc, dialer, func() {
		_ = p.Close()
		_ = sink.Close()
		bus.Close()
	}
}

type pseudoFSDialer struct {
	inner            *sim.SimRemoteFS
	clock            *sim.SimClock
	procPath         pathalg.RemotePath
	procData         []byte
	sysPath          pathalg.RemotePath
	sysData          []byte
	emptyPath        pathalg.RemotePath
	racePath         pathalg.RemotePath
	statSeq          atomic.Int64
	writeAtomicCalls atomic.Int64
}

func (d *pseudoFSDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	return &pseudoFSConn{dialer: d, dig: dig, ep: hop.Endpoint()}, nil
}

type pseudoFSConn struct {
	dialer *pseudoFSDialer
	dig    plan.HopDigest
	ep     netaddr.Endpoint
}

func (c *pseudoFSConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *pseudoFSConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *pseudoFSConn) IsAlive() bool                       { return true }
func (c *pseudoFSConn) SendKeepalive(context.Context) error { return nil }
func (c *pseudoFSConn) Close() error                        { return nil }
func (c *pseudoFSConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return nil, ports.ErrUnsupported
}
func (c *pseudoFSConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *pseudoFSConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *pseudoFSConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *pseudoFSConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *pseudoFSConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *pseudoFSConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return &pseudoFileRemoteFS{d: c.dialer}, nil
}

type pseudoFileRemoteFS struct{ d *pseudoFSDialer }

func (f *pseudoFileRemoteFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if p.Equal(f.d.procPath) || p.Equal(f.d.sysPath) || p.Equal(f.d.racePath) {
		return p, nil
	}
	return f.d.inner.RealPath(ctx, p)
}
func (f *pseudoFileRemoteFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if p.Equal(f.d.procPath) || p.Equal(f.d.sysPath) || p.Equal(f.d.racePath) {
		return f.virtualOrRaceStat(p)
	}
	return f.d.inner.Stat(ctx, p)
}
func (f *pseudoFileRemoteFS) virtualOrRaceStat(p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	seq := f.d.statSeq.Add(1)
	hasDev, dev, ino, size := true, uint64(4), uint64(4026532056), int64(0)
	if p.Equal(f.d.sysPath) {
		ino, size = 4026532057, 4096
	} else if p.Equal(f.d.racePath) {
		hasDev, dev, ino, size = false, 0, 0, 0
	}
	anc, err := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, hasDev, dev, ino)
	if err != nil {
		var zeroStat ports.RemoteFileStat
		return zeroStat, err
	}
	return ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: p, Size: size, Mode: 0o444,
		ModTime: f.d.clock.Now().UTC().Add(time.Duration(seq) * time.Second),
		Anchor:  anc,
	})
}
func (f *pseudoFileRemoteFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if p.Equal(f.d.procPath) || p.Equal(f.d.sysPath) || p.Equal(f.d.racePath) {
		return f.Stat(ctx, p)
	}
	return f.d.inner.Lstat(ctx, p)
}
func (f *pseudoFileRemoteFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	return f.d.inner.ReadLink(ctx, p)
}
func (f *pseudoFileRemoteFS) ReadDir(ctx context.Context, dir pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	return f.d.inner.ReadDir(ctx, dir)
}

//xops:syncclosure
//xops:borrowed
func (f *pseudoFileRemoteFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, limits ports.ReadLimits, fn func(r io.Reader, size int64) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if p.Equal(f.d.procPath) {
		return fn(bytes.NewReader(f.d.procData), 0)
	}
	if p.Equal(f.d.sysPath) {
		return fn(bytes.NewReader(f.d.sysData), 4096)
	}
	if p.Equal(f.d.racePath) {
		return fn(bytes.NewReader([]byte("hello")), 5)
	}
	var copied []byte
	var fSize int64
	if err := f.d.inner.WithReadFile(ctx, p, limits, func(r io.Reader, size int64) error {
		fSize = size
		var rErr error
		copied, rErr = io.ReadAll(r)
		return rErr
	}); err != nil {
		return err
	}
	if err := fn(bytes.NewReader(copied), fSize); err != nil {
		return err
	}
	if p.Equal(f.d.emptyPath) {
		return f.d.inner.WriteChunk(ctx, p, 0, bytes.NewReader([]byte("overwrite")), 9)
	}
	return nil
}
func (f *pseudoFileRemoteFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, offset int64, dst io.Writer, length int64) (int64, error) {
	return f.d.inner.ReadChunk(ctx, p, offset, dst, length)
}
func (f *pseudoFileRemoteFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, r io.Reader) (ports.RemoteFileStat, error) {
	f.d.writeAtomicCalls.Add(1)
	return f.d.inner.WriteFileAtomic(ctx, p, spec, r)
}
func (f *pseudoFileRemoteFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, offset int64, r io.Reader, length int64) error {
	return f.d.inner.WriteChunk(ctx, p, offset, r, length)
}
func (f *pseudoFileRemoteFS) RenameAtomic(ctx context.Context, oldPath, newPath pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	return f.d.inner.RenameAtomic(ctx, oldPath, newPath, spec)
}
func (f *pseudoFileRemoteFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	return f.d.inner.Chmod(ctx, p, perm)
}
func (f *pseudoFileRemoteFS) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	return f.d.inner.Chtimes(ctx, p, atime, mtime)
}
func (f *pseudoFileRemoteFS) MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error {
	return f.d.inner.MkdirAll(ctx, dir, perm)
}
func (f *pseudoFileRemoteFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	return f.d.inner.Remove(ctx, p)
}
func (f *pseudoFileRemoteFS) StatVFS(ctx context.Context, p pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	return f.d.inner.StatVFS(ctx, p)
}
func (f *pseudoFileRemoteFS) RemoveDir(ctx context.Context, dir pathalg.RemotePath) error {
	return f.d.inner.RemoveDir(ctx, dir)
}
func (f *pseudoFileRemoteFS) Close() error { return nil }
