package remotecanon_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

var _ ports.RemoteFSPort = (*stubRemoteFS)(nil)

type stubRemoteFS struct {
	realPathFn func(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error)
	statFn     func(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error)
	lstatFn    func(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error)
	readLinkFn func(ctx context.Context, p pathalg.RemotePath) (string, error)
	readDataFn func(ctx context.Context, p pathalg.RemotePath) ([]byte, int64, error)
}

func (s *stubRemoteFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if s.realPathFn != nil {
		return s.realPathFn(ctx, p)
	}
	return algebraic.Zero[pathalg.RemotePath](), ports.ErrNotFound
}
func (s *stubRemoteFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if s.statFn != nil {
		return s.statFn(ctx, p)
	}
	return algebraic.Zero[ports.RemoteFileStat](), ports.ErrNotFound
}
func (s *stubRemoteFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if s.lstatFn != nil {
		return s.lstatFn(ctx, p)
	}
	return algebraic.Zero[ports.RemoteFileStat](), ports.ErrNotFound
}
func (s *stubRemoteFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	if s.readLinkFn != nil {
		return s.readLinkFn(ctx, p)
	}
	return "", ports.ErrNotFound
}
func (s *stubRemoteFS) ReadDir(context.Context, pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	return nil, ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (s *stubRemoteFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, _ ports.ReadLimits, fn func(r io.Reader, size int64) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if s.readDataFn == nil {
		return ports.ErrNotFound
	}
	data, reportedSize, err := s.readDataFn(ctx, p)
	if err != nil {
		return err
	}
	return fn(bytes.NewReader(data), reportedSize)
}
func (s *stubRemoteFS) ReadChunk(context.Context, pathalg.RemotePath, int64, io.Writer, int64) (int64, error) {
	return 0, ports.ErrUnsupported
}
func (s *stubRemoteFS) WriteFileAtomic(context.Context, pathalg.RemotePath, ports.RemoteWriteSpec, io.Reader) (ports.RemoteFileStat, error) {
	return algebraic.Zero[ports.RemoteFileStat](), ports.ErrUnsupported
}
func (s *stubRemoteFS) WriteChunk(context.Context, pathalg.RemotePath, int64, io.Reader, int64) error {
	return ports.ErrUnsupported
}
func (s *stubRemoteFS) RenameAtomic(context.Context, pathalg.RemotePath, pathalg.RemotePath, ports.RemoteRenameSpec) error {
	return ports.ErrUnsupported
}
func (s *stubRemoteFS) Chmod(context.Context, pathalg.RemotePath, fs.FileMode) error {
	return ports.ErrUnsupported
}
func (s *stubRemoteFS) Chtimes(context.Context, pathalg.RemotePath, time.Time, time.Time) error {
	return ports.ErrUnsupported
}
func (s *stubRemoteFS) MkdirAll(context.Context, pathalg.RemotePath, fs.FileMode) error {
	return ports.ErrUnsupported
}
func (s *stubRemoteFS) Remove(context.Context, pathalg.RemotePath) error { return ports.ErrUnsupported }
func (s *stubRemoteFS) StatVFS(context.Context, pathalg.RemotePath) (out ports.RemoteStatVFS, err error) {
	return out, ports.ErrUnsupported
}
func (s *stubRemoteFS) RemoveDir(context.Context, pathalg.RemotePath) error {
	return ports.ErrUnsupported
}
func (s *stubRemoteFS) Close() error { return nil }

func mustPath(t *testing.T, raw string) pathalg.RemotePath {
	t.Helper()
	p, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", raw, err)
	}
	return p
}

func mustRegStat(t *testing.T, raw string, size int64, mod time.Time, hasDevIno bool, ino uint64) ports.RemoteFileStat {
	t.Helper()
	dev := uint64(0)
	if hasDevIno {
		dev = 1
	}
	anc, err := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, hasDevIno, dev, ino)
	if err != nil {
		t.Fatalf("NewRemoteFileAnchor: %v", err)
	}
	st, err := ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: mustPath(t, raw), Size: size, Mode: 0o644, ModTime: mod, Anchor: anc,
	})
	if err != nil {
		t.Fatalf("NewRemoteFileStat: %v", err)
	}
	return st
}

func mustSymlinkStat(t *testing.T, raw string, mod time.Time, ino uint64) ports.RemoteFileStat {
	t.Helper()
	anc, err := ports.NewRemoteFileAnchor(ports.RemoteFileSymlink, true, 1, ino)
	if err != nil {
		t.Fatalf("NewRemoteFileAnchor: %v", err)
	}
	st, err := ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: mustPath(t, raw), Size: 0, Mode: fs.ModeSymlink | 0o777, ModTime: mod, Anchor: anc,
	})
	if err != nil {
		t.Fatalf("NewRemoteFileStat: %v", err)
	}
	return st
}

func testSentinels() remotecanon.Sentinels {
	return remotecanon.Sentinels{Invalid: ports.ErrInvalidArgument, Symlink: ports.ErrSymlinkRejected}
}

func TestFinding1_POSIXDriveLikePathAnchorsToCWDNeverWindows(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rfs := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			switch p.String() {
			case ".":
				return mustPath(t, "/home/alice"), nil
			case "/home/alice/x:/shadow":
				return mustPath(t, "/etc/shadow"), nil
			default:
				return algebraic.Zero[pathalg.RemotePath](), ports.ErrNotFound
			}
		},
	}

	got, err := remotecanon.ResolveCanonicalList(ctx, rfs, []pathalg.RemotePath{mustPath(t, "x:/shadow")}, "", nil, testSentinels())
	if err != nil {
		t.Fatalf("ResolveCanonicalList(POSIX x:/shadow): %v", err)
	}
	if !slices.Equal(got, []string{"x:/shadow", "/etc/shadow"}) {
		t.Fatalf("POSIX x:/shadow 必须展开为 /etc/shadow，实际=%v", got)
	}

	bind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityFileRead, Tool: "file", Action: "read",
		NodeID: "linux-1", CanonicalPaths: []string{"x:/shadow"},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, true, rfs, bind, mustPath(t, "x:/shadow"), testSentinels()); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("POSIX VerifyPathAuthorized(x:/shadow -> /etc/shadow) = %v, want ErrScopeEscalated", err)
	}
}

func TestFinding4_WindowsBaselineCaseFoldAndRelativeClamp(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rfs := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			switch p.String() {
			case ".":
				return mustPath(t, "/C:/Users/wentf"), nil
			case "/C:/users/wentf/Desktop":
				return mustPath(t, "/C:/Users/wentf/Desktop"), nil
			case "/C:/Users/wentf/link":
				return mustPath(t, "/C:/Windows/System32"), nil
			case "/C:/Users/wentf/dir/escape":
				return mustPath(t, "/C:/Windows/win.ini"), nil
			default:
				return p, nil
			}
		},
	}

	got, err := remotecanon.ResolveCanonicalList(ctx, rfs, []pathalg.RemotePath{mustPath(t, "c:/users/wentf/Desktop")}, "", nil, testSentinels())
	if err != nil || !slices.Equal(got, []string{"c:/users/wentf/Desktop"}) {
		t.Fatalf("Windows 大小写折叠基线失败: got=%v err=%v", got, err)
	}

	gotRedir, err := remotecanon.ResolveCanonicalList(ctx, rfs, []pathalg.RemotePath{mustPath(t, "C:/Users/wentf/link")}, "", nil, testSentinels())
	if err != nil || !slices.Equal(gotRedir, []string{"C:/Users/wentf/link", "/C:/Windows/System32"}) {
		t.Fatalf("Windows 重定向应双发: got=%v err=%v", gotRedir, err)
	}

	canonRel, err := remotecanon.ResolveCanonicalPath(ctx, rfs, mustPath(t, "../../../Windows/System32"), testSentinels())
	if err != nil || canonRel.String() != "/C:/Windows/System32" {
		t.Fatalf("Windows 相对上行钳位失败: got=%q err=%v", canonRel.String(), err)
	}

	bind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityTransfer, Tool: "scp", Action: "upload",
		NodeID: "win-1", CanonicalPaths: []string{"c:/users/wentf/Desktop"}, RecursivePaths: []string{"c:/Users/wentf/dir"},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, true, rfs, bind, mustPath(t, "c:/users/wentf/Desktop"), testSentinels()); err != nil {
		t.Fatalf("Windows 大小写折叠授权路径不应被拒: %v", err)
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, true, rfs, bind, mustPath(t, "C:/Users/wentf/dir/escape"), testSentinels()); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("Windows 软链逃逸必须返回 ErrScopeEscalated: %v", err)
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, true, rfs, bind, mustPath(t, "C:/Users/wentf/dir2/a.txt"), testSentinels()); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("兄弟前缀 dir2 不得越权匹配 dir: %v", err)
	}
}

func TestFinding4_WindowsNTFSSymlinkNormalizationAndRejections(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	baseMod := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)

	validCases := []struct {
		rawTarget string
		wantCanon string
	}{
		{`C:\Windows\System32\evil.conf`, "/C:/Windows/System32/evil.conf"},
		{`\Windows\System32\evil.conf`, "/C:/Windows/System32/evil.conf"},
		{`C:\..\Windows\win.ini`, "/C:/Windows/win.ini"},
	}
	for _, tc := range validCases {
		assertNTFSSymlinkCanonical(t, ctx, baseMod, tc.rawTarget, tc.wantCanon)
	}

	winNS, err := remotecanon.ProbeNamespace(ctx, &stubRemoteFS{
		realPathFn: func(context.Context, pathalg.RemotePath) (pathalg.RemotePath, error) {
			return mustPath(t, "/C:/Users/wentf"), nil
		},
	}, ports.ErrInvalidArgument)
	if err != nil || !winNS.IsWinSFTP() {
		t.Fatalf("ProbeNamespace(win): ns=%+v err=%v", winNS, err)
	}
	curDir := mustPath(t, "/C:/Users/wentf")
	disallowed := []string{
		"", `\??\C:\Windows`, `/??/C:/Windows`, `\\?\C:\Windows`,
		`\\?\Volume{1234}\Windows`, `Volume{1234}\Windows`, `\Volume{1234}\Windows`,
		`\\.\PhysicalDrive0`, `\\127.0.0.1\C$\Windows`, `//server/share`, `/\server\share`, `\/server/share`,
		`\Device\HarddiskVolume1\Windows`, `\DosDevices\C:\Windows`, `\Global??\C:\Windows`, `\GLOBALROOT\Device\x`,
		`/?/PhysicalDrive0`, `\?\PhysicalDrive0`, `/GLOBAL/PhysicalDrive0`, `\GLOBAL\PhysicalDrive0`,
		`C:Windows\foo`, `C:\Users\file.txt:$DATA`, `sub\file:ads`,
	}
	for _, raw := range disallowed {
		if _, _, pErr := remotecanon.ParseSymlinkTarget(winNS, curDir, raw, testSentinels()); !errors.Is(pErr, ports.ErrSymlinkRejected) {
			t.Fatalf("ParseSymlinkTarget(%q) = %v, want ErrSymlinkRejected", raw, pErr)
		}
	}
}

func assertNTFSSymlinkCanonical(t *testing.T, ctx context.Context, baseMod time.Time, rawTarget, wantCanon string) {
	t.Helper()
	rfs := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			switch p.String() {
			case ".":
				return mustPath(t, "/C:/Users/wentf"), nil
			case "/C:/Windows":
				return p, nil
			default:
				return algebraic.Zero[pathalg.RemotePath](), ports.ErrNotFound
			}
		},
		lstatFn: func(_ context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
			if p.String() == "/C:/Users/wentf/dangling" {
				return mustSymlinkStat(t, "/C:/Users/wentf/dangling", baseMod, 42), nil
			}
			return algebraic.Zero[ports.RemoteFileStat](), ports.ErrNotFound
		},
		readLinkFn: func(context.Context, pathalg.RemotePath) (string, error) { return rawTarget, nil },
	}
	got, err := remotecanon.ResolveCanonicalList(ctx, rfs, []pathalg.RemotePath{mustPath(t, "C:/Users/wentf/dangling")}, "", nil, testSentinels())
	if err != nil || !slices.Equal(got, []string{"C:/Users/wentf/dangling", wantCanon}) {
		t.Fatalf("NTFS ReadLink(%q) = (%v, %v), want [dangling %q]", rawTarget, got, err, wantCanon)
	}
}

func makeBoundedRFS(t *testing.T, cwd string, first, second ports.RemoteFileStat, data []byte, fstatSize int64) *stubRemoteFS {
	t.Helper()
	calls := 0
	return &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			if p.String() == "." {
				return mustPath(t, cwd), nil
			}
			return p, nil
		},
		statFn: func(context.Context, pathalg.RemotePath) (ports.RemoteFileStat, error) {
			calls++
			if calls == 1 {
				return first, nil
			}
			return second, nil
		},
		readDataFn: func(context.Context, pathalg.RemotePath) ([]byte, int64, error) {
			return data, fstatSize, nil
		},
	}
}

func TestFinding3_ReadBoundedVirtualFSAndRaceProtection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t0 := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)
	lim1024, err := ports.NewReadLimits(1024)
	if err != nil {
		t.Fatalf("NewReadLimits: %v", err)
	}

	procP := mustPath(t, "/proc/version")
	procData := []byte("Linux version 6.8.0-generic\n")
	procRFS := makeBoundedRFS(t, "/home/alice", mustRegStat(t, "/proc/version", 0, t0, true, 10), mustRegStat(t, "/proc/version", 0, t1, true, 10), procData, 0)
	if st, got, dig, rErr := remotecanon.ReadBoundedFile(ctx, procRFS, procP, lim1024); rErr != nil || st.Size() != 0 || !bytes.Equal(got, procData) || !dig.Equal(security.DigestBytes(procData)) {
		t.Fatalf("ReadBoundedFile(/proc/version) 失败: err=%v data=%q", rErr, got)
	}
	procRegRFS := makeBoundedRFS(t, "/home/alice", mustRegStat(t, "/proc/version", 0, t0, true, 10), mustRegStat(t, "/proc/version", 0, t1, true, 10), procData, 0)
	if _, _, _, rErr := remotecanon.ReadBoundedRegularFile(ctx, procRegRFS, procP, lim1024); !errors.Is(rErr, ports.ErrRemoteAnchorMismatch) {
		t.Fatalf("ReadBoundedRegularFile(/proc/version) = %v, want ErrRemoteAnchorMismatch", rErr)
	}

	sysP := mustPath(t, "/sys/devices/system/cpu/online")
	sysData := []byte("0-15\n")
	sysRFS := makeBoundedRFS(
		t,
		"/home/alice",
		mustRegStat(t, "/sys/devices/system/cpu/online", 4096, t0, true, 11),
		mustRegStat(t, "/sys/devices/system/cpu/online", 4096, t1, true, 11),
		sysData,
		4096,
	)
	if _, got, _, rErr := remotecanon.ReadBoundedFile(ctx, sysRFS, sysP, lim1024); rErr != nil || !bytes.Equal(got, sysData) {
		t.Fatalf("ReadBoundedFile(/sys/...) 失败: err=%v data=%q", rErr, got)
	}
	sysRegRFS := makeBoundedRFS(
		t,
		"/home/alice",
		mustRegStat(t, "/sys/devices/system/cpu/online", 4096, t0, true, 11),
		mustRegStat(t, "/sys/devices/system/cpu/online", 4096, t1, true, 11),
		sysData,
		4096,
	)
	if _, _, _, rErr := remotecanon.ReadBoundedRegularFile(ctx, sysRegRFS, sysP, lim1024); !errors.Is(rErr, ports.ErrLimitExceeded) {
		t.Fatalf("ReadBoundedRegularFile(/sys/..., max=1024) = %v, want ErrLimitExceeded", rErr)
	}

	sysOverLimRFS := makeBoundedRFS(t, "/home/alice", mustRegStat(t, "/sys/big", 4096, t0, true, 12), mustRegStat(t, "/sys/big", 4096, t0, true, 12), bytes.Repeat([]byte("a"), 2048), 4096)
	if _, _, _, rErr := remotecanon.ReadBoundedFile(ctx, sysOverLimRFS, mustPath(t, "/sys/big"), lim1024); !errors.Is(rErr, ports.ErrLimitExceeded) {
		t.Fatalf("sysfs 实读超限 = %v, want ErrLimitExceeded", rErr)
	}
}

func TestFinding1_WindowsCallerInputFailClosedAndPOSIXPreserved(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	winNS, err := remotecanon.ProbeNamespace(ctx, &stubRemoteFS{
		realPathFn: func(context.Context, pathalg.RemotePath) (pathalg.RemotePath, error) {
			return mustPath(t, "/C:/Users/wentf"), nil
		},
	}, ports.ErrInvalidArgument)
	if err != nil || !winNS.IsWinSFTP() {
		t.Fatalf("ProbeNamespace(win): %+v %v", winNS, err)
	}
	assertWinCallerPathRejections(t, winNS)
	if _, _, sErr := remotecanon.ParseSymlinkTarget(winNS, mustPath(t, "/C:/Users/wentf"), `C:\Users\file.txt:$DATA`, testSentinels()); !errors.Is(sErr, ports.ErrSymlinkRejected) {
		t.Fatalf("ParseSymlinkTarget ADS 期望 ErrSymlinkRejected，实际=%v", sErr)
	} else {
		assertForbiddenReasonKey(t, `C:\Users\file.txt:$DATA`, sErr, domi18n.KeyPathalgReasonNonRelOrChar)
	}
	anchored, err := remotecanon.AnchorPath(winNS, mustPath(t, "/Windows/System32/evil.conf"))
	if err != nil || anchored.String() != "/C:/Windows/System32/evil.conf" {
		t.Fatalf("Windows AnchorPath(/Windows/System32/evil.conf) = (%q, %v)", anchored.String(), err)
	}

	posixNS, err := remotecanon.ProbeNamespace(ctx, &stubRemoteFS{
		realPathFn: func(context.Context, pathalg.RemotePath) (pathalg.RemotePath, error) {
			return mustPath(t, "/home/alice"), nil
		},
	}, ports.ErrInvalidArgument)
	if err != nil || posixNS.IsWinSFTP() {
		t.Fatalf("ProbeNamespace(posix): %+v %v", posixNS, err)
	}
	for _, tc := range [][2]string{
		{`foo\bar`, `/home/alice/foo\bar`},
		{`/tmp/a:b`, `/tmp/a:b`},
		{`C:foo`, `/home/alice/C:foo`},
	} {
		got, aErr := remotecanon.AnchorPath(posixNS, mustPath(t, tc[0]))
		if aErr != nil || got.String() != tc[1] {
			t.Fatalf("POSIX AnchorPath(%q) = (%q, %v), want %q", tc[0], got.String(), aErr, tc[1])
		}
	}
}

func TestFinding3_TornReadSymlinkSwapAndSysFSInternalSymlink(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t0 := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	lim8192, err := ports.NewReadLimits(8192)
	if err != nil {
		t.Fatalf("NewReadLimits(8192): %v", err)
	}
	lim1024, err := ports.NewReadLimits(1024)
	if err != nil {
		t.Fatalf("NewReadLimits(1024): %v", err)
	}

	swapRFS := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			if p.String() == "." {
				return mustPath(t, "/home/alice"), nil
			}
			return mustPath(t, "/sys/devices/system/cpu/online"), nil
		},
		statFn: func(_ context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
			return mustRegStat(t, p.String(), 4096, t0, false, 0), nil
		},
		readDataFn: func(context.Context, pathalg.RemotePath) ([]byte, int64, error) {
			return bytes.Repeat([]byte("a"), 100), 4096, nil
		},
	}
	if _, _, _, rErr := remotecanon.ReadBoundedFile(ctx, swapRFS, mustPath(t, "/tmp/link"), lim8192); !errors.Is(rErr, ports.ErrRemoteAnchorMismatch) {
		t.Fatalf("/tmp/link -> /sys/... 撕裂读切换必须返回 ErrRemoteAnchorMismatch, got=%v", rErr)
	}

	realCalls := 0
	sysSwapRFS := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			if p.String() == "." {
				return mustPath(t, "/home/alice"), nil
			}
			realCalls++
			if realCalls == 1 {
				return mustPath(t, "/sys/devices/system/cpu/online"), nil
			}
			return mustPath(t, "/sys/devices/system/cpu/possible"), nil
		},
		statFn: func(_ context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
			return mustRegStat(t, p.String(), 4096, t0, false, 0), nil
		},
		readDataFn: func(context.Context, pathalg.RemotePath) ([]byte, int64, error) {
			return []byte("0-15\n"), 4096, nil
		},
	}
	if _, _, _, rErr := remotecanon.ReadBoundedFile(ctx, sysSwapRFS, mustPath(t, "/sys/link"), lim1024); !errors.Is(rErr, ports.ErrRemoteAnchorMismatch) {
		t.Fatalf("deferPrecheck 期间 /sys/link 切链必须返回 ErrRemoteAnchorMismatch, got=%v", rErr)
	}

	sysLinkRFS := &stubRemoteFS{
		realPathFn: func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
			if p.String() == "." {
				return mustPath(t, "/home/alice"), nil
			}
			return mustPath(t, "/sys/devices/virtual/net/lo/mtu"), nil
		},
		statFn: func(_ context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
			return mustRegStat(t, p.String(), 4096, t0, true, 77), nil
		},
		readDataFn: func(context.Context, pathalg.RemotePath) ([]byte, int64, error) {
			return []byte("65536\n"), 4096, nil
		},
	}
	if _, got, _, rErr := remotecanon.ReadBoundedFile(ctx, sysLinkRFS, mustPath(t, "/sys/class/net/lo/mtu"), lim1024); rErr != nil || string(got) != "65536\n" {
		t.Fatalf("合法 sysfs 内部软链读取失败: got=%q err=%v", got, rErr)
	}
}

func TestFinding3_ReadBoundedRejectsRegularZeroRaceAndNonProcSysPaths(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t0 := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)
	lim8192, err := ports.NewReadLimits(8192)
	if err != nil {
		t.Fatalf("NewReadLimits: %v", err)
	}

	cases := []struct {
		name      string
		cwd       string
		path      string
		before    ports.RemoteFileStat
		after     ports.RemoteFileStat
		data      []byte
		fstatSize int64
	}{
		{
			name:      "regular_0_to_5_to_0_race_no_devino",
			cwd:       "/home/alice",
			path:      "/tmp/race.txt",
			before:    mustRegStat(t, "/tmp/race.txt", 0, t0, false, 0),
			after:     mustRegStat(t, "/tmp/race.txt", 0, t1, false, 0),
			data:      []byte("hello"),
			fstatSize: 5,
		},
		{
			name:      "regular_tmp_0_fstat0_read5_rejected",
			cwd:       "/home/alice",
			path:      "/tmp/foo",
			before:    mustRegStat(t, "/tmp/foo", 0, t0, true, 20),
			after:     mustRegStat(t, "/tmp/foo", 0, t0, true, 20),
			data:      []byte("hello"),
			fstatSize: 0,
		},
		{
			name:      "windows_proc_not_exempt",
			cwd:       "/C:/Users/wentf",
			path:      "/proc/version",
			before:    mustRegStat(t, "/proc/version", 0, t0, true, 21),
			after:     mustRegStat(t, "/proc/version", 0, t0, true, 21),
			data:      []byte("Linux"),
			fstatSize: 0,
		},
		{
			name:      "sysfs_read_exceeds_fstat_page_size",
			cwd:       "/home/alice",
			path:      "/sys/over",
			before:    mustRegStat(t, "/sys/over", 4096, t0, true, 22),
			after:     mustRegStat(t, "/sys/over", 4096, t0, true, 22),
			data:      bytes.Repeat([]byte("x"), 5000),
			fstatSize: 4096,
		},
		{
			name:      "empty_regular_concurrent_overwrite",
			cwd:       "/home/alice",
			path:      "/tmp/empty.txt",
			before:    mustRegStat(t, "/tmp/empty.txt", 0, t0, true, 23),
			after:     mustRegStat(t, "/tmp/empty.txt", 5, t1, true, 23),
			data:      []byte("hello"),
			fstatSize: 5,
		},
	}

	for _, tc := range cases {
		rfs := makeBoundedRFS(t, tc.cwd, tc.before, tc.after, tc.data, tc.fstatSize)
		if _, _, _, rErr := remotecanon.ReadBoundedFile(ctx, rfs, mustPath(t, tc.path), lim8192); !errors.Is(rErr, ports.ErrRemoteAnchorMismatch) {
			t.Fatalf("%s: got err=%v, want ErrRemoteAnchorMismatch", tc.name, rErr)
		}
	}
}

func assertWinCallerPathRejections(t *testing.T, winNS remotecanon.RemoteNamespace) {
	t.Helper()
	rejectedOnWin := []struct {
		raw        string
		wantReason domi18n.MessageID
	}{
		{`\Windows\System32\drivers\etc\hosts`, domi18n.KeyPathalgReasonWinBackslash},
		{`C:\Users\wentf\link\hosts`, domi18n.KeyPathalgReasonWinBackslash},
		{`C:\`, domi18n.KeyPathalgReasonWinBackslash},
		{`C:..\..\Windows\System32`, domi18n.KeyPathalgReasonWinBackslash},
		{`C:Windows`, domi18n.KeyPathalgReasonDriveRelative},
		{`/C:Windows`, domi18n.KeyPathalgReasonDriveRelative},
		{`\\?\Volume{1234}\Windows\win.ini`, domi18n.KeyPathalgReasonWinBackslash},
		{`\\127.0.0.1\C$\Windows\win.ini`, domi18n.KeyPathalgReasonWinBackslash},
		{`//?/C:/Windows/win.ini`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/??/Volume{1234}/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/Device/HarddiskVolume1/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/DosDevices/C:/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/Global??/C:/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/GLOBALROOT/Device/x`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/GLOBAL/foo`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`../Device/HarddiskVolume1`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`/Volume{1234}/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`Volume{1234}/Windows`, domi18n.KeyPathalgReasonDisallowedPfx},
		{`C:/Users/wentf/a:ads`, domi18n.KeyPathalgReasonWinADSColon},
		{`sub/file:ads`, domi18n.KeyPathalgReasonWinADSColon},
	}
	for _, tc := range rejectedOnWin {
		_, aErr := remotecanon.AnchorPath(winNS, mustPath(t, tc.raw))
		if !errors.Is(aErr, ports.ErrInvalidArgument) {
			t.Fatalf("Windows AnchorPath(%q) = %v, want ErrInvalidArgument", tc.raw, aErr)
		}
		assertForbiddenReasonKey(t, tc.raw, aErr, tc.wantReason)
		if strings.Contains(aErr.Error(), "symbolic link target") {
			t.Fatalf("Windows AnchorPath(%q) 不得误用软链诊断词条: %v", tc.raw, aErr)
		}
	}
}

func assertForbiddenReasonKey(t *testing.T, raw string, err error, want domi18n.MessageID) {
	t.Helper()
	node, ok := domi18n.InspectNode(err)
	if !ok || node.Message.ID() != domi18n.KeyCommonPathForbidden {
		t.Fatalf("path %q 期望 KeyCommonPathForbidden 节点，实际 ok=%v id=%q err=%v", raw, ok, node.Message.ID(), err)
	}
	param, hasReason := node.Message.ParamByKey("reason")
	reasonMsg, isMsg := param.MessageVal()
	if !hasReason || !isMsg || reasonMsg.ID() != want {
		t.Fatalf("path %q reason 键失配: got=%q want=%q err=%v", raw, reasonMsg.ID(), want, err)
	}
	if !strings.Contains(err.Error(), domi18n.CanonicalFallback(want)) {
		t.Fatalf("path %q 错误文案缺少规范英文原因 %q: got=%q", raw, domi18n.CanonicalFallback(want), err.Error())
	}
}
