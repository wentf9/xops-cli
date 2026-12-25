package sftp_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSFTP_LegacyV3Rename_NoSelfDeleteOnCaseOnlyAndAlias(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("win_case_only_no_self_delete", func(t *testing.T) {
		assertLegacyWinCaseOnlyRenameNoSelfDelete(t, ctx)
	})
	t.Run("posix_symlink_parent_alias_no_self_delete", func(t *testing.T) {
		assertLegacyPOSIXAliasRenameNoSelfDelete(t, ctx)
	})
	t.Run("hardlink_same_devino_no_self_delete", func(t *testing.T) {
		assertLegacyHardlinkRenameNoSelfDelete(t, ctx)
	})
	t.Run("win_case_variant_subtree_overlap_rejected", func(t *testing.T) {
		assertWinCaseVariantSubtreeOverlapRejected(t, ctx)
	})
	t.Run("win_non_ascii_kelvin_k_stays_distinct", func(t *testing.T) {
		assertWinNonASCIIKelvinKDistinct(t, ctx)
	})
}

func assertLegacyWinCaseOnlyRenameNoSelfDelete(t *testing.T, ctx context.Context) {
	t.Helper()
	var mu sync.Mutex
	removed := false
	nodes := map[string]*wireStubNode{
		"/c:/":        {isDir: true},
		"/c:/users":   {isDir: true},
		"/c:/foo.txt": {data: []byte("precious-data")},
	}
	lookup := func(p string) (*wireStubNode, bool) {
		mu.Lock()
		defer mu.Unlock()
		n, ok := nodes[strings.ToLower(p)]
		return n, ok
	}
	opts := stubSFTPServerOpts{disablePosix: true, disableHardlnk: true, disableLimits: true}
	cli, _ := openHookedStubSFTPClient(t, opts, func(_ *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool) {
		switch pktType {
		case fxpRealpath:
			p, _, _ := readTestStr(body)
			if p == "." {
				rt, rb := buildSingleNamePkt(reqID, "/C:/Users", encodeWireStubAttrs(&wireStubNode{isDir: true}))
				return rt, rb, true
			}
			rt, rb := buildSingleNamePkt(reqID, p, encodeWireStubAttrs(&wireStubNode{isDir: true}))
			return rt, rb, true
		case fxpLstat, fxpStat:
			p, _, _ := readTestStr(body)
			n, ok := lookup(p)
			if !ok {
				rt, rb := buildStatusPkt(reqID, fxNoSuchFile, "not found")
				return rt, rb, true
			}
			return fxpAttrs, append(binary.BigEndian.AppendUint32(nil, reqID), encodeWireStubAttrs(n)...), true
		case fxpRename:
			// Legacy SFTP v3 server rejects rename when dst resolves to existing entry (same file on case-insensitive FS).
			rt, rb := buildStatusPkt(reqID, fxFailure, "target exists")
			return rt, rb, true
		case fxpRemove:
			p, _, _ := readTestStr(body)
			mu.Lock()
			removed = true
			delete(nodes, strings.ToLower(p))
			mu.Unlock()
			rt, rb := buildStatusPkt(reqID, fxOK, "ok")
			return rt, rb, true
		}
		return 0, nil, false
	})
	defer func() { _ = cli.Close() }()

	owSpec, err := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: false})
	if err != nil {
		t.Fatal(err)
	}
	_ = cli.RenameAtomic(ctx, mustParseRemotePath(t, "/C:/foo.txt"), mustParseRemotePath(t, "/C:/FOO.txt"), owSpec)
	mu.Lock()
	wasRemoved := removed
	_, stillExists := nodes["/c:/foo.txt"]
	mu.Unlock()
	if wasRemoved || !stillExists {
		t.Fatalf("legacy SFTP v3 case-only rename MUST NOT call Remove(dst) or delete source: removed=%v stillExists=%v", wasRemoved, stillExists)
	}
}

func assertLegacyPOSIXAliasRenameNoSelfDelete(t *testing.T, ctx context.Context) {
	t.Helper()
	var removeCalled bool
	cli, srv := openHookedStubSFTPClient(t, stubSFTPServerOpts{
		disablePosix: true, disableHardlnk: true, disableLimits: true, emitDevIno: false,
	}, func(s *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool) {
		switch pktType {
		case fxpRealpath:
			p, _, _ := readTestStr(body)
			if p == "." {
				rt, rb := buildSingleNamePkt(reqID, "/real", s.encodeNodeAttrs(s.nodes["/real"]))
				return rt, rb, true
			}
			if p == "/alias" || p == "/alias/foo.txt" {
				mapped := strings.Replace(p, "/alias", "/real", 1)
				rt, rb := buildSingleNamePkt(reqID, mapped, s.encodeNodeAttrs(s.nodes["/real"]))
				return rt, rb, true
			}
		case fxpLstat, fxpStat:
			p, _, _ := readTestStr(body)
			if p == "/alias/foo.txt" {
				s.mu.Lock()
				nd := s.nodes["/real/foo.txt"]
				s.mu.Unlock()
				if nd == nil {
					rt, rb := buildStatusPkt(reqID, fxNoSuchFile, "not found")
					return rt, rb, true
				}
				return fxpAttrs, append(binary.BigEndian.AppendUint32(nil, reqID), s.encodeNodeAttrs(nd)...), true
			}
		case fxpRename:
			rt, rb := buildStatusPkt(reqID, fxFailure, "exists")
			return rt, rb, true
		case fxpRemove:
			removeCalled = true
			p, _, _ := readTestStr(body)
			s.mu.Lock()
			delete(s.nodes, p)
			s.mu.Unlock()
			rt, rb := buildStatusPkt(reqID, fxOK, "ok")
			return rt, rb, true
		}
		return 0, nil, false
	})
	defer func() { _ = cli.Close() }()
	if err := cli.MkdirAll(ctx, mustParseRemotePath(t, "/real"), 0o755); err != nil {
		t.Fatal(err)
	}
	srv.putRegularFile("/real/foo.txt", []byte("keep"))
	owSpec, _ := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: false})
	_ = cli.RenameAtomic(ctx, mustParseRemotePath(t, "/alias/foo.txt"), mustParseRemotePath(t, "/real/foo.txt"), owSpec)
	if removeCalled {
		t.Fatal("legacy SFTP v3 symlink-parent alias rename MUST NOT call Remove(dst)")
	}
	if _, err := cli.Lstat(ctx, mustParseRemotePath(t, "/real/foo.txt")); err != nil {
		t.Fatalf("source /real/foo.txt was deleted: %v", err)
	}
}

func assertLegacyHardlinkRenameNoSelfDelete(t *testing.T, ctx context.Context) {
	t.Helper()
	var removeCalled bool
	cli, srv := openHookedStubSFTPClient(t, stubSFTPServerOpts{
		disablePosix: true, disableHardlnk: true, disableLimits: true, emitDevIno: true,
	}, func(s *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool) {
		if pktType == fxpRename {
			rt, rb := buildStatusPkt(reqID, fxFailure, "exists")
			return rt, rb, true
		}
		if pktType == fxpRemove {
			removeCalled = true
		}
		return 0, nil, false
	})
	defer func() { _ = cli.Close() }()
	if err := cli.MkdirAll(ctx, mustParseRemotePath(t, "/hl"), 0o755); err != nil {
		t.Fatal(err)
	}
	srv.putRegularFile("/hl/a.txt", []byte("hardlink-body"))
	srv.mu.Lock()
	srv.nodes["/hl/b.txt"] = srv.nodes["/hl/a.txt"] // same dev/ino hardlink alias
	srv.mu.Unlock()

	owSpec, _ := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: false})
	_ = cli.RenameAtomic(ctx, mustParseRemotePath(t, "/hl/a.txt"), mustParseRemotePath(t, "/hl/b.txt"), owSpec)
	if removeCalled {
		t.Fatal("legacy SFTP v3 same-(dev,ino) hardlink rename MUST NOT call Remove(dst)")
	}
}

func assertWinCaseVariantSubtreeOverlapRejected(t *testing.T, ctx context.Context) {
	t.Helper()
	winSrv := newWireRecordSFTPServer("/C:/Users/ops")
	winSrv.nodes["/C:/App"] = &wireStubNode{isDir: true}
	winCli := openWireRecordSFTPClient(t, winSrv)
	defer func() { _ = winCli.Close() }()

	owSpec, _ := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: false})
	err := winCli.RenameAtomic(ctx, mustParseRemotePath(t, "/C:/App"), mustParseRemotePath(t, "/C:/app/sub"), owSpec)
	if !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Win32 case-variant subtree rename /C:/App -> /C:/app/sub = %v, want ErrInvalidArgument", err)
	}
}

func assertWinNonASCIIKelvinKDistinct(t *testing.T, ctx context.Context) {
	t.Helper()
	owSpec, _ := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: false})

	// 1. Subtree check uses strict ASCII folding: /C:/\u212a -> /C:/k/sub is NOT subtree overlap.
	winSrv := newWireRecordSFTPServer("/C:/Users/ops")
	winSrv.nodes["/C:/\u212a"] = &wireStubNode{isDir: true}
	winSrv.nodes["/C:/k"] = &wireStubNode{isDir: true}
	winCli := openWireRecordSFTPClient(t, winSrv)
	defer func() { _ = winCli.Close() }()
	if err := winCli.RenameAtomic(ctx, mustParseRemotePath(t, "/C:/\u212a"), mustParseRemotePath(t, "/C:/k/sub"), owSpec); err != nil {
		t.Fatalf("Win32 non-ASCII /C:/\\u212a -> /C:/k/sub falsely rejected: %v", err)
	}

	// 2. Legacy SFTP v3 overwrite fallback treats /C:/\u212a.txt and /C:/k.txt as distinct files.
	var mu sync.Mutex
	nodes := map[string]*wireStubNode{
		"/C:/":           {isDir: true},
		"/C:/Users":      {isDir: true},
		"/C:/\u212a.txt": {data: []byte("new-kelvin")},
		"/C:/k.txt":      {data: []byte("old-k")},
	}
	opts := stubSFTPServerOpts{disablePosix: true, disableHardlnk: true, disableLimits: true}
	cli, _ := openHookedStubSFTPClient(t, opts, func(_ *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool) {
		switch pktType {
		case fxpRealpath:
			p, _, _ := readTestStr(body)
			if p == "." {
				rt, rb := buildSingleNamePkt(reqID, "/C:/Users", encodeWireStubAttrs(&wireStubNode{isDir: true}))
				return rt, rb, true
			}
			rt, rb := buildSingleNamePkt(reqID, p, encodeWireStubAttrs(&wireStubNode{isDir: true}))
			return rt, rb, true
		case fxpLstat, fxpStat:
			p, _, _ := readTestStr(body)
			mu.Lock()
			nd, ok := nodes[p]
			mu.Unlock()
			if !ok {
				rt, rb := buildStatusPkt(reqID, fxNoSuchFile, "not found")
				return rt, rb, true
			}
			return fxpAttrs, append(binary.BigEndian.AppendUint32(nil, reqID), encodeWireStubAttrs(nd)...), true
		case fxpRename:
			src, rest, _ := readTestStr(body)
			dst, _, _ := readTestStr(rest)
			mu.Lock()
			defer mu.Unlock()
			if _, exists := nodes[dst]; exists {
				rt, rb := buildStatusPkt(reqID, fxFailure, "target exists")
				return rt, rb, true
			}
			nodes[dst] = nodes[src]
			delete(nodes, src)
			rt, rb := buildStatusPkt(reqID, fxOK, "ok")
			return rt, rb, true
		case fxpRemove:
			p, _, _ := readTestStr(body)
			mu.Lock()
			delete(nodes, p)
			mu.Unlock()
			rt, rb := buildStatusPkt(reqID, fxOK, "ok")
			return rt, rb, true
		}
		return 0, nil, false
	})
	defer func() { _ = cli.Close() }()

	if err := cli.RenameAtomic(ctx, mustParseRemotePath(t, "/C:/\u212a.txt"), mustParseRemotePath(t, "/C:/k.txt"), owSpec); err != nil {
		t.Fatalf("legacy SFTP v3 distinct non-ASCII overwrite /C:/\\u212a.txt -> /C:/k.txt failed: %v", err)
	}
	mu.Lock()
	got := string(nodes["/C:/k.txt"].data)
	mu.Unlock()
	if got != "new-kelvin" {
		t.Fatalf("/C:/k.txt data = %q, want %q", got, "new-kelvin")
	}
}

func TestSFTP_WithReadFile_MaxInt64NoZeroTruncation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cli, srv := openStubSFTPClient(t, stubSFTPServerOpts{emitDevIno: true}, sftp.Config{})
	defer func() { _ = cli.Close() }()
	const want = "hello-maxint64-payload"
	srv.putRegularFile("/max.txt", []byte(want))

	lim, err := ports.NewReadLimits(math.MaxInt64)
	if err != nil {
		t.Fatalf("NewReadLimits(MaxInt64): %v", err)
	}
	var got []byte
	err = cli.WithReadFile(ctx, mustParseRemotePath(t, "/max.txt"), lim, func(r io.Reader, size int64) error {
		if size != int64(len(want)) {
			t.Fatalf("size = %d, want %d", size, len(want))
		}
		var rErr error
		got, rErr = io.ReadAll(r)
		return rErr
	})
	if err != nil {
		t.Fatalf("WithReadFile(MaxInt64): %v", err)
	}
	if string(got) != want {
		t.Fatalf("WithReadFile(MaxInt64) = %q, want %q (int64 overflow truncated read!)", string(got), want)
	}
}

func TestSFTP_ScopedRemoteFS_CloseRevokesAndStopsActiveReader(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rfsOpener, err := sftp.NewPrivilegedRemoteFSOpener(esc, sftp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	srv := newStubSFTPServer(stubSFTPServerOpts{emitDevIno: true})
	srv.putRegularFile("/secret.txt", []byte("0123456789abcdef"))
	opener := &privSFTPOpener{cfg: privSFTPStubConfig{sftpSrv: srv}}
	sftpReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeSFTPServer, NonInteractive: true,
	})
	lim, _ := ports.NewReadLimits(1024)
	target := mustParseRemotePath(t, "/secret.txt")

	err = rfsOpener.WithPrivilegedRemoteFS(ctx, opener, sftpReq, nil, func(cbCtx context.Context, rfs ports.RemoteFSPort) error {
		return rfs.WithReadFile(cbCtx, target, lim, func(rd io.Reader, _ int64) error {
			if closeErr := rfs.Close(); closeErr != nil {
				t.Fatalf("first scoped rfs.Close() failed: %v", closeErr)
			}
			var buf [8]byte
			if _, rErr := rd.Read(buf[:]); !errors.Is(rErr, ports.ErrHandleExpired) {
				t.Fatalf("sftpScopedReader.Read after rfs.Close() = %v, want ErrHandleExpired", rErr)
			}
			if _, sErr := rfs.Stat(cbCtx, target); !errors.Is(sErr, ports.ErrHandleExpired) {
				t.Fatalf("rfs.Stat after rfs.Close() = %v, want ErrHandleExpired", sErr)
			}
			if cErr2 := rfs.Close(); !errors.Is(cErr2, ports.ErrHandleExpired) {
				t.Fatalf("second scoped rfs.Close() = %v, want ErrHandleExpired", cErr2)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("WithPrivilegedRemoteFS: %v", err)
	}
}
