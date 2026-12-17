package sftp_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSFTP_ReviewHardening_VersionWriteChunkFIFOAndFallbacks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("RejectSFTPv4Handshake", func(t *testing.T) {
		verifyRejectVersion4(t, ctx)
	})
	t.Run("WriteChunkAndFIFOSafety", func(t *testing.T) {
		verifyWriteChunkAndFIFOSafety(t, ctx)
	})
	t.Run("ReadDirEmptyBatchHardlinkFallbackAndOversizedRead", func(t *testing.T) {
		verifyReadDirHardlinkAndOversized(t, ctx)
	})
	t.Run("LimitsCorruptReplyClosesClient", func(t *testing.T) {
		verifyLimitsCorruptReplyClosesClient(t, ctx)
	})
}

func verifyLimitsCorruptReplyClosesClient(t *testing.T, ctx context.Context) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error { return serveCorruptLimitsOnce(srvConn) }); gErr != nil {
			return gErr
		}
		cli, oErr := sftp.OpenStream(ctx, cliConn, sftp.Config{})
		_ = cliConn.Close()
		if cli != nil {
			_ = cli.Close()
			return errors.New("limits 协商遭遇损坏包时不得返回非 nil Client")
		}
		if !errors.Is(oErr, ports.ErrCorruptData) {
			return errors.Join(errors.New("limits 协商遭遇损坏包期望 ErrCorruptData"), oErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("limits 损坏帧回归校验失败: %v", err)
	}
}

func serveCorruptLimitsOnce(srvConn net.Conn) error {
	defer func() { _ = srvConn.Close() }()
	if pt, _, rErr := readTestPkt(srvConn); rErr != nil || pt != fxpInit {
		return rErr
	}
	ver := appendTestStr(appendTestStr([]byte{0, 0, 0, 3}, "limits@openssh.com"), "1")
	if wErr := writeTestPkt(srvConn, fxpVersion, ver); wErr != nil {
		return wErr
	}
	if pt, _, rErr := readTestPkt(srvConn); rErr != nil || pt != fxpExtended {
		return rErr
	}
	_, _ = srvConn.Write([]byte{0, 0, 0, 0})
	return nil
}

func verifyRejectVersion4(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := newStubSFTPServer(stubSFTPServerOpts{protoVersion: 4})
	cliConn, srvConn := net.Pipe()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			srv.serve(srvConn)
			return nil
		}); gErr != nil {
			return gErr
		}
		_, oErr := sftp.OpenStream(ctx, cliConn, sftp.Config{})
		_ = cliConn.Close()
		if !errors.Is(oErr, ports.ErrUnsupported) {
			return errors.New("SSH_FXP_VERSION=4 必须返回 ErrUnsupported")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("v4 拒绝校验失败: %v", err)
	}
}

func verifyWriteChunkAndFIFOSafety(t *testing.T, ctx context.Context) {
	t.Helper()
	cli, srv := openStubSFTPClient(t, stubSFTPServerOpts{emitDevIno: true}, sftp.Config{})
	defer func() { _ = cli.Close() }()

	if err := cli.MkdirAll(ctx, mustParseRemotePath(t, "/guard/sub"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	srv.putRegularFile("/guard/real.txt", []byte("real-content"))
	srv.putSymlink("/guard/link.txt", "/guard/real.txt")
	srv.putSymlink("/guard/dangling.txt", "/guard/nonexistent.txt")
	srv.putFIFO("/guard/pipe.fifo")

	checkWriteChunkErr(t, ctx, cli, "/", ports.ErrRemoteIsDir)
	checkWriteChunkErr(t, ctx, cli, "/guard/sub", ports.ErrRemoteIsDir)
	checkWriteChunkErr(t, ctx, cli, "/guard/link.txt", ports.ErrSymlinkRejected)
	checkWriteChunkErr(t, ctx, cli, "/guard/dangling.txt", ports.ErrSymlinkRejected)
	checkWriteChunkErr(t, ctx, cli, "/guard/pipe.fifo", ports.ErrNotRegularFile)

	lim, _ := ports.NewReadLimits(1024)
	if err := cli.WithReadFile(ctx, mustParseRemotePath(t, "/guard/pipe.fifo"), lim, func(io.Reader, int64) error { return nil }); !errors.Is(err, ports.ErrNotRegularFile) {
		t.Fatalf("WithReadFile(FIFO) = %v, 期望 ErrNotRegularFile", err)
	}
	realStat, err := cli.Lstat(ctx, mustParseRemotePath(t, "/guard/real.txt"))
	if err != nil {
		t.Fatalf("Lstat(real): %v", err)
	}
	renSpec, _ := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: algebraic.Some(realStat.Anchor())})
	if err := cli.RenameAtomic(ctx, mustParseRemotePath(t, "/guard/real.txt"), mustParseRemotePath(t, "/guard/sub"), renSpec); !errors.Is(err, ports.ErrRemoteAnchorMismatch) {
		t.Fatalf("RenameAtomic 目标为目录时期望 ErrRemoteAnchorMismatch，实际 %v", err)
	}
	if err := cli.RenameAtomic(ctx, mustParseRemotePath(t, "/guard/real.txt"), mustParseRemotePath(t, "/guard/pipe.fifo"), renSpec); !errors.Is(err, ports.ErrRemoteAnchorMismatch) {
		t.Fatalf("RenameAtomic 目标为 FIFO 时期望 ErrRemoteAnchorMismatch，实际 %v", err)
	}
	for _, forbidden := range []string{"/guard/link.txt", "/guard/dangling.txt", "/guard/pipe.fifo", "/guard/sub"} {
		if srv.openedPath(forbidden) {
			t.Fatalf("不得向非法目标 %q 发送 SSH_FXP_OPEN", forbidden)
		}
	}
}

func checkWriteChunkErr(t *testing.T, ctx context.Context, cli *sftp.Client, raw string, want error) {
	t.Helper()
	err := cli.WriteChunk(ctx, mustParseRemotePath(t, raw), 0, strings.NewReader("evil"), 4)
	if !errors.Is(err, want) {
		t.Fatalf("WriteChunk(%q) = %v, 期望 %v", raw, err, want)
	}
}

func verifyReadDirHardlinkAndOversized(t *testing.T, ctx context.Context) {
	t.Helper()
	emptyCli, _ := openStubSFTPClient(t, stubSFTPServerOpts{emptyReadDirOnce: true}, sftp.Config{})
	if _, err := emptyCli.ReadDir(ctx, mustParseRemotePath(t, "/")); !errors.Is(err, ports.ErrCorruptData) {
		_ = emptyCli.Close()
		t.Fatalf("空批次 ReadDir = %v, 期望 ErrCorruptData", err)
	}
	_ = emptyCli.Close()

	hlCli, _ := openStubSFTPClient(t, stubSFTPServerOpts{emitDevIno: true, failHardlinkUnsupported: true}, sftp.Config{})
	if err := hlCli.MkdirAll(ctx, mustParseRemotePath(t, "/hl"), 0o755); err != nil {
		_ = hlCli.Close()
		t.Fatalf("MkdirAll: %v", err)
	}
	ncSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, NoClobber: true, AtomicRename: true})
	if _, err := hlCli.WriteFileAtomic(ctx, mustParseRemotePath(t, "/hl/one.txt"), ncSpec, strings.NewReader("ok")); err != nil {
		_ = hlCli.Close()
		t.Fatalf("hardlink OP_UNSUPPORTED 回退 RENAME 应成功: %v", err)
	}
	_ = hlCli.Close()

	overCli, overSrv := openStubSFTPClient(t, stubSFTPServerOpts{oversizedRead: true}, sftp.Config{})
	overSrv.putRegularFile("/over.txt", []byte("0123456789"))
	var dst bytes.Buffer
	if _, err := overCli.ReadChunk(ctx, mustParseRemotePath(t, "/over.txt"), 0, &dst, 4); !errors.Is(err, ports.ErrCorruptData) {
		_ = overCli.Close()
		t.Fatalf("超长 SSH_FXP_DATA ReadChunk = %v, 期望 ErrCorruptData", err)
	}
	_ = overCli.Close()
}

func TestSFTP_PostCommitHardlinkCleanupAndPostRemoveRenameErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("HardlinkNoClobberIgnoresPostCommitRemoveFailure", func(t *testing.T) {
		for _, code := range []uint32{fxPermDenied, fxNoSuchFile} {
			verifyHardlinkPostCommitRemoveIgnored(t, ctx, code)
		}
	})

	t.Run("FallbackOverwritePostRemoveRenameFailureNotMisclassifiedAsNotApplied", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			code     uint32
			forbidIs error
		}{
			{name: "permission_denied", code: fxPermDenied, forbidIs: ports.ErrPermissionDenied},
			{name: "not_found", code: fxNoSuchFile, forbidIs: ports.ErrNotFound},
		} {
			t.Run(tc.name, func(t *testing.T) {
				verifyPostRemoveRenameOpaqueErr(t, ctx, tc.code, tc.forbidIs)
			})
		}
	})

	t.Run("PostApplyNoClobberFailureNotMisclassifiedAsAlreadyExists", func(t *testing.T) {
		verifyPostApplyNoClobberNotAlreadyExists(t, ctx)
	})
}

func verifyPostApplyNoClobberNotAlreadyExists(t *testing.T, ctx context.Context) {
	t.Helper()
	ncRename, err := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: true})
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: hardlink applied (dst shares src dev/ino) yet returned FX_FAILURE -> must NOT map to ErrAlreadyExists.
	cliHL, srvHL := openStubSFTPClient(t, stubSFTPServerOpts{
		emitDevIno:             true,
		failAfterApplyHardlink: true,
	}, sftp.Config{})
	defer func() { _ = cliHL.Close() }()
	if err := cliHL.MkdirAll(ctx, mustParseRemotePath(t, "/posthl"), 0o755); err != nil {
		t.Fatal(err)
	}
	srvHL.putRegularFile("/posthl/stage.part", []byte("payload"))
	err = cliHL.RenameAtomic(ctx, mustParseRemotePath(t, "/posthl/stage.part"), mustParseRemotePath(t, "/posthl/dst.bin"), ncRename)
	if err == nil || errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("post-apply hardlink failure must return opaque error (never ErrAlreadyExists), got %v", err)
	}

	// Case 2: fxpRename applied (src moved to dst, src gone) yet returned FX_FAILURE -> must NOT map to ErrAlreadyExists.
	cliRen, srvRen := openStubSFTPClient(t, stubSFTPServerOpts{
		disableHardlnk:       true,
		failAfterApplyRename: true,
	}, sftp.Config{})
	defer func() { _ = cliRen.Close() }()
	if err := cliRen.MkdirAll(ctx, mustParseRemotePath(t, "/postren"), 0o755); err != nil {
		t.Fatal(err)
	}
	srvRen.putRegularFile("/postren/stage.part", []byte("payload"))
	err = cliRen.RenameAtomic(ctx, mustParseRemotePath(t, "/postren/stage.part"), mustParseRemotePath(t, "/postren/dst.bin"), ncRename)
	if err == nil || errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("post-apply fxpRename failure must return opaque error (never ErrAlreadyExists), got %v", err)
	}
}

func verifyHardlinkPostCommitRemoveIgnored(t *testing.T, ctx context.Context, code uint32) {
	t.Helper()
	cli, srv := openStubSFTPClient(t, stubSFTPServerOpts{
		emitDevIno:       true,
		failRemoveStatus: code,
	}, sftp.Config{})
	defer func() { _ = cli.Close() }()

	if err := cli.MkdirAll(ctx, mustParseRemotePath(t, "/hlcommit"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	srv.putRegularFile("/hlcommit/stage.part", []byte("committed-payload"))
	ncRename, err := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: true})
	if err != nil {
		t.Fatalf("NewRemoteRenameSpec: %v", err)
	}
	if err := cli.RenameAtomic(ctx, mustParseRemotePath(t, "/hlcommit/stage.part"), mustParseRemotePath(t, "/hlcommit/final.bin"), ncRename); err != nil {
		t.Fatalf("hardlink 成功后 removeQuiet 失败(code=%d) 不得反向把提交判为失败: %v", code, err)
	}
	var got bytes.Buffer
	if _, err := cli.ReadChunk(ctx, mustParseRemotePath(t, "/hlcommit/final.bin"), 0, &got, int64(len("committed-payload"))); err != nil {
		t.Fatalf("读取已提交目标失败: %v", err)
	}
	if got.String() != "committed-payload" {
		t.Fatalf("目标内容失配: got=%q", got.String())
	}

	ncWrite, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, NoClobber: true, AtomicRename: true})
	if err != nil {
		t.Fatalf("NewRemoteWriteSpec: %v", err)
	}
	st, err := cli.WriteFileAtomic(ctx, mustParseRemotePath(t, "/hlcommit/write.bin"), ncWrite, strings.NewReader("atomic-data"))
	if err != nil {
		t.Fatalf("WriteFileAtomic(NoClobber) hardlink 成功后 removeQuiet 失败(code=%d) 不得失败: %v", code, err)
	}
	if st.Size() != int64(len("atomic-data")) {
		t.Fatalf("WriteFileAtomic 返回 stat 大小异常: %d", st.Size())
	}
}

func verifyPostRemoveRenameOpaqueErr(t *testing.T, ctx context.Context, code uint32, forbidIs error) {
	t.Helper()
	cli, srv := openStubSFTPClient(t, stubSFTPServerOpts{
		disablePosix:           true,
		failSecondRenameStatus: code,
	}, sftp.Config{})
	defer func() { _ = cli.Close() }()

	if err := cli.MkdirAll(ctx, mustParseRemotePath(t, "/ov"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	srv.putRegularFile("/ov/stage.part", []byte("new-version"))
	srv.putRegularFile("/ov/final.bin", []byte("old-version"))
	owSpec, err := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: false})
	if err != nil {
		t.Fatalf("NewRemoteRenameSpec: %v", err)
	}
	err = cli.RenameAtomic(ctx, mustParseRemotePath(t, "/ov/stage.part"), mustParseRemotePath(t, "/ov/final.bin"), owSpec)
	if err == nil {
		t.Fatal("Remove(dst) 后二次 RENAME 失败必须返回非 nil 错误")
	}
	if errors.Is(err, forbidIs) {
		t.Fatalf("Remove(dst) 已破坏远端目标后二次 RENAME 失败不得解包为干净 NotApplied 哨兵 %v，实际=%v", forbidIs, err)
	}
}

type noClobberFailureMode int

const (
	ncFailSameDevIno noClobberFailureMode = iota
	ncFailZeroDevIno
	ncFailMissingDevIno
	ncFailSrcRecreatedWithOrigAtDst
	ncFailSrcAndDstBothReplaced
	ncFailSrcMissingDevInoBeforeOp
	ncFailDistinctConflict
)

type noClobberEntryMode int

const (
	ncEntryRenameRegularFallback noClobberEntryMode = iota
	ncEntryRenameRegularHardlink
	ncEntryWriteAtomicFallback
	ncEntryWriteAtomicHardlink
	ncEntryRenameDir
	ncEntryRenameSymlink
)

type hookedStubSFTPServer struct {
	base     *stubSFTPServer
	onPacket func(s *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool)
}

func (h *hookedStubSFTPServer) serve(rw io.ReadWriteCloser) {
	defer func() { _ = rw.Close() }()
	pktType, body, err := readTestPkt(rw)
	if err != nil || pktType != fxpInit || len(body) < 4 {
		return
	}
	if err := h.base.writeVersion(rw); err != nil {
		return
	}
	for {
		pktType, body, err = readTestPkt(rw)
		if err != nil || len(body) < 4 {
			return
		}
		reqID := binary.BigEndian.Uint32(body[:4])
		respType, respBody, handled := h.dispatch(pktType, reqID, body[4:])
		if !handled {
			respType, respBody = h.base.dispatch(pktType, reqID, body[4:])
		}
		if err := writeTestPkt(rw, respType, respBody); err != nil {
			return
		}
	}
}

func (h *hookedStubSFTPServer) dispatch(pktType byte, reqID uint32, body []byte) (byte, []byte, bool) {
	if h.onPacket == nil {
		return 0, nil, false
	}
	return h.onPacket(h.base, pktType, reqID, body)
}

func openHookedStubSFTPClient(
	t *testing.T,
	opts stubSFTPServerOpts,
	onPacket func(s *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool),
) (*sftp.Client, *stubSFTPServer) {
	t.Helper()
	srv := newStubSFTPServer(opts)
	hooked := &hookedStubSFTPServer{base: srv, onPacket: onPacket}
	cliConn, srvConn := net.Pipe()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	done := make(chan struct{})
	if err := n.Go(func(context.Context) error {
		defer close(done)
		hooked.serve(srvConn)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	rw := &syncCloseRWC{ReadWriteCloser: cliConn, done: done, nursery: &concNurseryCloser{closeFn: n.Close}}
	cli, err := sftp.OpenStream(context.Background(), rw, sftp.Config{})
	if err != nil {
		_ = rw.Close()
		t.Fatalf("OpenStream: %v", err)
	}
	return cli, srv
}

func parseNoClobberCommitPaths(pktType byte, body []byte) (string, string, bool) {
	payload := body
	if pktType == fxpExtended {
		extName, rest, ok := readTestStr(body)
		if !ok || extName != "hardlink@openssh.com" {
			return "", "", false
		}
		payload = rest
	} else if pktType != fxpRename {
		return "", "", false
	}
	oldRaw, rest, ok1 := readTestStr(payload)
	newRaw, _, ok2 := readTestStr(rest)
	if !ok1 || !ok2 {
		return "", "", false
	}
	return path.Clean("/" + strings.TrimPrefix(oldRaw, "/")), path.Clean("/" + strings.TrimPrefix(newRaw, "/")), true
}

func cloneNodeWithIno(orig *memSFTPNode, data string, dev, ino uint64) *memSFTPNode {
	return &memSFTPNode{
		kind:   orig.kind,
		perm:   orig.perm,
		data:   []byte(data),
		target: orig.target,
		atime:  orig.atime,
		mtime:  orig.mtime,
		dev:    dev,
		ino:    ino,
	}
}

func applyNoClobberCommitMutation(s *stubSFTPServer, oldC, newC string, mode noClobberFailureMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	orig := s.nodes[oldC]
	if orig == nil {
		return
	}
	switch mode {
	case ncFailSameDevIno, ncFailZeroDevIno:
		s.nodes[newC] = orig
	case ncFailMissingDevIno:
		s.nodes[newC] = cloneNodeWithIno(orig, "peer-dst", orig.dev, orig.ino+500)
	case ncFailSrcRecreatedWithOrigAtDst:
		s.nodes[newC] = orig
		s.nodes[oldC] = cloneNodeWithIno(orig, "recreated-src", orig.dev, orig.ino+200)
	case ncFailSrcAndDstBothReplaced:
		s.nodes[oldC] = cloneNodeWithIno(orig, "recreated-src", orig.dev, orig.ino+200)
		s.nodes[newC] = cloneNodeWithIno(orig, "other-dst", orig.dev, orig.ino+300)
	case ncFailSrcMissingDevInoBeforeOp, ncFailDistinctConflict:
		s.nodes[newC] = cloneNodeWithIno(orig, "existing-dst", orig.dev, orig.ino+300)
	}
}

func zeroOpenedStubNode(s *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool) {
	rt, rb := s.dispatch(pktType, reqID, body)
	raw, _, ok := readTestStr(body)
	if !ok {
		return rt, rb, true
	}
	clean := path.Clean("/" + strings.TrimPrefix(raw, "/"))
	s.mu.Lock()
	if nd := s.nodes[clean]; nd != nil {
		nd.dev, nd.ino = 0, 0
	}
	s.mu.Unlock()
	return rt, rb, true
}

func buildNoClobberHook(mode noClobberFailureMode, dstClean string) func(*stubSFTPServer, byte, uint32, []byte) (byte, []byte, bool) {
	var commitFired bool
	return func(s *stubSFTPServer, pktType byte, reqID uint32, body []byte) (byte, []byte, bool) {
		if oldC, newC, ok := parseNoClobberCommitPaths(pktType, body); ok {
			commitFired = true
			if mode == ncFailSrcMissingDevInoBeforeOp {
				s.mu.Lock()
				s.opts.emitDevIno = true
				s.mu.Unlock()
			}
			applyNoClobberCommitMutation(s, oldC, newC, mode)
			rt, rb := buildStatusPkt(reqID, fxFailure, "injected no-clobber failure")
			return rt, rb, true
		}
		if commitFired {
			return 0, nil, false
		}
		if mode == ncFailZeroDevIno && pktType == fxpOpen {
			return zeroOpenedStubNode(s, pktType, reqID, body)
		}
		if mode == ncFailSrcMissingDevInoBeforeOp && pktType == fxpLstat {
			if raw, _, ok := readTestStr(body); ok && path.Clean("/"+strings.TrimPrefix(raw, "/")) != dstClean {
				s.mu.Lock()
				s.opts.emitDevIno = false
				s.mu.Unlock()
			}
		}
		return 0, nil, false
	}
}

func seedNoClobberSource(t *testing.T, ctx context.Context, cli *sftp.Client, srv *stubSFTPServer, entry noClobberEntryMode, zeroDevIno bool) {
	t.Helper()
	if err := cli.MkdirAll(ctx, mustParseRemotePath(t, "/nc"), 0o755); err != nil {
		t.Fatalf("MkdirAll(/nc): %v", err)
	}
	switch entry {
	case ncEntryRenameRegularFallback, ncEntryRenameRegularHardlink:
		srv.putRegularFile("/nc/src", []byte("payload"))
	case ncEntryRenameDir:
		if err := cli.MkdirAll(ctx, mustParseRemotePath(t, "/nc/src"), 0o755); err != nil {
			t.Fatalf("MkdirAll(/nc/src): %v", err)
		}
	case ncEntryRenameSymlink:
		srv.putSymlink("/nc/src", "/nc/target")
	case ncEntryWriteAtomicFallback, ncEntryWriteAtomicHardlink:
		return
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if nd := srv.nodes["/nc/src"]; nd != nil {
		if zeroDevIno {
			nd.dev, nd.ino = 0, 0
		} else {
			nd.dev, nd.ino = 7, 101
		}
	}
}

func runNoClobberFailureCase(t *testing.T, ctx context.Context, entry noClobberEntryMode, mode noClobberFailureMode, wantAlreadyExists bool) {
	t.Helper()
	opts := stubSFTPServerOpts{
		emitDevIno:     mode != ncFailMissingDevIno && mode != ncFailSrcMissingDevInoBeforeOp,
		disableHardlnk: entry != ncEntryRenameRegularHardlink && entry != ncEntryWriteAtomicHardlink,
		disablePosix:   true,
	}
	cli, srv := openHookedStubSFTPClient(t, opts, buildNoClobberHook(mode, "/nc/dst"))
	defer func() { _ = cli.Close() }()
	seedNoClobberSource(t, ctx, cli, srv, entry, mode == ncFailZeroDevIno)

	err := invokeNoClobberEntry(t, ctx, cli, entry)
	assertNoClobberFailureErr(t, err, wantAlreadyExists)
}

func invokeNoClobberEntry(t *testing.T, ctx context.Context, cli *sftp.Client, entry noClobberEntryMode) error {
	t.Helper()
	if entry == ncEntryWriteAtomicFallback || entry == ncEntryWriteAtomicHardlink {
		ws, sErr := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, NoClobber: true, AtomicRename: true})
		if sErr != nil {
			t.Fatal(sErr)
		}
		_, err := cli.WriteFileAtomic(ctx, mustParseRemotePath(t, "/nc/dst"), ws, strings.NewReader("payload"))
		return err
	}
	rs, sErr := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: true})
	if sErr != nil {
		t.Fatal(sErr)
	}
	return cli.RenameAtomic(ctx, mustParseRemotePath(t, "/nc/src"), mustParseRemotePath(t, "/nc/dst"), rs)
}

func assertNoClobberFailureErr(t *testing.T, err error, wantAlreadyExists bool) {
	t.Helper()
	if err == nil {
		t.Fatal("expected non-nil error on injected FX_FAILURE")
	}
	if wantAlreadyExists {
		if !errors.Is(err, ports.ErrAlreadyExists) {
			t.Fatalf("expected ports.ErrAlreadyExists, got %v", err)
		}
		return
	}
	if errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("expected opaque FX_FAILURE error, must not map to ports.ErrAlreadyExists: %v", err)
	}
	if unwrapped := errors.Unwrap(err); unwrapped != nil {
		t.Fatalf("expected opaque error with nil Unwrap(), got %v (unwrapped=%v)", err, unwrapped)
	}
}

func TestSFTP_NoClobberFXFailureFailClosedOnDevInoAndSrcAnchor(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	entries := []struct {
		name string
		mode noClobberEntryMode
	}{
		{name: "commitNoClobber_rename_regular", mode: ncEntryRenameRegularFallback},
		{name: "commitNoClobber_write_atomic", mode: ncEntryWriteAtomicFallback},
		{name: "commitNoClobber_write_atomic_hardlink", mode: ncEntryWriteAtomicHardlink},
		{name: "commitNoClobber_hardlink_regular", mode: ncEntryRenameRegularHardlink},
		{name: "renameNoClobber_dir", mode: ncEntryRenameDir},
		{name: "renameNoClobber_symlink", mode: ncEntryRenameSymlink},
	}
	cases := []struct {
		name              string
		mode              noClobberFailureMode
		wantAlreadyExists bool
	}{
		{name: "same_dev_ino_opaque", mode: ncFailSameDevIno},
		{name: "synthetic_zero_dev_ino_opaque", mode: ncFailZeroDevIno},
		{name: "missing_dev_ino_opaque", mode: ncFailMissingDevIno},
		{name: "src_recreated_orig_at_dst_opaque", mode: ncFailSrcRecreatedWithOrigAtDst},
		{name: "src_and_dst_both_replaced_opaque", mode: ncFailSrcAndDstBothReplaced},
		{name: "src_missing_dev_ino_before_op_opaque", mode: ncFailSrcMissingDevInoBeforeOp},
		{name: "distinct_conflict_already_exists", mode: ncFailDistinctConflict, wantAlreadyExists: true},
	}
	for _, entry := range entries {
		for _, tc := range cases {
			t.Run(entry.name+"/"+tc.name, func(t *testing.T) {
				runNoClobberFailureCase(t, ctx, entry.mode, tc.mode, tc.wantAlreadyExists)
			})
		}
	}
}
