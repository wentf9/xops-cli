package sftp_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/ports"
)

func openStubClient(t *testing.T, opts stubSFTPServerOpts) (*sftp.Client, *stubSFTPServer) {
	t.Helper()
	srv := newStubSFTPServer(opts)
	cR, sW := io.Pipe()
	sR, cW := io.Pipe()
	clientRW := &pipePairRWC{r: cR, w: cW}
	serverRW := &pipePairRWC{r: sR, w: sW}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(context.Context) error {
		srv.serve(serverRW)
		return nil
	}); err != nil {
		_ = n.Close()
		t.Fatalf("Nursery.Go: %v", err)
	}
	c, err := sftp.OpenStream(context.Background(), clientRW, sftp.Config{})
	if err != nil {
		_ = clientRW.Close()
		_ = n.Close()
		t.Fatalf("OpenStream: %v", err)
	}
	t.Cleanup(func() {
		_ = c.Close()
		_ = n.Close()
	})
	return c, srv
}

type pipePairRWC struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipePairRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipePairRWC) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipePairRWC) Close() error {
	_ = p.w.Close()
	return p.r.Close()
}

func TestSFTP_StatVFS_HappyFallbackOverflowAndErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	root := mustParseRemotePath(t, "/")

	t.Run("HappyPathAndReadOnlyFlag", func(t *testing.T) { assertStatVFSHappy(t, ctx, root) })
	t.Run("FallbackToBSizeWhenFrsizeZero", func(t *testing.T) { assertStatVFSFallbackBSize(t, ctx, root) })
	t.Run("OverflowSaturatesToMaxUint64", func(t *testing.T) { assertStatVFSOverflow(t, ctx, root) })
	t.Run("UnsupportedExtensionAndWrongVersion", func(t *testing.T) { assertStatVFSUnsupported(t, ctx, root) })
	t.Run("MalformedAndLifecycleGuards", func(t *testing.T) { assertStatVFSMalformedAndClosed(t, ctx, root) })
}

func assertStatVFSHappy(t *testing.T, ctx context.Context, root pathalg.RemotePath) {
	t.Helper()
	reply := [11]uint64{8192, 4096, 1000, 400, 300, 500, 250, 200, 99, 0x1, 255}
	c, _ := openStubClient(t, stubSFTPServerOpts{statVFSReply: &reply})
	st, err := c.StatVFS(ctx, root)
	if err != nil {
		t.Fatalf("StatVFS: %v", err)
	}
	if !st.IsValid() || st.BlockSize() != 4096 || st.TotalBytes() != 1000*4096 ||
		st.FreeBytes() != 400*4096 || st.AvailableBytes() != 300*4096 ||
		st.TotalInodes() != 500 || st.FreeInodes() != 250 || st.AvailableInodes() != 200 ||
		!st.ReadOnly() || st.NameMax() != 255 {
		t.Fatalf("StatVFS 字段不符: block=%d total=%d free=%d avail=%d ro=%v",
			st.BlockSize(), st.TotalBytes(), st.FreeBytes(), st.AvailableBytes(), st.ReadOnly())
	}
}

func assertStatVFSFallbackBSize(t *testing.T, ctx context.Context, root pathalg.RemotePath) {
	t.Helper()
	reply := [11]uint64{16384, 0, 10, 6, 5, 0, 0, 0, 0, 0, 255}
	c, _ := openStubClient(t, stubSFTPServerOpts{statVFSReply: &reply})
	st, err := c.StatVFS(ctx, root)
	if err != nil {
		t.Fatalf("StatVFS fallback: %v", err)
	}
	if st.BlockSize() != 16384 || st.TotalBytes() != 163840 || st.AvailableBytes() != 81920 || st.ReadOnly() {
		t.Fatalf("f_frsize=0 回退 f_bsize 失败: block=%d total=%d avail=%d", st.BlockSize(), st.TotalBytes(), st.AvailableBytes())
	}
}

func assertStatVFSOverflow(t *testing.T, ctx context.Context, root pathalg.RemotePath) {
	t.Helper()
	reply := [11]uint64{4096, 4096, math.MaxUint64 / 2, math.MaxUint64 / 4, math.MaxUint64 / 8, 0, 0, 0, 0, 0, 255}
	c, _ := openStubClient(t, stubSFTPServerOpts{statVFSReply: &reply})
	st, err := c.StatVFS(ctx, root)
	if err != nil {
		t.Fatalf("StatVFS overflow: %v", err)
	}
	if st.TotalBytes() != math.MaxUint64 || st.FreeBytes() != math.MaxUint64 || st.AvailableBytes() != math.MaxUint64 {
		t.Fatalf("溢出未饱和至 MaxUint64: total=%d free=%d avail=%d", st.TotalBytes(), st.FreeBytes(), st.AvailableBytes())
	}
}

func assertStatVFSUnsupported(t *testing.T, ctx context.Context, root pathalg.RemotePath) {
	t.Helper()
	cNoExt, _ := openStubClient(t, stubSFTPServerOpts{disableStatVFS: true})
	if _, err := cNoExt.StatVFS(ctx, root); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("无 statvfs 扩展期望 ErrUnsupported，实际 %v", err)
	}
	cV1, _ := openStubClient(t, stubSFTPServerOpts{statVFSVersion: "1"})
	if _, err := cV1.StatVFS(ctx, root); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("statvfs v1 期望 ErrUnsupported，实际 %v", err)
	}
	cStatus, _ := openStubClient(t, stubSFTPServerOpts{statVFSStatus: fxUnsupported})
	if _, err := cStatus.StatVFS(ctx, root); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("服务端返 FX_OP_UNSUPPORTED 期望 ErrUnsupported，实际 %v", err)
	}
	if _, err := cStatus.StatVFS(ctx, mustParseRemotePath(t, "/missing")); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("服务端状态码映射异常: %v", err)
	}
}

func assertStatVFSMalformedAndClosed(t *testing.T, ctx context.Context, root pathalg.RemotePath) {
	t.Helper()
	zeroBlocks := [11]uint64{0, 0, 100, 50, 50, 0, 0, 0, 0, 0, 255}
	cases := []struct {
		name string
		opts stubSFTPServerOpts
	}{
		{"truncated", stubSFTPServerOpts{statVFSRawReply: make([]byte, 80)}},
		{"oversized", stubSFTPServerOpts{statVFSRawReply: make([]byte, 96)}},
		{"zero_block_size", stubSFTPServerOpts{statVFSReply: &zeroBlocks}},
		{"wrong_packet_type", stubSFTPServerOpts{statVFSReplyPktType: fxpAttrs}},
		{"status_fx_ok_fail_closed", stubSFTPServerOpts{statVFSStatusOK: true}},
	}
	for _, tc := range cases {
		c, _ := openStubClient(t, tc.opts)
		st, err := c.StatVFS(ctx, root)
		if !errors.Is(err, ports.ErrCorruptData) || st.IsValid() {
			t.Fatalf("%s 期望 ErrCorruptData 且零值结果，实际 st=%+v err=%v", tc.name, st, err)
		}
	}

	c, _ := openStubClient(t, stubSFTPServerOpts{})
	if _, err := c.StatVFS(ctx, mustParseRemotePath(t, "/does-not-exist")); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("不存在路径期望 ErrNotFound，实际 %v", err)
	}
	var nilCtx context.Context
	if _, err := c.StatVFS(nilCtx, root); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际 %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.StatVFS(canceledCtx, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 期望 context.Canceled，实际 %v", err)
	}
	var invalidPath pathalg.RemotePath
	if _, err := c.StatVFS(ctx, invalidPath); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("无效路径期望 ErrInvalidArgument，实际 %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := c.StatVFS(ctx, root); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("关闭后 StatVFS 期望 ErrClosed，实际 %v", err)
	}
}

func TestOpenPrivilegedRemoteFS_PersistentMultiOp_AndBoundedClose(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	rfsOpener, _ := sftp.NewPrivilegedRemoteFSOpener(esc, sftp.Config{})
	sftpReq := mustSFTPStreamReq(t)

	var zeroOpener sftp.PrivilegedRemoteFSOpener
	if _, err := zeroOpener.OpenPrivilegedRemoteFS(ctx, &privSFTPOpener{}, sftpReq, nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Opener 期望 ErrInvalidArgument，实际 %v", err)
	}

	srv := newStubSFTPServer(stubSFTPServerOpts{emitDevIno: true})
	srv.putRegularFile("/root-cfg.txt", []byte("initial-secret-config"))
	opener := &privSFTPOpener{cfg: privSFTPStubConfig{
		requirePass:      true,
		expectedPass:     "owned-root-pass",
		motdNoise:        "banner before ready\n",
		stderrBurstBytes: 128 * 1024,
		sftpSrv:          srv,
	}}

	openCtx, cancelOpen := context.WithCancel(ctx)
	var rfs ports.RemoteFSPort
	err := secret.WithBytes([]byte("owned-root-pass"), func(pwd *secret.SecretBox) error {
		var openErr error
		rfs, openErr = rfsOpener.OpenPrivilegedRemoteFS(openCtx, opener, sftpReq, pwd)
		return openErr
	})
	if err != nil {
		cancelOpen()
		t.Fatalf("OpenPrivilegedRemoteFS: %v", err)
	}
	defer func() { _ = rfs.Close() }()
	cancelOpen()

	root := mustParseRemotePath(t, "/")
	target := mustParseRemotePath(t, "/root-cfg.txt")
	written := mustParseRemotePath(t, "/owned-written.txt")
	lim, _ := ports.NewReadLimits(1024 * 1024)
	ws, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})

	if err := verifyPrivilegedSFTPReadWrite(t, ctx, rfs, target, written, lim, ws); err != nil {
		_ = rfs.Close()
		t.Fatalf("常驻提权 SFTP 读写失败: %v", err)
	}
	vfs, err := rfs.StatVFS(ctx, root)
	if err != nil || !vfs.IsValid() || vfs.BlockSize() != 4096 {
		_ = rfs.Close()
		t.Fatalf("常驻提权 SFTP StatVFS = (%v, %v)", vfs, err)
	}
	if err := rfs.Close(); err != nil {
		t.Fatalf("首次 Close 失败: %v", err)
	}
	if err := rfs.Close(); err != nil {
		t.Fatalf("幂等二次 Close 失败: %v", err)
	}
	if _, err := rfs.Stat(ctx, root); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("关闭后 Stat 期望 ErrClosed，实际 %v", err)
	}

	assertOwnedPrivilegedRemoteFSBlackholeClose(t, ctx, rfsOpener)
}

func assertOwnedPrivilegedRemoteFSBlackholeClose(
	t *testing.T,
	ctx context.Context,
	rfsOpener *sftp.PrivilegedRemoteFSOpener,
) {
	t.Helper()
	sftpReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	opener := &privSFTPOpener{cfg: privSFTPStubConfig{
		customPostReady: func(sCtx context.Context, br *bufio.Reader, outW, _ io.Writer) {
			srv := newStubSFTPServer(stubSFTPServerOpts{disableLimits: true})
			if pt, _, err := readTestPkt(br); err != nil || pt != fxpInit {
				return
			}
			_ = srv.writeVersion(outW)
			<-sCtx.Done()
		},
	}}
	rfs, err := rfsOpener.OpenPrivilegedRemoteFS(ctx, opener, sftpReq, nil)
	if err != nil {
		t.Fatalf("OpenPrivilegedRemoteFS blackhole: %v", err)
	}
	start := time.Now()
	if err := rfs.Close(); err != nil {
		t.Fatalf("黑洞对端 Close 应优雅收敛返回 nil，实际 %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("黑洞对端 Close 耗时 %v，看门狗未生效", elapsed)
	}
}

func TestOpenPrivilegedRemoteFS_WrongModeAndOpenErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	rfsOpener, _ := sftp.NewPrivilegedRemoteFSOpener(esc, sftp.Config{})

	shellReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	if _, err := rfsOpener.OpenPrivilegedRemoteFS(ctx, &privSFTPOpener{}, shellReq, nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("InteractiveShell 模式期望 ErrInvalidArgument，实际 %v", err)
	}
	sftpReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	corruptOpener := &privSFTPOpener{cfg: privSFTPStubConfig{
		customPostReady: func(_ context.Context, br *bufio.Reader, outW, _ io.Writer) {
			_, _, _ = readTestPkt(br)
			_, _ = outW.Write([]byte{0x7f, 0xff, 0xff, 0xff})
		},
	}}
	if _, err := rfsOpener.OpenPrivilegedRemoteFS(ctx, corruptOpener, sftpReq, nil); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("损坏版本包期望 ErrCorruptData，实际 %v", err)
	}
	if _, err := rfsOpener.OpenPrivilegedRemoteFS(ctx, nil, sftpReq, nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil opener 期望 ErrInvalidArgument，实际 %v", err)
	}
	var nilCtx context.Context
	if _, err := rfsOpener.OpenPrivilegedRemoteFS(nilCtx, &privSFTPOpener{}, sftpReq, nil); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际 %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := rfsOpener.OpenPrivilegedRemoteFS(canceledCtx, &privSFTPOpener{}, sftpReq, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 期望 context.Canceled，实际 %v", err)
	}
}
