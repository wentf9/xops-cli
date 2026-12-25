package sftp_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

var _ ports.PrivilegedRemoteFSPort = (*sftp.PrivilegedRemoteFSOpener)(nil)

func findPrivSFTPPrompt(cmd string) string {
	if m := regexp.MustCompile(`\[xops-priv-prompt-(?:'')?([0-9a-f]{32})\]`).FindStringSubmatch(cmd); len(m) == 2 {
		return "[xops-priv-prompt-" + m[1] + "]"
	}
	return ""
}

func findPrivSFTPReadyHex(cmd string) (string, bool) {
	m := regexp.MustCompile(`XOPS_PRIV_SFTP_READY:%s\\n[^0-9a-f]+([0-9a-f]{32})`).FindStringSubmatch(cmd)
	if len(m) != 2 {
		return "", false
	}
	return m[1], true
}

func findPrivShellReadyTok(cmd string) string {
	if m := regexp.MustCompile(`\[xops-priv-ready-%s\][^0-9a-f]+([0-9a-f]{32})`).FindStringSubmatch(cmd); len(m) == 2 {
		return "[xops-priv-ready-" + m[1] + "]"
	}
	return regexp.MustCompile(`\[xops-priv-ready-[0-9a-f]{32}\]`).FindString(cmd)
}

type privSFTPStubConfig struct {
	requirePass       bool
	expectedPass      string
	motdNoise         string
	stderrBurstBytes  int
	blackholeAfterReq int
	sftpSrv           *stubSFTPServer
	customPostReady   func(ctx context.Context, br *bufio.Reader, outW, errW io.Writer)
}

type privSFTPOpener struct {
	cfg privSFTPStubConfig
}

func (o *privSFTPOpener) OpenSession(context.Context) (ports.RemoteSession, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	return &privSFTPSession{
		cfg:    o.cfg,
		inR:    inR,
		inW:    inW,
		outR:   outR,
		outW:   outW,
		errR:   errR,
		errW:   errW,
		doneCh: make(chan struct{}),
	}, nil
}

type privSFTPSession struct {
	cfg       privSFTPStubConfig
	inR       *io.PipeReader
	inW       *io.PipeWriter
	outR      *io.PipeReader
	outW      *io.PipeWriter
	errR      *io.PipeReader
	errW      *io.PipeWriter
	nursery   *conc.Nursery
	cancel    context.CancelFunc
	doneCh    chan struct{}
	mu        sync.Mutex
	outcome   execution.ExecutionOutcome
	waitErr   error
	closeOnce sync.Once
	closed    atomic.Bool
}

func (s *privSFTPSession) StdinPipe() (io.WriteCloser, error) { return s.inW, nil }
func (s *privSFTPSession) StdoutPipe() (io.Reader, error)     { return s.outR, nil }
func (s *privSFTPSession) StderrPipe() (io.Reader, error)     { return s.errR, nil }

func (s *privSFTPSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	rawCmd, err := cmd.RenderCommand()
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		cancel()
		return err
	}
	s.nursery = n
	return n.Go(func(context.Context) error {
		defer close(s.doneCh)
		defer func() {
			_ = s.outW.Close()
			_ = s.errW.Close()
			_ = s.inR.Close()
		}()
		code := s.serve(runCtx, rawCmd, streams)
		out, oErr := execution.NewOutcomeCompleted(execution.NewExitCode(int32(code)), false)
		s.mu.Lock()
		s.outcome = out
		s.waitErr = oErr
		s.mu.Unlock()
		return nil
	})
}

func (s *privSFTPSession) serve(ctx context.Context, cmd string, streams ports.ExecStreams) int {
	br := bufio.NewReader(s.inR)
	if streams.PTY.IsSome() {
		return s.serveInteractiveShell(ctx, cmd, br)
	}
	return s.serveSFTP(ctx, cmd, br)
}

func (s *privSFTPSession) serveInteractiveShell(ctx context.Context, cmd string, br *bufio.Reader) int {
	promptTok := findPrivSFTPPrompt(cmd)
	readyTok := findPrivShellReadyTok(cmd)
	if s.cfg.requirePass {
		_, _ = io.WriteString(s.outW, promptTok)
		line, err := br.ReadString('\n')
		if err != nil || strings.TrimRight(line, "\r\n") != s.cfg.expectedPass {
			_, _ = io.WriteString(s.outW, "Sorry, try again.\n")
			return 1
		}
	}
	_, _ = io.WriteString(s.outW, readyTok)
	<-ctx.Done()
	return 0
}

func (s *privSFTPSession) serveSFTP(ctx context.Context, cmd string, br *bufio.Reader) int {
	readyHex, ok := findPrivSFTPReadyHex(cmd)
	if !ok {
		return 1
	}
	if s.cfg.motdNoise != "" {
		_, _ = io.WriteString(s.outW, s.cfg.motdNoise)
	}
	if s.cfg.requirePass {
		if err := s.verifySFTPPass(findPrivSFTPPrompt(cmd), br); err != nil {
			return 1
		}
	}
	if _, err := io.WriteString(s.errW, "XOPS_PRIV_SFTP_READY:"+readyHex+"\n"); err != nil {
		return 1
	}
	if _, err := io.WriteString(s.outW, "XOPS_PRIV_SFTP_READY:"+readyHex+"\n"); err != nil {
		return 1
	}
	s.runSFTPWithOptionalBurst(ctx, br)
	return 0
}

func (s *privSFTPSession) verifySFTPPass(promptTok string, br *bufio.Reader) error {
	if _, err := io.WriteString(s.errW, promptTok); err != nil {
		return err
	}
	line, err := br.ReadString('\n')
	if err != nil {
		_, _ = io.WriteString(s.errW, "Sorry, try again.\n")
		return err
	}
	if strings.TrimRight(line, "\r\n") != s.cfg.expectedPass {
		_, _ = io.WriteString(s.errW, "Sorry, try again.\n")
		return ports.ErrAuthFailed
	}
	return nil
}

func (s *privSFTPSession) runSFTPWithOptionalBurst(ctx context.Context, br *bufio.Reader) {
	if s.cfg.customPostReady != nil {
		s.cfg.customPostReady(ctx, br, s.outW, s.errW)
		return
	}
	srv := s.cfg.sftpSrv
	if srv == nil {
		srv = newStubSFTPServer(stubSFTPServerOpts{emitDevIno: true, blackholeAfter: s.cfg.blackholeAfterReq})
	}
	rw := &splitPipeRWC{r: br, w: s.outW}
	if s.cfg.stderrBurstBytes <= 0 {
		srv.serve(rw)
		return
	}
	_ = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error {
			writeStderrBurst(s.errW, s.cfg.stderrBurstBytes)
			return nil
		})
		srv.serve(rw)
		return nil
	})
}

func writeStderrBurst(w io.Writer, total int) {
	chunk := bytes.Repeat([]byte("E"), 4096)
	for rem := total; rem > 0; {
		wLen := min(len(chunk), rem)
		if _, err := w.Write(chunk[:wLen]); err != nil {
			return
		}
		rem -= wLen
	}
}

func (*privSFTPSession) StartShell(context.Context, ports.ExecStreams) error {
	return ports.ErrUnsupported
}
func (*privSFTPSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*privSFTPSession) Signal(context.Context, string) error                { return nil }

func (s *privSFTPSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-s.doneCh:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.outcome, s.waitErr
	case <-ctx.Done():
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseCanceled, "canceled", ctx.Err().Error())
		return out, ctx.Err()
	}
}

func (s *privSFTPSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		_ = s.inW.Close()
		_ = s.inR.Close()
		_ = s.outW.Close()
		_ = s.errW.Close()
		if s.nursery != nil {
			_ = s.nursery.Close()
		}
	})
	return nil
}

type splitPipeRWC struct {
	r io.Reader
	w io.Writer
}

func (p *splitPipeRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *splitPipeRWC) Write(b []byte) (int, error) { return p.w.Write(b) }
func (*splitPipeRWC) Close() error                  { return nil }

func TestPrivilegedRemoteFSOpener_TCK(t *testing.T) {
	tck.RunPrivilegedStreamSuite(t, tck.PrivilegedStreamFixture{
		RequirePassword: true,
		CorrectPassword: "tck-sftp-pass",
		WrongPassword:   "tck-wrong-pass",
		NewStreamPort: func(t *testing.T) (ports.PrivilegedStreamPort, ports.SessionOpener) {
			esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
			if err != nil {
				t.Fatalf("NewEscalator: %v", err)
			}
			return esc, &privSFTPOpener{cfg: privSFTPStubConfig{
				requirePass:  true,
				expectedPass: "tck-sftp-pass",
			}}
		},
		NewRemoteFSPort: func(t *testing.T) (ports.PrivilegedRemoteFSPort, ports.SessionOpener) {
			esc, err := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
			if err != nil {
				t.Fatalf("NewEscalator: %v", err)
			}
			rfsOpener, err := sftp.NewPrivilegedRemoteFSOpener(esc, sftp.Config{})
			if err != nil {
				t.Fatalf("NewPrivilegedRemoteFSOpener: %v", err)
			}
			return rfsOpener, &privSFTPOpener{cfg: privSFTPStubConfig{
				requirePass:  true,
				expectedPass: "tck-sftp-pass",
				motdNoise:    "MOTD banner before ready\n",
			}}
		},
	})
}

func TestPrivilegedRemoteFSOpener_WireSFTP_MOTD_StderrBurst_AndRevocation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sftpReq := mustSFTPStreamReq(t)
	assertInvalidAndZeroOpenerRejected(t, ctx, sftpReq)

	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	rfsOpener, _ := sftp.NewPrivilegedRemoteFSOpener(esc, sftp.Config{})
	srv := newStubSFTPServer(stubSFTPServerOpts{emitDevIno: true})
	srv.putRegularFile("/root-only.txt", []byte("initial-secret-config"))
	opener := &privSFTPOpener{cfg: privSFTPStubConfig{
		requirePass:      true,
		expectedPass:     "root-sftp-secret",
		motdNoise:        "*** Authorized access only ***\nPassword: fake-stdout-prompt\n",
		stderrBurstBytes: 256 * 1024,
		sftpSrv:          srv,
	}}

	target := mustParseRemotePath(t, "/root-only.txt")
	newFile := mustParseRemotePath(t, "/written-by-root.txt")
	lim, _ := ports.NewReadLimits(1024 * 1024)
	writeSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})

	var escaped ports.RemoteFSPort
	err := secret.WithBytes([]byte("root-sftp-secret"), func(pwd *secret.SecretBox) error {
		return rfsOpener.WithPrivilegedRemoteFS(ctx, opener, sftpReq, pwd, func(cbCtx context.Context, rfs ports.RemoteFSPort) error {
			escaped = rfs
			return verifyPrivilegedSFTPReadWrite(t, cbCtx, rfs, target, newFile, lim, writeSpec)
		})
	})
	if err != nil {
		t.Fatalf("WithPrivilegedRemoteFS 端到端失败: %v", err)
	}
	assertRevokedRemoteFS(t, ctx, escaped, target, lim, writeSpec)
}

func mustSFTPStreamReq(t *testing.T) ports.PrivilegeStreamRequest {
	t.Helper()
	req, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	return req
}

func assertInvalidAndZeroOpenerRejected(t *testing.T, ctx context.Context, sftpReq ports.PrivilegeStreamRequest) {
	t.Helper()
	if _, err := sftp.NewPrivilegedRemoteFSOpener(nil, sftp.Config{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil esc 期望 ErrInvalidArgument，实际 %v", err)
	}
	var zeroOpener sftp.PrivilegedRemoteFSOpener
	if err := zeroOpener.WithPrivilegedRemoteFS(ctx, &privSFTPOpener{}, sftpReq, nil, func(context.Context, ports.RemoteFSPort) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 PrivilegedRemoteFSOpener 须失败关闭，实际 %v", err)
	}
}

func verifyPrivilegedSFTPReadWrite(
	t *testing.T,
	cbCtx context.Context,
	rfs ports.RemoteFSPort,
	target, newFile pathalg.RemotePath,
	lim ports.ReadLimits,
	writeSpec ports.RemoteWriteSpec,
) error {
	t.Helper()
	if err := rfs.WithReadFile(cbCtx, target, lim, func(rd io.Reader, size int64) error {
		data, rErr := io.ReadAll(rd)
		if rErr != nil {
			return rErr
		}
		if string(data) != "initial-secret-config" || size != int64(len(data)) {
			t.Fatalf("WithReadFile = (%q, %d)", string(data), size)
		}
		return nil
	}); err != nil {
		return err
	}
	st, err := rfs.WriteFileAtomic(cbCtx, newFile, writeSpec, strings.NewReader("elevated-payload"))
	if err != nil {
		return err
	}
	if st.Size() != int64(len("elevated-payload")) {
		t.Fatalf("WriteFileAtomic size = %d", st.Size())
	}
	return nil
}

func assertRevokedRemoteFS(
	t *testing.T,
	ctx context.Context,
	rfs ports.RemoteFSPort,
	p pathalg.RemotePath,
	lim ports.ReadLimits,
	ws ports.RemoteWriteSpec,
) {
	t.Helper()
	renSpec, _ := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: true})
	now := time.Date(2026, time.May, 1, 0, 0, 0, 0, time.UTC)
	checks := []struct {
		name string
		err  error
	}{
		{"RealPath", func() error { _, e := rfs.RealPath(ctx, p); return e }()},
		{"Stat", func() error { _, e := rfs.Stat(ctx, p); return e }()},
		{"Lstat", func() error { _, e := rfs.Lstat(ctx, p); return e }()},
		{"StatVFS", func() error { _, e := rfs.StatVFS(ctx, p); return e }()},
		{"ReadLink", func() error { _, e := rfs.ReadLink(ctx, p); return e }()},
		{"ReadDir", func() error { _, e := rfs.ReadDir(ctx, p); return e }()},
		{"WithReadFile", rfs.WithReadFile(ctx, p, lim, func(io.Reader, int64) error { return nil })},
		{"ReadChunk", func() error { _, e := rfs.ReadChunk(ctx, p, 0, io.Discard, 4); return e }()},
		{"WriteFileAtomic", func() error { _, e := rfs.WriteFileAtomic(ctx, p, ws, strings.NewReader("x")); return e }()},
		{"WriteChunk", rfs.WriteChunk(ctx, p, 0, strings.NewReader("x"), 1)},
		{"RenameAtomic", rfs.RenameAtomic(ctx, p, p, renSpec)},
		{"Chmod", rfs.Chmod(ctx, p, 0o600)},
		{"Chtimes", rfs.Chtimes(ctx, p, now, now)},
		{"MkdirAll", rfs.MkdirAll(ctx, p, 0o700)},
		{"Remove", rfs.Remove(ctx, p)},
		{"RemoveDir", rfs.RemoveDir(ctx, p)},
		{"Close", rfs.Close()},
	}
	for _, tc := range checks {
		if !errors.Is(tc.err, ports.ErrHandleExpired) {
			t.Fatalf("回调退出后 %s = %v, 期望 ErrHandleExpired", tc.name, tc.err)
		}
	}
}

func TestPrivilegedRemoteFSOpener_WrongModeAndBlackholeCallbackErr(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	rfsOpener, _ := sftp.NewPrivilegedRemoteFSOpener(esc, sftp.Config{})

	shellReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	if err := rfsOpener.WithPrivilegedRemoteFS(ctx, &privSFTPOpener{}, shellReq, nil, func(context.Context, ports.RemoteFSPort) error {
		t.Fatal("InteractiveShell 模式不得进入回调")
		return nil
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("InteractiveShell 模式期望 ErrInvalidArgument，实际 %v", err)
	}

	sftpReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})
	sentinel := errors.New("callback abort on blackhole server")
	opener := &privSFTPOpener{cfg: privSFTPStubConfig{
		blackholeAfterReq: 2,
		stderrBurstBytes:  32 * 1024,
	}}
	err := rfsOpener.WithPrivilegedRemoteFS(ctx, opener, sftpReq, nil, func(_ context.Context, _ ports.RemoteFSPort) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("黑洞对端回调错误透传 = %v, 期望 %v", err, sentinel)
	}

	verifyCoalescedReadyAndVersion(t, ctx, rfsOpener, sftpReq)
}

func TestPrivilegedRemoteFSOpener_P1ReviewRegressions_OpenStreamErrorsAndBlackholeTeardown(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	esc, _ := priv.NewEscalator(priv.Config{HandshakeTimeout: 3 * time.Second})
	rfsOpener, _ := sftp.NewPrivilegedRemoteFSOpener(esc, sftp.Config{})
	sftpReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         ports.PrivilegeMethodSudo,
		Mode:           ports.PrivilegeStreamModeSFTPServer,
		NonInteractive: true,
	})

	t.Run("OpenStreamErrorsPreservedNotCanceled", func(t *testing.T) {
		assertPrivOpenStreamErrorsPreserved(t, ctx, rfsOpener, sftpReq)
	})
	t.Run("HappyPathBlackholeTeardown_BoundedAndReturnsNil", func(t *testing.T) {
		assertPrivSFTPHappyBlackholeTeardown(t, ctx, rfsOpener, sftpReq)
	})
	t.Run("PerOpCtxCancelOnBlockedWrite_UnblocksCleanly", func(t *testing.T) {
		assertPrivSFTPPerOpCtxCancelBlockedWrite(t, ctx, rfsOpener, sftpReq)
	})
}

func assertPrivOpenStreamErrorsPreserved(
	t *testing.T,
	ctx context.Context,
	rfsOpener *sftp.PrivilegedRemoteFSOpener,
	sftpReq ports.PrivilegeStreamRequest,
) {
	t.Helper()
	noop := func(context.Context, ports.RemoteFSPort) error { return nil }

	corruptOpener := &privSFTPOpener{cfg: privSFTPStubConfig{
		customPostReady: func(_ context.Context, br *bufio.Reader, outW, _ io.Writer) {
			_, _, _ = readTestPkt(br)
			_, _ = outW.Write([]byte{0x7f, 0xff, 0xff, 0xff})
		},
	}}
	if err := rfsOpener.WithPrivilegedRemoteFS(ctx, corruptOpener, sftpReq, nil, noop); !errors.Is(err, ports.ErrCorruptData) || errors.Is(err, context.Canceled) {
		t.Fatalf("损坏 SSH_FXP_VERSION = %v, 期望 ErrCorruptData 且非 context.Canceled", err)
	}

	verOpener := &privSFTPOpener{cfg: privSFTPStubConfig{
		customPostReady: func(_ context.Context, br *bufio.Reader, outW, _ io.Writer) {
			_, _, _ = readTestPkt(br)
			_ = writeTestPkt(outW, fxpVersion, []byte{0, 0, 0, 2})
		},
	}}
	if err := rfsOpener.WithPrivilegedRemoteFS(ctx, verOpener, sftpReq, nil, noop); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("不支持的 SFTP 版本 = %v, 期望非 nil 且非 context.Canceled", err)
	}

	eofOpener := &privSFTPOpener{cfg: privSFTPStubConfig{
		customPostReady: func(_ context.Context, br *bufio.Reader, _, _ io.Writer) {
			_, _, _ = readTestPkt(br)
		},
	}}
	if err := rfsOpener.WithPrivilegedRemoteFS(ctx, eofOpener, sftpReq, nil, noop); !errors.Is(err, ports.ErrClosed) || errors.Is(err, context.Canceled) {
		t.Fatalf("READY 后立即 EOF = %v, 期望 ErrClosed 且非 context.Canceled", err)
	}
}

func assertPrivSFTPHappyBlackholeTeardown(
	t *testing.T,
	ctx context.Context,
	rfsOpener *sftp.PrivilegedRemoteFSOpener,
	sftpReq ports.PrivilegeStreamRequest,
) {
	t.Helper()
	rootPath, _ := pathalg.ParseRemotePath("/")
	opener := &privSFTPOpener{cfg: privSFTPStubConfig{
		customPostReady: func(sCtx context.Context, br *bufio.Reader, outW, _ io.Writer) {
			srv := newStubSFTPServer(stubSFTPServerOpts{emitDevIno: true, disableLimits: true})
			if pt, _, err := readTestPkt(br); err != nil || pt != fxpInit {
				return
			}
			if err := srv.writeVersion(outW); err != nil {
				return
			}
			pt, body, err := readTestPkt(br)
			if err != nil || len(body) < 4 {
				return
			}
			reqID := uint32(body[0])<<24 | uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3])
			rt, rb := srv.dispatch(pt, reqID, body[4:])
			_ = writeTestPkt(outW, rt, rb)
			<-sCtx.Done()
		},
	}}
	start := time.Now()
	err := rfsOpener.WithPrivilegedRemoteFS(ctx, opener, sftpReq, nil, func(cbCtx context.Context, rfs ports.RemoteFSPort) error {
		got, rErr := rfs.RealPath(cbCtx, rootPath)
		if rErr != nil || !got.IsValid() {
			return rErr
		}
		return nil
	})
	if err != nil {
		t.Fatalf("成功回调遇黑洞退场应返回 nil，实际 %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("黑洞退场耗时长达 %v，宽限看门狗未生效", elapsed)
	}
}

func assertPrivSFTPPerOpCtxCancelBlockedWrite(
	t *testing.T,
	ctx context.Context,
	rfsOpener *sftp.PrivilegedRemoteFSOpener,
	sftpReq ports.PrivilegeStreamRequest,
) {
	t.Helper()
	targetPath, _ := pathalg.ParseRemotePath("/root/blocked.bin")
	ws, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600})
	opener := &privSFTPOpener{cfg: privSFTPStubConfig{
		customPostReady: func(sCtx context.Context, br *bufio.Reader, outW, _ io.Writer) {
			srv := newStubSFTPServer(stubSFTPServerOpts{emitDevIno: true, disableLimits: true})
			if pt, _, err := readTestPkt(br); err != nil || pt != fxpInit {
				return
			}
			_ = srv.writeVersion(outW)
			<-sCtx.Done()
		},
	}}
	start := time.Now()
	var opErr error
	err := rfsOpener.WithPrivilegedRemoteFS(ctx, opener, sftpReq, nil, func(cbCtx context.Context, rfs ports.RemoteFSPort) error {
		opCtx, cancel := context.WithTimeout(cbCtx, 50*time.Millisecond)
		defer cancel()
		_, wErr := rfs.WriteFileAtomic(opCtx, targetPath, ws, strings.NewReader("blocked-payload"))
		opErr = opCtx.Err()
		return wErr
	})
	if !errors.Is(opErr, context.DeadlineExceeded) {
		t.Fatalf("opCtx 应已超时，实际 %v", opErr)
	}
	if err == nil || (!errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, ports.ErrClosed)) {
		t.Fatalf("单次操作 opCtx 超时阻塞写 = %v, 期望 DeadlineExceeded / ErrClosedPipe / ErrClosed", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("阻塞写 opCtx 取消耗时 %v，abort 解阻未生效", elapsed)
	}
}

func verifyCoalescedReadyAndVersion(
	t *testing.T,
	ctx context.Context,
	rfsOpener *sftp.PrivilegedRemoteFSOpener,
	sftpReq ports.PrivilegeStreamRequest,
) {
	t.Helper()
	srv := newStubSFTPServer(stubSFTPServerOpts{disableLimits: true})
	srv.putRegularFile("/coalesced.bin", []byte{0x00, 0x01, 0x02, 0xff})
	opener := &coalescedVersionOpener{srv: srv}
	err := rfsOpener.WithPrivilegedRemoteFS(ctx, opener, sftpReq, nil, func(cbCtx context.Context, rfs ports.RemoteFSPort) error {
		st, sErr := rfs.Stat(cbCtx, mustParseRemotePath(t, "/coalesced.bin"))
		if sErr != nil {
			return sErr
		}
		if st.Size() != 4 {
			t.Fatalf("Stat size = %d, 期望 4", st.Size())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("同块 READY+SSH_FXP_VERSION 场景失败: %v", err)
	}
}

type coalescedVersionOpener struct {
	srv *stubSFTPServer
}

func (o *coalescedVersionOpener) OpenSession(context.Context) (ports.RemoteSession, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	return &coalescedVersionSession{
		srv:    o.srv,
		inR:    inR,
		inW:    inW,
		outR:   outR,
		outW:   outW,
		errR:   errR,
		errW:   errW,
		doneCh: make(chan struct{}),
	}, nil
}

type coalescedVersionSession struct {
	srv       *stubSFTPServer
	inR       *io.PipeReader
	inW       *io.PipeWriter
	outR      *io.PipeReader
	outW      *io.PipeWriter
	errR      *io.PipeReader
	errW      *io.PipeWriter
	nursery   *conc.Nursery
	doneCh    chan struct{}
	closeOnce sync.Once
}

func (s *coalescedVersionSession) StdinPipe() (io.WriteCloser, error) { return s.inW, nil }
func (s *coalescedVersionSession) StdoutPipe() (io.Reader, error)     { return s.outR, nil }
func (s *coalescedVersionSession) StderrPipe() (io.Reader, error)     { return s.errR, nil }
func (s *coalescedVersionSession) Start(_ context.Context, cmd execution.CommandPlan, _ ports.ExecStreams) error {
	rawCmd, err := cmd.RenderCommand()
	if err != nil {
		return err
	}
	readyHex, ok := findPrivSFTPReadyHex(rawCmd)
	if !ok {
		return ports.ErrInvalidArgument
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		return err
	}
	s.nursery = n
	return n.Go(func(context.Context) error {
		defer close(s.doneCh)
		defer func() {
			_ = s.outW.Close()
			_ = s.errW.Close()
			_ = s.inR.Close()
		}()
		s.serveCoalesced(readyHex)
		return nil
	})
}

func (s *coalescedVersionSession) serveCoalesced(readyHex string) {
	var frame bytes.Buffer
	frame.WriteString("rc-noise-1\nrc-noise-2\nXOPS_PRIV_SFTP_READY:" + readyHex + "\n")
	if err := s.srv.writeVersion(&frame); err != nil {
		return
	}
	if _, err := s.outW.Write(frame.Bytes()); err != nil {
		return
	}
	pktType, _, err := readTestPkt(s.inR)
	if err != nil || pktType != fxpInit {
		return
	}
	for {
		pt, body, rErr := readTestPkt(s.inR)
		if rErr != nil || len(body) < 4 {
			return
		}
		reqID := uint32(body[0])<<24 | uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3])
		respType, respBody := s.srv.dispatch(pt, reqID, body[4:])
		if wErr := writeTestPkt(s.outW, respType, respBody); wErr != nil {
			return
		}
	}
}
func (*coalescedVersionSession) StartShell(context.Context, ports.ExecStreams) error {
	return ports.ErrUnsupported
}
func (*coalescedVersionSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*coalescedVersionSession) Signal(context.Context, string) error                { return nil }
func (s *coalescedVersionSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-s.doneCh:
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	case <-ctx.Done():
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseCanceled, "canceled", ctx.Err().Error())
		return out, ctx.Err()
	}
}
func (s *coalescedVersionSession) Close() error {
	s.closeOnce.Do(func() {
		_ = s.inW.Close()
		_ = s.inR.Close()
		_ = s.outW.Close()
		_ = s.errW.Close()
		if s.nursery != nil {
			_ = s.nursery.Close()
		}
	})
	return nil
}
