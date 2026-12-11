package sftp_test

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/ports"
)

type livenessProbe interface {
	IsAlive() bool
}

func TestSFTP_ClientIsAlive_IdlePeerCloseAndWriteCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroClient sftp.Client
	if zeroClient.IsAlive() {
		t.Fatal("零值 *sftp.Client.IsAlive() 必须返回 false")
	}

	synctest.Test(t, runIdlePeerCloseMarksNotAlive)
	synctest.Test(t, assertWriteCancelMarksNotAlive)
}

func runIdlePeerCloseMarksNotAlive(t *testing.T) {
	cR, sW := io.Pipe()
	sR, cW := io.Pipe()
	clientRW := &pipePairRWC{r: cR, w: cW}
	serverRW := &pipePairRWC{r: sR, w: sW}
	srv := newStubSFTPServer(stubSFTPServerOpts{disableLimits: true})
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(context.Context) error {
		if pt, _, rErr := readTestPkt(serverRW); rErr != nil || pt != fxpInit {
			return nil
		}
		_ = srv.writeVersion(serverRW)
		return nil
	}); err != nil {
		_ = n.Close()
		t.Fatalf("Nursery.Go: %v", err)
	}
	c, err := sftp.OpenStream(context.Background(), clientRW, sftp.Config{})
	if err != nil {
		_ = clientRW.Close()
		_ = serverRW.Close()
		_ = n.Close()
		t.Fatalf("OpenStream: %v", err)
	}
	_ = serverRW.Close()
	_ = n.Close()

	synctest.Wait()
	if c.IsAlive() {
		_ = c.Close()
		t.Fatal("空闲期服务端关闭子系统流后 Client.IsAlive() 应立即为 false")
	}
	_ = c.Close()
}

func assertWriteCancelMarksNotAlive(t *testing.T) {
	t.Helper()
	cR, sW := io.Pipe()
	sR, cW := io.Pipe()
	clientRW := &pipePairRWC{r: cR, w: cW}
	serverRW := &pipePairRWC{r: sR, w: sW}
	srv := newStubSFTPServer(stubSFTPServerOpts{disableLimits: true})
	releaseSrv := make(chan struct{})
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(context.Context) error {
		if pt, _, rErr := readTestPkt(serverRW); rErr != nil || pt != fxpInit {
			return nil
		}
		_ = srv.writeVersion(serverRW)
		<-releaseSrv
		_ = serverRW.Close()
		return nil
	}); err != nil {
		_ = n.Close()
		t.Fatalf("Nursery.Go: %v", err)
	}
	c, err := sftp.OpenStream(context.Background(), clientRW, sftp.Config{})
	if err != nil {
		close(releaseSrv)
		_ = clientRW.Close()
		_ = n.Close()
		t.Fatalf("OpenStream: %v", err)
	}
	if !c.IsAlive() {
		close(releaseSrv)
		_ = c.Close()
		_ = n.Close()
		t.Fatal("新打开的 Client.IsAlive() 应为 true")
	}
	cancelCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, _ = c.Stat(cancelCtx, mustParseRemotePath(t, "/"))
	if c.IsAlive() {
		close(releaseSrv)
		_ = c.Close()
		_ = n.Close()
		t.Fatal("写取消关闭流后 Client.IsAlive() 应立即为 false")
	}
	close(releaseSrv)
	_ = c.Close()
	_ = n.Close()
}

type failingCloseWriter struct {
	io.WriteCloser
	closeErr error
	once     sync.Once
}

func (w *failingCloseWriter) Close() error {
	var err error
	w.once.Do(func() {
		_ = w.WriteCloser.Close()
		err = w.closeErr
	})
	return err
}

type hangingPrivStream struct {
	stdin     io.WriteCloser
	stdout    io.Reader
	stderr    io.Reader
	closedCh  chan struct{}
	closeOnce sync.Once
	onClose   func()
}

func (s *hangingPrivStream) Stdin() io.WriteCloser { return s.stdin }
func (s *hangingPrivStream) Stdout() io.Reader     { return s.stdout }
func (s *hangingPrivStream) Stderr() io.Reader     { return s.stderr }
func (s *hangingPrivStream) ResizePTY(context.Context, ports.TerminalSize) error {
	return ports.ErrUnsupported
}
func (s *hangingPrivStream) Signal(context.Context, string) error { return nil }
func (s *hangingPrivStream) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closedCh:
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
}
func (s *hangingPrivStream) Close() error {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		if s.onClose != nil {
			s.onClose()
		}
	})
	return nil
}

type customPrivStreamPort struct {
	openFn func(ctx context.Context) (ports.OwnedPrivilegedStream, error)
}

func (p *customPrivStreamPort) WithPrivilegedStream(
	context.Context,
	ports.SessionOpener,
	ports.PrivilegeStreamRequest,
	*secret.SecretBox,
	ports.ExecStreams,
	func(context.Context, ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	return nil, ports.ErrUnsupported
}
func (p *customPrivStreamPort) OpenPrivilegedStream(
	ctx context.Context,
	_ ports.SessionOpener,
	_ ports.PrivilegeStreamRequest,
	_ *secret.SecretBox,
	_ ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	return p.openFn(ctx)
}

func TestOwnedPrivilegedRemoteFS_CloseErrorNotMaskedByWatchdogTimeout(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	wantCloseErr := ports.ErrCorruptData
	srv := newStubSFTPServer(stubSFTPServerOpts{disableLimits: true})

	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	var srvRW *pipePairRWC
	port := &customPrivStreamPort{
		openFn: func(context.Context) (ports.OwnedPrivilegedStream, error) {
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			errR, errW := io.Pipe()
			srvRW = &pipePairRWC{r: inR, w: outW}
			if gErr := n.Go(func(context.Context) error {
				if pt, _, rErr := readTestPkt(srvRW); rErr != nil || pt != fxpInit {
					return nil
				}
				_ = srv.writeVersion(srvRW)
				_, _ = io.Copy(io.Discard, inR)
				return nil
			}); gErr != nil {
				return nil, gErr
			}
			return &hangingPrivStream{
				stdin:    &failingCloseWriter{WriteCloser: inW, closeErr: wantCloseErr},
				stdout:   outR,
				stderr:   errR,
				closedCh: make(chan struct{}),
				onClose: func() {
					_ = errW.Close()
					_ = srvRW.Close()
				},
			}, nil
		},
	}

	rfsOpener, err := sftp.NewPrivilegedRemoteFSOpener(port, sftp.Config{})
	if err != nil {
		_ = n.Close()
		t.Fatalf("NewPrivilegedRemoteFSOpener: %v", err)
	}
	sftpReq, _ := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeSFTPServer, NonInteractive: true,
	})
	rfs, err := rfsOpener.OpenPrivilegedRemoteFS(ctx, &privSFTPOpener{}, sftpReq, nil)
	if err != nil {
		_ = n.Close()
		t.Fatalf("OpenPrivilegedRemoteFS: %v", err)
	}
	lp, ok := rfs.(livenessProbe)
	if !ok || !lp.IsAlive() {
		_ = rfs.Close()
		_ = n.Close()
		t.Fatalf("ownedPrivilegedRemoteFS 应实现 IsAlive() 且初始为 true: ok=%v", ok)
	}
	start := time.Now()
	closeErr := rfs.Close()
	_ = n.Close()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("有界优雅关闭耗时 %v，看门狗未生效", elapsed)
	}
	if !errors.Is(closeErr, wantCloseErr) {
		t.Fatalf("非良性 closeErr 不得被 500ms 超时掩盖，期望 %v，实际=%v", wantCloseErr, closeErr)
	}
	if lp.IsAlive() {
		t.Fatal("ownedPrivilegedRemoteFS 关闭后 IsAlive() 必须为 false")
	}
}
