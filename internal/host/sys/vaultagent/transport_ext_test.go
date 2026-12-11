package vaultagent_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/vaultagent"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	if sock, ok := vaultagent.ParseHandshakeArg(os.Args[1:]); ok {
		os.Exit(runTestAgentChild(sock))
	}
	os.Exit(m.Run())
}

func runTestAgentChild(handshakeSock string) int {
	if err := vaultagent.HardenProcessMemory(); err != nil {
		return 10
	}
	hCtx, hCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer hCancel()

	hConn, spec, err := vaultagent.ConnectAndReadHandshake(hCtx, handshakeSock)
	if err != nil {
		return 11
	}
	defer func() { _ = hConn.Close() }()

	sockPath, err := osfs.ValidateControlSocketPath(spec.SocketPath)
	if err != nil {
		_ = vaultagent.WriteHandshakeReceipt(hCtx, hConn, vaultagent.HandshakeReceipt{
			Ready:     false,
			ErrorCode: "invalid_socket_path",
			Error:     err.Error(),
		})
		return 12
	}

	srvCtx, srvCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer srvCancel()

	var readySent atomic.Bool
	ctrl := sys.NewDetachController()
	onReady := func() error {
		if err := vaultagent.WriteHandshakeReceipt(hCtx, hConn, vaultagent.HandshakeReceipt{
			Ready: true,
			PID:   uint32(os.Getpid()),
		}); err != nil {
			return err
		}
		readySent.Store(true)
		_ = hConn.Close()
		return ctrl.CompleteDetach()
	}

	if err := vaultagent.Serve(srvCtx, sockPath, onReady, makeTestChildHandler(srvCancel)); err != nil {
		if !readySent.Load() {
			_ = vaultagent.WriteHandshakeReceipt(hCtx, hConn, vaultagent.HandshakeReceipt{
				Ready:     false,
				ErrorCode: vaultagent.ReceiptErrorCode(err),
				Error:     err.Error(),
			})
		}
		return 13
	}
	return 0
}

func makeTestChildHandler(cancel context.CancelFunc) func(context.Context, io.ReadWriteCloser) {
	return func(_ context.Context, rw io.ReadWriteCloser) {
		line, rErr := bufio.NewReader(rw).ReadString('\n')
		if rErr != nil && len(line) == 0 {
			return
		}
		cmd := strings.TrimSpace(line)
		switch cmd {
		case "PID":
			_, _ = io.WriteString(rw, strconv.Itoa(os.Getpid())+"\n")
		case "QUIT":
			_, _ = io.WriteString(rw, "BYE\n")
			cancel()
		default:
			_, _ = io.WriteString(rw, "ECHO:"+cmd+"\n")
		}
	}
}

func shortTempRunDir(t *testing.T) (pathalg.LocalDir, string) {
	t.Helper()
	parent := os.TempDir()
	if runtime.GOOS != "windows" && len(parent) >= 40 {
		parent = "/tmp"
	}
	root, err := os.MkdirTemp(parent, "va-")
	if err != nil {
		t.Fatalf("MkdirTemp(%q) 失败: %v", parent, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	raw := filepath.Join(root, "run")
	dir, err := pathalg.ParseLocalDir(raw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q) 失败: %v", raw, err)
	}
	return dir, raw
}

func mustNewTransport(t *testing.T, spec vaultagent.Spec) *vaultagent.Transport {
	t.Helper()
	tr, err := vaultagent.NewTransport(spec)
	if err != nil {
		t.Fatalf("NewTransport 失败: %v", err)
	}
	return tr
}

func mustSocketPath(t *testing.T, tr *vaultagent.Transport) osfs.ControlSocketPath {
	t.Helper()
	sp, err := tr.SocketPath()
	if err != nil {
		t.Fatalf("SocketPath 失败: %v", err)
	}
	return sp
}

func createStaleUnixSocket(t *testing.T, nativePath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(nativePath), 0o700); err != nil {
		t.Fatalf("MkdirAll 失败: %v", err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: nativePath})
	if err != nil {
		t.Fatalf("ListenUnix(%q) 失败: %v", nativePath, err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatalf("Close stale listener 失败: %v", err)
	}
}

func assertErrIs(t *testing.T, label string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want %v", label, err, want)
	}
}

func TestSocketPathAndTransportValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	runDir, runRaw := shortTempRunDir(t)
	tr := mustNewTransport(t, vaultagent.Spec{RunDir: runDir})
	defer func() { _ = tr.Close() }()

	sp := mustSocketPath(t, tr)
	if want := filepath.Join(runRaw, "va.sock"); sp.NativePath() != want {
		t.Fatalf("SocketPath = %q, 期望 %q", sp.NativePath(), want)
	}

	assertTransportConstructorValidation(t, runDir, runRaw)
	assertTransportNilAndClosedValidation(t, tr)
}

func assertTransportConstructorValidation(t *testing.T, runDir pathalg.LocalDir, runRaw string) {
	t.Helper()
	relDir, err := pathalg.ParseLocalDir("relative/run")
	if err != nil {
		t.Fatalf("ParseLocalDir(relative) 失败: %v", err)
	}
	_, err = vaultagent.NewTransport(vaultagent.Spec{RunDir: relDir})
	assertErrIs(t, "相对 RunDir", err, ports.ErrInvalidArgument)

	for _, badFlag := range []string{"no-dash", "--bad flag", "--bad=flag"} {
		_, fErr := vaultagent.NewTransport(vaultagent.Spec{RunDir: runDir, HandshakeFlag: badFlag})
		assertErrIs(t, "非法 HandshakeFlag "+badFlag, fErr, ports.ErrInvalidArgument)
	}

	deepRaw := filepath.Join(runRaw, strings.Repeat("a", 50), strings.Repeat("b", 50), strings.Repeat("c", 30))
	deepDir, err := pathalg.ParseLocalDir(deepRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(deep) 失败: %v", err)
	}
	deepTr := mustNewTransport(t, vaultagent.Spec{RunDir: deepDir})
	defer func() { _ = deepTr.Close() }()

	_, err = deepTr.SocketPath()
	assertErrIs(t, "超长 SocketPath", err, osfs.ErrControlPathTooLong)
	_, err = deepTr.Dial(context.Background())
	assertErrIs(t, "超长 Dial", err, osfs.ErrControlPathTooLong)
	assertErrIs(t, "超长 EnsureStarted", deepTr.EnsureStarted(context.Background()), osfs.ErrControlPathTooLong)
}

func assertTransportNilAndClosedValidation(t *testing.T, tr *vaultagent.Transport) {
	t.Helper()
	var nilTr *vaultagent.Transport
	var nilCtx context.Context

	_, err := nilTr.SocketPath()
	assertErrIs(t, "nil SocketPath", err, ports.ErrInvalidArgument)
	_, err = nilTr.Dial(context.Background())
	assertErrIs(t, "nil Dial", err, ports.ErrInvalidArgument)
	assertErrIs(t, "nil EnsureStarted", nilTr.EnsureStarted(context.Background()), ports.ErrInvalidArgument)
	if err := nilTr.Close(); err != nil {
		t.Fatalf("nil Transport.Close 期望 nil, 实际=%v", err)
	}

	_, err = tr.Dial(nilCtx)
	assertErrIs(t, "Dial(nil ctx)", err, ports.ErrNilContext)
	assertErrIs(t, "EnsureStarted(nil ctx)", tr.EnsureStarted(nilCtx), ports.ErrNilContext)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = tr.Dial(canceledCtx)
	assertErrIs(t, "Dial(canceled)", err, context.Canceled)

	if err := tr.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("二次 Close 失败: %v", err)
	}
	_, err = tr.Dial(context.Background())
	assertErrIs(t, "关闭后 Dial", err, ports.ErrClosed)
	assertErrIs(t, "关闭后 EnsureStarted", tr.EnsureStarted(context.Background()), ports.ErrClosed)
}

func TestHandshakeCodecAndArgParsing(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, runRaw := shortTempRunDir(t)
	validSock := filepath.Join(runRaw, "va.sock")

	assertHandshakeSpecCodec(t, validSock)
	assertHandshakeReceiptCodec(t, validSock)
	assertParseHandshakeArgCases(t)
}

func assertHandshakeSpecCodec(t *testing.T, validSock string) {
	t.Helper()
	spec := vaultagent.HandshakeSpec{
		Version:     vaultagent.HandshakeVersion,
		SocketPath:  validSock,
		IdleSweepMs: 2500,
	}
	rawSpec, err := vaultagent.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec 失败: %v", err)
	}
	gotSpec, err := vaultagent.UnmarshalHandshakeSpec(rawSpec)
	if err != nil || gotSpec != spec {
		t.Fatalf("UnmarshalHandshakeSpec = (%+v, %v), 期望 %+v", gotSpec, err, spec)
	}

	_, err = vaultagent.MarshalHandshakeSpec(vaultagent.HandshakeSpec{Version: 99, SocketPath: validSock})
	assertErrIs(t, "非法 Version", err, ports.ErrInvalidArgument)
	_, err = vaultagent.MarshalHandshakeSpec(vaultagent.HandshakeSpec{Version: 1, SocketPath: ""})
	assertErrIs(t, "空 SocketPath", err, ports.ErrInvalidArgument)
	_, err = vaultagent.MarshalHandshakeSpec(vaultagent.HandshakeSpec{Version: 1, SocketPath: validSock, IdleSweepMs: -1})
	assertErrIs(t, "负 IdleSweepMs", err, ports.ErrInvalidArgument)
	_, err = vaultagent.MarshalHandshakeSpec(vaultagent.HandshakeSpec{Version: 1, SocketPath: validSock, IdleSweepMs: math.MaxInt64})
	assertErrIs(t, "溢出 IdleSweepMs", err, ports.ErrInvalidArgument)
	_, err = vaultagent.UnmarshalHandshakeSpec([]byte(`{"version":1,"socket_path":"x","extra":1}`))
	assertErrIs(t, "未知 JSON 字段", err, ports.ErrInvalidArgument)
	_, err = vaultagent.UnmarshalHandshakeSpec(bytes.Repeat([]byte("a"), vaultagent.MaxHandshakePayloadBytes+1))
	assertErrIs(t, "超限负载", err, ports.ErrLimitExceeded)
}

func assertHandshakeReceiptCodec(t *testing.T, validSock string) {
	t.Helper()
	recOK := vaultagent.HandshakeReceipt{Ready: true, PID: 4242}
	rawRec, err := vaultagent.MarshalHandshakeReceipt(recOK)
	if err != nil {
		t.Fatalf("MarshalHandshakeReceipt 失败: %v", err)
	}
	gotRec, err := vaultagent.UnmarshalHandshakeReceipt(rawRec)
	if err != nil || gotRec != recOK {
		t.Fatalf("UnmarshalHandshakeReceipt = (%+v, %v), 期望 %+v", gotRec, err, recOK)
	}

	_, err = vaultagent.MarshalHandshakeReceipt(vaultagent.HandshakeReceipt{Ready: false})
	assertErrIs(t, "空失败回执", err, ports.ErrInvalidArgument)

	recErr := vaultagent.HandshakeReceipt{Ready: false, ErrorCode: vaultagent.ErrCodeSlotOccupied, Error: "occupied"}
	rawErrRec, err := vaultagent.MarshalHandshakeReceipt(recErr)
	if err != nil {
		t.Fatalf("MarshalHandshakeReceipt(err) 失败: %v", err)
	}
	gotErrRec, err := vaultagent.UnmarshalHandshakeReceipt(rawErrRec)
	if err != nil || gotErrRec != recErr {
		t.Fatalf("UnmarshalHandshakeReceipt(err) = (%+v, %v), 期望 %+v", gotErrRec, err, recErr)
	}

	var nilCtx context.Context
	_, _, err = vaultagent.ConnectAndReadHandshake(nilCtx, validSock)
	assertErrIs(t, "ConnectAndReadHandshake(nil ctx)", err, ports.ErrNilContext)
	assertErrIs(t, "WriteHandshakeReceipt(nil ctx)", vaultagent.WriteHandshakeReceipt(nilCtx, nil, recOK), ports.ErrNilContext)
	assertErrIs(t, "WriteHandshakeReceipt(nil conn)", vaultagent.WriteHandshakeReceipt(context.Background(), nil, recOK), ports.ErrInvalidArgument)
}

func assertParseHandshakeArgCases(t *testing.T) {
	t.Helper()
	cases := []struct {
		args   []string
		want   string
		wantOK bool
	}{
		{[]string{"--vault-agent-handshake", "/tmp/h.sock"}, "/tmp/h.sock", true},
		{[]string{"--vault-agent-handshake=/tmp/h.sock"}, "/tmp/h.sock", true},
		{[]string{"--vault-agent-handshake", "  "}, "", false},
		{[]string{"--vault-agent-handshake="}, "", false},
		{[]string{"--vault-agent-handshake", "/tmp/h.sock", "--extra"}, "", false},
		{[]string{"ssh", "--vault-agent-handshake", "/tmp/h.sock"}, "", false},
		{nil, "", false},
	}
	for _, tc := range cases {
		got, ok := vaultagent.ParseHandshakeArg(tc.args)
		if got != tc.want || ok != tc.wantOK {
			t.Fatalf("ParseHandshakeArg(%v) = (%q, %v), 期望 (%q, %v)", tc.args, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestDialMissingRegularAndStaleSocket(t *testing.T) {
	defer goleak.VerifyNone(t)
	runDir, runRaw := shortTempRunDir(t)
	tr := mustNewTransport(t, vaultagent.Spec{RunDir: runDir})
	defer func() { _ = tr.Close() }()

	ctx := context.Background()
	_, err := tr.Dial(ctx)
	assertErrIs(t, "缺失目录 Dial", err, ports.ErrNotFound)

	if err := os.MkdirAll(runRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll 失败: %v", err)
	}
	_, err = tr.Dial(ctx)
	assertErrIs(t, "缺失 socket Dial", err, ports.ErrNotFound)

	sockNative := filepath.Join(runRaw, "va.sock")
	if err := os.WriteFile(sockNative, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	if _, err := tr.Dial(ctx); !errors.Is(err, osfs.ErrNotSocket) || errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("常规文件 Dial 期望 ErrNotSocket(非 ErrNotFound), 实际=%v", err)
	}
	if err := os.Remove(sockNative); err != nil {
		t.Fatalf("Remove 失败: %v", err)
	}

	createStaleUnixSocket(t, sockNative)
	_, err = tr.Dial(ctx)
	assertErrIs(t, "陈旧 socket Dial", err, ports.ErrNotFound)
}

func startBackgroundServe(
	t *testing.T,
	ctx context.Context,
	sockPath osfs.ControlSocketPath,
	handler func(context.Context, io.ReadWriteCloser),
) (*conc.Nursery, <-chan error) {
	t.Helper()
	readyCh := make(chan struct{})
	serveErrCh := make(chan error, 1)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery 失败: %v", err)
	}
	if err := n.Go(func(context.Context) error {
		serveErrCh <- vaultagent.Serve(ctx, sockPath, func() error {
			close(readyCh)
			return nil
		}, handler)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go 失败: %v", err)
	}
	<-readyCh
	return n, serveErrCh
}

func TestServeAndDialVerifiedRoundTrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	runDir, _ := shortTempRunDir(t)
	tr := mustNewTransport(t, vaultagent.Spec{RunDir: runDir})
	defer func() { _ = tr.Close() }()
	sockPath := mustSocketPath(t, tr)

	assertServeValidationErrors(t, sockPath)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	n, serveErrCh := startBackgroundServe(t, srvCtx, sockPath, func(_ context.Context, rw io.ReadWriteCloser) {
		line, rErr := bufio.NewReader(rw).ReadString('\n')
		if rErr != nil && len(line) == 0 {
			return
		}
		_, _ = io.WriteString(rw, "OK:"+line)
	})

	if reply := queryAgentCommand(t, tr, "ping"); reply != "OK:ping" {
		srvCancel()
		_ = n.Wait()
		t.Fatalf("响应 = %q, 期望 %q", reply, "OK:ping")
	}

	srvCancel()
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait 失败: %v", err)
	}
	if err := <-serveErrCh; err != nil {
		t.Fatalf("Serve 取消退出返回非 nil: %v", err)
	}
	if _, err := os.Lstat(sockPath.NativePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Serve 退出后 socket 未清理: %v", err)
	}
}

func assertServeValidationErrors(t *testing.T, sockPath osfs.ControlSocketPath) {
	t.Helper()
	var nilCtx context.Context
	var zeroSockPath osfs.ControlSocketPath
	noop := func(context.Context, io.ReadWriteCloser) {}

	assertErrIs(t, "Serve(nil ctx)", vaultagent.Serve(nilCtx, sockPath, nil, noop), ports.ErrNilContext)
	assertErrIs(t, "Serve(zero path)", vaultagent.Serve(context.Background(), zeroSockPath, nil, noop), ports.ErrInvalidArgument)
	assertErrIs(t, "Serve(nil handleConn)", vaultagent.Serve(context.Background(), sockPath, nil, nil), ports.ErrNilCallback)

	readyErr := ports.ErrPermissionDenied
	assertErrIs(t, "Serve(onReady err)", vaultagent.Serve(context.Background(), sockPath, func() error { return readyErr }, noop), readyErr)
	if _, err := os.Lstat(sockPath.NativePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("onReady 失败后不应残留 socket 文件: %v", err)
	}
}

func recordPeakAtomic(active, peak *atomic.Int32) {
	cur := active.Add(1)
	for {
		prev := peak.Load()
		if cur <= prev || peak.CompareAndSwap(prev, cur) {
			return
		}
	}
}

func runConcurrentEchoClients(ctx context.Context, tr *vaultagent.Transport, count int) error {
	return conc.RunWait(ctx, func(wCtx context.Context, cn *conc.Nursery) error {
		for i := range count {
			id := i
			if err := cn.Go(func(context.Context) error {
				return echoOnce(wCtx, tr, fmt.Sprintf("client-%d", id))
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func echoOnce(ctx context.Context, tr *vaultagent.Transport, token string) error {
	conn, err := tr.Dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, token+"\n"); err != nil {
		return err
	}
	got, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(got) != "ECHO:"+token {
		return fmt.Errorf("got %q want %q", strings.TrimSpace(got), "ECHO:"+token)
	}
	return nil
}

func TestServeStalePruningConcurrentConnsAndCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	runDir, _ := shortTempRunDir(t)
	tr := mustNewTransport(t, vaultagent.Spec{RunDir: runDir})
	defer func() { _ = tr.Close() }()
	sockPath := mustSocketPath(t, tr)
	createStaleUnixSocket(t, sockPath.NativePath())

	srvCtx, srvCancel := context.WithCancel(context.Background())
	stalledEntered := make(chan struct{})
	var active, peak atomic.Int32

	n, serveErrCh := startBackgroundServe(t, srvCtx, sockPath, func(cCtx context.Context, rw io.ReadWriteCloser) {
		recordPeakAtomic(&active, &peak)
		defer active.Add(-1)
		handleConcurrentTestConn(cCtx, rw, stalledEntered)
	})
	defer func() {
		srvCancel()
		_ = n.Wait()
	}()

	if err := runConcurrentEchoClients(context.Background(), tr, 48); err != nil {
		t.Fatalf("并发连接测试失败: %v", err)
	}
	if p := peak.Load(); p > 32 {
		t.Fatalf("并发处理峰值 %d 超出上限 32", p)
	}

	openStalledClientAndWait(t, tr, stalledEntered)
	srvCancel()
	if err := n.Wait(); err != nil {
		t.Fatalf("取消阻塞连接后 Nursery.Wait 失败: %v", err)
	}
	if err := <-serveErrCh; err != nil {
		t.Fatalf("Serve 退出错误: %v", err)
	}
}

func handleConcurrentTestConn(cCtx context.Context, rw io.ReadWriteCloser, stalledEntered chan<- struct{}) {
	line, rErr := bufio.NewReader(rw).ReadString('\n')
	if rErr != nil && len(line) == 0 {
		return
	}
	if strings.TrimSpace(line) == "STALL" {
		close(stalledEntered)
		var buf [1]byte
		_, _ = rw.Read(buf[:])
		<-cCtx.Done()
		return
	}
	_, _ = io.WriteString(rw, "ECHO:"+line)
}

func openStalledClientAndWait(t *testing.T, tr *vaultagent.Transport, stalledEntered <-chan struct{}) {
	t.Helper()
	stallConn, err := tr.Dial(context.Background())
	if err != nil {
		t.Fatalf("Dial(STALL) 失败: %v", err)
	}
	t.Cleanup(func() { _ = stallConn.Close() })
	if _, err := io.WriteString(stallConn, "STALL\n"); err != nil {
		t.Fatalf("Write(STALL) 失败: %v", err)
	}
	<-stalledEntered
}

func queryAgentCommand(t *testing.T, tr *vaultagent.Transport, cmd string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx)
	if err != nil {
		t.Fatalf("Dial(%q) 失败: %v", cmd, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		t.Fatalf("Write(%q) 失败: %v", cmd, err)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("Read(%q) 失败: %v", cmd, err)
	}
	return strings.TrimSpace(reply)
}

func TestEnsureStartedDetachedLifecycleAndSlotRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable 失败: %v", err)
	}
	t.Run("PruneStaleSpawnAndReuse", func(t *testing.T) { verifyPruneStaleSpawnAndReuse(t, exe) })
	t.Run("ConcurrentSlotOccupiedRace", func(t *testing.T) { verifyConcurrentSlotOccupiedRace(t, exe) })
}

func verifyPruneStaleSpawnAndReuse(t *testing.T, exe string) {
	t.Helper()
	runDir, _ := shortTempRunDir(t)
	tr := mustNewTransport(t, vaultagent.Spec{RunDir: runDir, Executable: exe})
	defer func() { _ = tr.Close() }()

	createStaleUnixSocket(t, mustSocketPath(t, tr).NativePath())

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := tr.EnsureStarted(ctx); err != nil {
		t.Fatalf("EnsureStarted 失败: %v", err)
	}
	pid1 := queryAgentCommand(t, tr, "PID")
	if pid1 == "" || pid1 == strconv.Itoa(os.Getpid()) {
		t.Fatalf("子进程 PID 异常: %q (parent=%d)", pid1, os.Getpid())
	}
	if err := tr.EnsureStarted(ctx); err != nil {
		t.Fatalf("二次 EnsureStarted 失败: %v", err)
	}
	if pid2 := queryAgentCommand(t, tr, "PID"); pid2 != pid1 {
		t.Fatalf("二次 EnsureStarted 不应重启守护进程: pid1=%s pid2=%s", pid1, pid2)
	}
	if got := queryAgentCommand(t, tr, "hello"); got != "ECHO:hello" {
		t.Fatalf("回显 = %q, 期望 ECHO:hello", got)
	}
	if got := queryAgentCommand(t, tr, "QUIT"); got != "BYE" {
		t.Fatalf("QUIT 响应 = %q, 期望 BYE", got)
	}
}

func verifyConcurrentSlotOccupiedRace(t *testing.T, exe string) {
	t.Helper()
	runDir, _ := shortTempRunDir(t)
	const racers = 4
	transports := make([]*vaultagent.Transport, racers)
	for i := range racers {
		tr := mustNewTransport(t, vaultagent.Spec{RunDir: runDir, Executable: exe})
		transports[i] = tr
		defer func(cur *vaultagent.Transport) { _ = cur.Close() }(tr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pids, err := runConcurrentEnsureStarted(ctx, transports)
	if err != nil {
		t.Fatalf("并发 EnsureStarted 竞态失败: %v", err)
	}
	if len(pids) != 1 {
		t.Fatalf("并发竞态后应收敛到唯一守护进程 PID，实际=%v", pids)
	}
	if got := queryAgentCommand(t, transports[0], "QUIT"); got != "BYE" {
		t.Fatalf("QUIT 响应 = %q, 期望 BYE", got)
	}
}

func runConcurrentEnsureStarted(ctx context.Context, transports []*vaultagent.Transport) (map[string]int, error) {
	var (
		mu         sync.Mutex
		readyCount atomic.Int32
	)
	pids := make(map[string]int)
	startGate := make(chan struct{})
	total := int32(len(transports))

	err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		for _, tr := range transports {
			cur := tr
			if gErr := n.Go(func(gCtx context.Context) error {
				return raceEnsureStartedWorker(gCtx, cur, total, &readyCount, startGate, &mu, pids)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	return pids, err
}

func raceEnsureStartedWorker(
	ctx context.Context,
	tr *vaultagent.Transport,
	total int32,
	readyCount *atomic.Int32,
	startGate chan struct{},
	mu *sync.Mutex,
	pids map[string]int,
) error {
	if readyCount.Add(1) == total {
		close(startGate)
	}
	select {
	case <-startGate:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := tr.EnsureStarted(ctx); err != nil {
		return err
	}
	conn, err := tr.Dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "PID\n"); err != nil {
		return err
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return err
	}
	mu.Lock()
	pids[strings.TrimSpace(reply)]++
	mu.Unlock()
	return nil
}

func TestHardenProcessMemory(t *testing.T) {
	defer goleak.VerifyNone(t)
	if err := vaultagent.HardenProcessMemory(); err != nil {
		t.Fatalf("HardenProcessMemory 失败: %v", err)
	}
}
