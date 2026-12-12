//go:build unix

package mux_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func TestMux_NativeOutboundWantX11AndInboundStillDenied(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Outbound native OpenSSH ControlMaster:
	//    - CheckForwardX11Compat allows default XAuthLocation, rejects custom XAuthLocation.
	//    - Both pipe and TTY launches set WantX11=true in NewSessionWire.
	//    - Custom XAuthLocation and StartSubsystem reject with ErrUnsupported.
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "native-x11.sock"))
	master := &mockNativeMaster{pid: 8888}

	ttyInR, ttyInW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe ttyIn: %v", err)
	}
	defer func() { _ = ttyInR.Close(); _ = ttyInW.Close() }()
	ttyOutR, ttyOutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe ttyOut: %v", err)
	}
	defer func() { _ = ttyOutR.Close(); _ = ttyOutW.Close() }()

	m := mux.NewMuxSocket(mux.Config{
		Terminal: &mockNativeTTYTerminal{inFile: ttyInR, outFile: ttyOutW, errFile: ttyOutW},
	})
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)

	ready := make(chan struct{})
	srvCtx, stopSrv := context.WithCancel(ctx)
	defer stopSrv()

	defaultX11 := algebraic.Some(mustX11SpecForMux(t, true, ""))
	customXAuthX11 := algebraic.Some(mustX11SpecForMux(t, true, "/opt/X11/bin/xauth"))

	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(_ context.Context) error {
			return m.WithListener(srvCtx, sockPath, func(ln net.Listener) error {
				close(ready)
				return master.serve(srvCtx, ln)
			})
		})
		return n.Go(func(c context.Context) error {
			defer stopSrv()
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			return verifyNativeOutboundX11(t, c, m, master, sockPath, dig0, hop0.Endpoint(), defaultX11, customXAuthX11)
		})
	})
	if runErr != nil {
		t.Fatalf("native outbound X11 verification failed: %v", runErr)
	}

	// 2. Inbound native /usr/bin/ssh -X (WantX11=true) against xops Master EVEN WITH trusted X11 enabled MUST remain denied!
	cfgWithTrustedX11 := mux.Config{
		AllowNativeUncheckedSessions: true,
		ForwardX11Policy:             mux.ForwardX11Policy{Enabled: true, AllowTrusted: true},
	}
	runInboundDeniedMatrix(t, ctx, cfgWithTrustedX11, nativemux.NewSessionWire{ReqID: 9, WantX11: true, Cmd: "xclock"}, false)
}

func verifyNativeOutboundX11(
	t *testing.T,
	ctx context.Context,
	m *mux.MuxSocket,
	master *mockNativeMaster,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	defaultX11, customXAuthX11 algebraic.Option[ports.X11ForwardSpec],
) error {
	tc, err := m.DialMux(ctx, sockPath, dig, ep)
	if err != nil {
		return err
	}
	defer func() { _ = tc.Close() }()
	mc := tc.(*mux.MuxTransportConn)
	if err := mc.CheckForwardX11Compat(defaultX11); err != nil {
		return err
	}
	if err := mc.CheckForwardX11Compat(customXAuthX11); !errors.Is(err, ports.ErrUnsupported) {
		return errors.New("native mux CheckForwardX11Compat must reject custom XAuthLocation")
	}

	// Pipe launch sets WantX11=true.
	sessPipe, err := tc.OpenSession(ctx)
	if err != nil {
		return err
	}
	cmd := tck.MustCommandPlan(t, "echo x11-pipe")
	var out bytes.Buffer
	if err := sessPipe.Start(ctx, cmd, ports.ExecStreams{Stdout: &out, ForwardX11: defaultX11}); err != nil {
		_ = sessPipe.Close()
		return err
	}
	_, _ = sessPipe.Wait(ctx)
	_ = sessPipe.Close()

	master.mu.Lock()
	pipeWantX11 := master.lastSession.WantX11
	master.mu.Unlock()
	if !pipeWantX11 {
		return errors.New("native pipe launch did not set WantX11=true")
	}

	// TTY launch sets WantX11=true.
	sessTTY, err := tc.OpenSession(ctx)
	if err != nil {
		return err
	}
	sz, _ := ports.NewTerminalSize(80, 24)
	ptyReq, _ := ports.NewPTYRequest("xterm-256color", sz)
	if err := sessTTY.StartShell(ctx, ports.ExecStreams{PTY: algebraic.Some(ptyReq), ForwardX11: defaultX11}); err != nil {
		_ = sessTTY.Close()
		return err
	}
	_, _ = sessTTY.Wait(ctx)
	_ = sessTTY.Close()

	master.mu.Lock()
	ttyWantX11 := master.lastSession.WantX11
	master.mu.Unlock()
	if !ttyWantX11 {
		return errors.New("native TTY launch did not set WantX11=true")
	}

	// Custom XAuthLocation & StartSubsystem reject with ErrUnsupported.
	sessBad, err := tc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sessBad.Close() }()
	if sErr := sessBad.StartShell(ctx, ports.ExecStreams{ForwardX11: customXAuthX11}); !errors.Is(sErr, ports.ErrUnsupported) {
		return errors.New("native StartShell must reject custom XAuthLocation")
	}
	sub := sessBad.(ports.SubsystemRemoteSession)
	if sErr := sub.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardX11: defaultX11}); !errors.Is(sErr, ports.ErrUnsupported) {
		return errors.New("native StartSubsystem must reject ForwardX11")
	}
	return nil
}
