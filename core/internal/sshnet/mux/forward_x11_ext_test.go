package mux_test

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func mustX11SpecForMux(t *testing.T, trusted bool, xauthLoc string) ports.X11ForwardSpec {
	t.Helper()
	in := ports.X11ForwardSpecInput{
		Trusted: trusted,
		Strict:  true,
		Display: algebraic.Some(":0"),
	}
	if !trusted {
		in.Timeout = algebraic.FromStdDuration(20 * time.Minute)
	}
	if xauthLoc != "" {
		xl, err := option.ParseXAuthLocation(xauthLoc)
		if err != nil {
			t.Fatalf("ParseXAuthLocation(%q): %v", xauthLoc, err)
		}
		in.XAuthLocation = algebraic.Some(xl)
	}
	spec, err := ports.NewX11ForwardSpec(in)
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}
	return spec
}

type x11CapturingUpstream struct {
	ports.TransportConn
	mu      sync.Mutex
	seenX11 []algebraic.Option[ports.X11ForwardSpec]
}

func (u *x11CapturingUpstream) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	inner, err := u.TransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	return &x11CapturingSession{RemoteSession: inner, parent: u}, nil
}

type x11CapturingSession struct {
	ports.RemoteSession
	parent *x11CapturingUpstream
}

func (s *x11CapturingSession) record(opt algebraic.Option[ports.X11ForwardSpec]) {
	s.parent.mu.Lock()
	s.parent.seenX11 = append(s.parent.seenX11, opt)
	s.parent.mu.Unlock()
}

func (s *x11CapturingSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.record(streams.ForwardX11)
	return s.RemoteSession.Start(ctx, cmd, streams)
}

func (s *x11CapturingSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	s.record(streams.ForwardX11)
	return s.RemoteSession.StartShell(ctx, streams)
}

func TestMux_ForwardX11PolicyTrustCeilingAndServeOptions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	untrustedReq := algebraic.Some(mustX11SpecForMux(t, false, ""))
	trustedReq := algebraic.Some(mustX11SpecForMux(t, true, ""))
	noneReq := algebraic.None[ports.X11ForwardSpec]()

	// Unit matrix on ForwardX11Policy.
	if _, err := (mux.ForwardX11Policy{}).CheckPassenger(untrustedReq); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("disabled policy must reject untrusted: %v", err)
	}
	if _, err := (mux.ForwardX11Policy{Enabled: true, AllowTrusted: true, DisallowForwardX11: true}).CheckPassenger(untrustedReq); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("disallow ceiling must override enabled+trusted: %v", err)
	}
	untrustedPol := mux.ForwardX11Policy{Enabled: true, AllowTrusted: false}
	if _, err := untrustedPol.CheckPassenger(untrustedReq); err != nil {
		t.Fatalf("untrusted policy should allow untrusted: %v", err)
	}
	if _, err := untrustedPol.CheckPassenger(trustedReq); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("untrusted policy must reject trusted: %v", err)
	}
	if _, err := untrustedPol.CheckPassenger(noneReq); err != nil {
		t.Fatalf("untrusted policy should allow none: %v", err)
	}

	// End-to-end: ServeWithOptions untrusted Master enforces ceiling against trusted passenger, allows untrusted passenger.
	verifyX11ServeOptionsMaster(t, ctx, false, true, false, untrustedReq, trustedReq)
	// Engine DisallowForwardX11 ceiling forces disabled even if ServeOptions requests trusted.
	verifyX11ServeOptionsMaster(t, ctx, true, true, true, untrustedReq, trustedReq)
}

func verifyX11ServeOptionsMaster(
	t *testing.T,
	ctx context.Context,
	engineDisallow bool,
	optEnabled bool,
	optTrusted bool,
	untrustedReq algebraic.Option[ports.X11ForwardSpec],
	trustedReq algebraic.Option[ports.X11ForwardSpec],
) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "x11-pol.sock"))
	m := mux.NewMuxSocket(mux.Config{
		ForwardX11Policy: mux.ForwardX11Policy{DisallowForwardX11: engineDisallow},
	})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	rawUp, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = rawUp.Close() }()
	up := &x11CapturingUpstream{TransportConn: rawUp}

	serveOpts, err := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		Endpoint:          hop0.Endpoint(),
		ForwardX11Enabled: optEnabled,
		ForwardX11Trusted: optTrusted,
	})
	if err != nil {
		t.Fatalf("NewMuxServeOptions: %v", err)
	}

	ready := make(chan struct{})
	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.ServeWithOptions(c, ln, up, nil, serveOpts)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return assertX11MasterClientBehavior(c, m, sockPath, dig0, hop0.Endpoint(), engineDisallow, optEnabled, optTrusted, untrustedReq, trustedReq)
		})
	})
	if runErr != nil {
		t.Fatalf("X11 master test failed: %v", runErr)
	}

	up.mu.Lock()
	seenCount := len(up.seenX11)
	up.mu.Unlock()
	wantSeen := 1
	if engineDisallow || !optEnabled {
		wantSeen = 0
	}
	if seenCount != wantSeen {
		t.Fatalf("upstream seenX11 count = %d, want %d", seenCount, wantSeen)
	}
}

func assertX11MasterClientBehavior(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	engineDisallow, optEnabled, optTrusted bool,
	untrustedReq, trustedReq algebraic.Option[ports.X11ForwardSpec],
) error {
	wantEnabled := !engineDisallow && optEnabled
	wantTrusted := wantEnabled && optTrusted
	pol, err := m.QueryForwardX11Policy(ctx, sockPath)
	if err != nil {
		return err
	}
	if pol.EffectiveEnabled() != wantEnabled || pol.EffectiveAllowTrusted() != wantTrusted {
		return errors.New("QueryForwardX11Policy state mismatch")
	}
	tc, err := m.DialMux(ctx, sockPath, dig, ep)
	if err != nil {
		return err
	}
	defer func() { _ = tc.Close() }()
	mc := tc.(*mux.MuxTransportConn)
	if err := mc.CheckForwardX11Compat(trustedReq); !errors.Is(err, ports.ErrPermissionDenied) {
		return errors.New("trusted request should be rejected by untrusted/disabled master")
	}
	if wantEnabled {
		if err := mc.CheckForwardX11Compat(untrustedReq); err != nil {
			return err
		}
		sess, sErr := tc.OpenSession(ctx)
		if sErr != nil {
			return sErr
		}
		if err := sess.StartShell(ctx, ports.ExecStreams{ForwardX11: untrustedReq}); err != nil {
			_ = sess.Close()
			return err
		}
		_ = sess.Close()
	} else {
		if err := mc.CheckForwardX11Compat(untrustedReq); !errors.Is(err, ports.ErrPermissionDenied) {
			return errors.New("untrusted request should be rejected when disallowed")
		}
	}
	// Server-side enforcement: directly starting a session with trusted request is rejected by master resolver!
	sessDenied, err := tc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sessDenied.Close() }()
	if sErr := sessDenied.StartShell(ctx, ports.ExecStreams{ForwardX11: trustedReq}); !errors.Is(sErr, ports.ErrPermissionDenied) {
		return errors.New("master server must reject trusted X11 session exceeding trust ceiling")
	}
	return nil
}

func TestMux_ForwardX11OldMasterCompatAndCorruptExtFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	untrustedReq := algebraic.Some(mustX11SpecForMux(t, false, ""))
	noneReq := algebraic.None[ports.X11ForwardSpec]()

	// 1. Old xops master advertising CapXOpsForwardAgent without CapXOpsForwardX11 / ExtXOpsForwardX11.
	t.Run("OldMasterMissingX11Ext", func(t *testing.T) {
		runSyntheticHelloMasterTest(t, ctx, muxstream.CapXOpsStreamMux|muxstream.CapXOpsForwardAgent, map[string]string{
			muxstream.ExtXOpsForwardAgent: "disabled",
		}, func(m *mux.MuxSocket, sock pathalg.LocalSourcePath, mc *mux.MuxTransportConn) {
			if _, err := m.QueryForwardX11Policy(ctx, sock); !errors.Is(err, ports.ErrUnsupported) {
				t.Fatalf("old master QueryForwardX11Policy = %v, want ErrUnsupported", err)
			}
			if err := mc.CheckForwardX11Compat(noneReq); err != nil {
				t.Fatalf("old master CheckForwardX11Compat(None) = %v, want nil", err)
			}
			if err := mc.CheckForwardX11Compat(untrustedReq); !errors.Is(err, ports.ErrUnsupported) {
				t.Fatalf("old master CheckForwardX11Compat(Some) = %v, want ErrUnsupported", err)
			}
		})
	})

	// 2. Corrupt ExtXOpsForwardX11 value fails closed with ErrCorruptData.
	t.Run("CorruptX11ExtValue", func(t *testing.T) {
		runSyntheticHelloMasterTest(t, ctx, muxstream.AllXOpsCaps, map[string]string{
			muxstream.ExtXOpsForwardAgent: "disabled",
			muxstream.ExtXOpsForwardX11:   "super-trusted-bogus",
		}, func(m *mux.MuxSocket, sock pathalg.LocalSourcePath, mc *mux.MuxTransportConn) {
			if _, err := m.QueryForwardX11Policy(ctx, sock); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("corrupt ext QueryForwardX11Policy = %v, want ErrCorruptData", err)
			}
			if err := mc.CheckForwardX11Compat(untrustedReq); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("corrupt ext CheckForwardX11Compat = %v, want ErrCorruptData", err)
			}
		})
	})
}

func runSyntheticHelloMasterTest(
	t *testing.T,
	ctx context.Context,
	caps muxstream.XOpsCaps,
	exts map[string]string,
	check func(m *mux.MuxSocket, sock pathalg.LocalSourcePath, mc *mux.MuxTransportConn),
) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "synth-x11.sock"))
	m := mux.NewMuxSocket(mux.Config{})
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)

	ready := make(chan struct{})
	srvCtx, stopSrv := context.WithCancel(ctx)
	defer stopSrv()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(_ context.Context) error {
			return m.WithListener(srvCtx, sockPath, func(ln net.Listener) error {
				close(ready)
				return chanconn.RunWithAbortWatchdog(srvCtx, func() { _ = ln.Close() }, func() error {
					return conc.RunWait(srvCtx, func(_ context.Context, srvN *conc.Nursery) error {
						for {
							c, aErr := ln.Accept()
							if aErr != nil {
								return nil
							}
							_ = srvN.Go(func(context.Context) error {
								serveSyntheticHelloConn(c, caps, exts)
								return nil
							})
						}
					})
				})
			})
		})
		return n.Go(func(c context.Context) error {
			defer stopSrv()
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			tc, dErr := m.DialMux(c, sockPath, dig0, hop0.Endpoint())
			if dErr != nil {
				return dErr
			}
			defer func() { _ = tc.Close() }()
			check(m, sockPath, tc.(*mux.MuxTransportConn))
			return nil
		})
	})
	if err != nil {
		t.Fatalf("synthetic master test failed: %v", err)
	}
}

func serveSyntheticHelloConn(c net.Conn, caps muxstream.XOpsCaps, exts map[string]string) {
	defer func() { _ = c.Close() }()
	_ = muxstream.WriteHelloEx(c, true, caps, exts)
	if _, rErr := muxstream.ReadHello(c); rErr != nil {
		return
	}
	mType, body, rErr := muxstream.ReadPacket(c)
	if rErr == nil && mType == muxstream.CAliveCheck {
		rd := muxstream.NewReader(body)
		reqID, _ := rd.ReadUint32()
		_ = muxstream.WritePacket(c, muxstream.SAlive, muxstream.AppendU32(muxstream.AppendU32(nil, reqID), 4242))
	}
}
