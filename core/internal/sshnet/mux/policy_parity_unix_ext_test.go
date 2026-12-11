//go:build unix

package mux_test

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type scopedConn struct {
	ports.TransportConn
	once     sync.Once
	teardown func()
}

func (c *scopedConn) Close() error {
	err := c.TransportConn.Close()
	c.once.Do(func() {
		if c.teardown != nil {
			c.teardown()
		}
	})
	return err
}

func TestMuxPolicyParity_MuxStreamVsNativeMux(t *testing.T) {
	tck.RunMuxPolicyParitySuite(t, tck.MuxPolicyParityFixture{
		Name: "muxstream",
		OpenAllowedSession: func(t *testing.T) ports.TransportConn {
			return openMuxStreamParityConn(t)
		},
	})
	tck.RunMuxPolicyParitySuite(t, tck.MuxPolicyParityFixture{
		Name: "nativemux",
		OpenDeniedSession: func(t *testing.T) ports.TransportConn {
			return openNativeMuxParityConn(t, false)
		},
		OpenAllowedSession: func(t *testing.T) ports.TransportConn {
			return openNativeMuxParityConn(t, true)
		},
	})
}

func openMuxStreamParityConn(t *testing.T) ports.TransportConn {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "parity-xops.sock"))
	m := mux.NewMuxSocket(mux.Config{})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		cancel()
		t.Fatalf("DialHop: %v", err)
	}
	nursery, err := conc.NewNursery(ctx)
	if err != nil {
		cancel()
		_ = up.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	ready := make(chan struct{})
	if err := nursery.Go(func(c context.Context) error {
		return m.WithListener(c, sockPath, func(ln net.Listener) error {
			close(ready)
			return m.Serve(c, ln, up, nil)
		})
	}); err != nil {
		cancel()
		_ = nursery.Close()
		_ = up.Close()
		t.Fatalf("nursery.Go: %v", err)
	}
	if err := waitSignalOrCancel(ctx, ready); err != nil {
		cancel()
		_ = nursery.Close()
		_ = up.Close()
		t.Fatalf("wait ready: %v", err)
	}
	conn, err := m.DialMux(ctx, sockPath, dig0, hop0.Endpoint())
	if err != nil {
		cancel()
		_ = nursery.Close()
		_ = up.Close()
		t.Fatalf("DialMux: %v", err)
	}
	return &scopedConn{
		TransportConn: conn,
		teardown: func() {
			exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
			_, _ = m.Control(ctx, exitReq)
			cancel()
			_ = nursery.Close()
			_ = up.Close()
		},
	}
}

func openNativeMuxParityConn(t *testing.T, allowAuth bool) ports.TransportConn {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "parity-native.sock"))
	m := mux.NewMuxSocket(mux.Config{})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		cancel()
		t.Fatalf("DialHop: %v", err)
	}
	hooks := nativemux.ServerHooks{
		Endpoint:      hop0.Endpoint(),
		Upstream:      up,
		NextSessionID: func() uint32 { return 1 },
	}
	if allowAuth {
		hooks.AuthorizeSession = func(c context.Context, _ nativemux.SessionRequest, run func(context.Context) (execution.ExecutionOutcome, error)) error {
			_, err := run(c)
			return err
		}
	}
	nursery, err := conc.NewNursery(ctx)
	if err != nil {
		cancel()
		_ = up.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	ready := make(chan struct{})
	if err := nursery.Go(func(c context.Context) error {
		return m.WithListener(c, sockPath, func(ln net.Listener) error {
			close(ready)
			return serveNativeDispatchOnly(c, ln, hooks)
		})
	}); err != nil {
		cancel()
		_ = nursery.Close()
		_ = up.Close()
		t.Fatalf("nursery.Go native: %v", err)
	}
	if err := waitSignalOrCancel(ctx, ready); err != nil {
		cancel()
		_ = nursery.Close()
		_ = up.Close()
		t.Fatalf("wait ready: %v", err)
	}
	conn, err := m.DialMux(ctx, sockPath, dig0, hop0.Endpoint())
	if err != nil {
		cancel()
		_ = nursery.Close()
		_ = up.Close()
		t.Fatalf("DialMux native: %v", err)
	}
	return &scopedConn{
		TransportConn: conn,
		teardown: func() {
			cancel()
			_ = nursery.Close()
			_ = up.Close()
		},
	}
}

func serveNativeDispatchOnly(ctx context.Context, ln net.Listener, hooks nativemux.ServerHooks) error {
	return chanconn.RunWithAbortWatchdog(ctx, func() { _ = ln.Close() }, func() error {
		return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			for {
				c, err := ln.Accept()
				if err != nil {
					return nil
				}
				_ = n.Go(func(cCtx context.Context) error {
					handleNativeDispatchConn(cCtx, c, hooks)
					return nil
				})
			}
		})
	})
}

func handleNativeDispatchConn(ctx context.Context, c net.Conn, hooks nativemux.ServerHooks) {
	defer func() { _ = c.Close() }()
	if err := muxstream.WriteHello(c, false); err != nil {
		return
	}
	if _, err := muxstream.ReadHello(c); err != nil {
		return
	}
	for {
		mType, body, err := muxstream.ReadPacket(c)
		if err != nil {
			return
		}
		if mType == muxstream.CAliveCheck {
			rd := muxstream.NewReader(body)
			reqID, _ := rd.ReadUint32()
			_ = muxstream.WritePacket(c, muxstream.SAlive, muxstream.AppendU32(muxstream.AppendU32(nil, reqID), 4242))
			continue
		}
		handled, terminal, _ := nativemux.DispatchPacket(ctx, c, mType, body, hooks)
		if !handled || terminal {
			return
		}
	}
}
