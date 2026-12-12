package dial_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildLoopbackX11Setup(byteOrder byte, major, minor uint16, authName string, authData []byte) []byte {
	var bo binary.ByteOrder = binary.BigEndian
	if byteOrder == 'l' {
		bo = binary.LittleEndian
	}
	namePad := (4 - (len(authName) % 4)) % 4
	dataPad := (4 - (len(authData) % 4)) % 4
	buf := make([]byte, 12+len(authName)+namePad+len(authData)+dataPad)
	buf[0] = byteOrder
	bo.PutUint16(buf[2:4], major)
	bo.PutUint16(buf[4:6], minor)
	bo.PutUint16(buf[6:8], uint16(len(authName)))
	bo.PutUint16(buf[8:10], uint16(len(authData)))
	copy(buf[12:], authName)
	copy(buf[12+len(authName)+namePad:], authData)
	return buf
}

func mustDialX11TestHarness(
	t *testing.T,
	ctx context.Context,
	spec *loopbackSSHSpec,
	pubInfo ports.PublicKeyInfo,
	x11Port ports.X11ForwardPort,
	clk ports.Clock,
	diag ports.DiagnosticSink,
	disallowX11 bool,
	layer option.OptionLayer,
) (ports.TransportConn, *ssh.ServerConn) {
	t.Helper()
	cliSigner, _, _, cliPub := generateTestEd25519Key(t, "")
	spec.authorizedPubs = []ssh.PublicKey{cliSigner.PublicKey()}
	spec.serverConnCh = make(chan *ssh.ServerConn, 1)

	ep, err := netaddr.ParseEndpoint("127.0.0.1:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	db, _ := newRealKnownHostsDB(t)
	if err := db.RecordHostKey(ctx, ep, pubInfo, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey: %v", err)
	}
	signerPort := &testSignerPort{signer: cliSigner, pub: cliPub}
	d, err := dial.NewDialer(dial.Config{
		HostTrust:          db,
		Agent:              signerPort,
		X11:                x11Port,
		Clock:              clk,
		Entropy:            sim.NewSeededRand(73),
		DialContext:        spec.dialFunc(),
		DisallowForwardX11: disallowX11,
		DiagnosticSink:     diag,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), layer)
	conn, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	return conn, <-spec.serverConnCh
}

func TestDial_X11TrustedCookieSwapOrderAndSubsystemRejection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	spec, pubInfo := newLoopbackSSHSpec(t)
	spec.allowAuthAgentReq = true
	spec.allowX11Req = true
	spec.subsystems["sftp"] = true

	realCookie := []byte{0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	x11Port := sim.NewSimX11Forward(sim.NewSeededRand(79))
	x11Port.SetScreenNumber(3)
	x11Port.SetRealCookie(realCookie)

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	var (
		seenMu   sync.Mutex
		seenPkts []chanconn.X11SetupPacket
	)
	x11Port.SetDialHandler(func(_ context.Context, _ ports.X11ForwardSpec) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = n.Go(func(context.Context) error {
			defer func() { _ = c2.Close() }()
			pkt, rErr := chanconn.ReadX11ConnectionSetup(c2)
			if rErr != nil {
				return nil
			}
			seenMu.Lock()
			seenPkts = append(seenPkts, pkt)
			seenMu.Unlock()
			buf := make([]byte, 32)
			rn, _ := c2.Read(buf)
			if rn > 0 {
				_, _ = c2.Write(buf[:rn])
			}
			return nil
		})
		return c1, nil
	})

	layer := option.UnsetOptionLayer().
		WithForwardAgent(true).
		WithForwardX11(true).
		WithForwardX11Trusted(true)
	conn, sConn := mustDialX11TestHarness(t, ctx, spec, pubInfo, x11Port, nil, nil, false, layer)
	defer func() { _ = conn.Close() }()

	x11Spec, faSpec, ptyReq := mustBuildX11SessionReqParts(t)

	// StartSubsystem must reject ForwardX11 without sending x11-req.
	subSess, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession subsystem: %v", err)
	}
	sub := subSess.(ports.SubsystemRemoteSession)
	if sErr := sub.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardX11: algebraic.Some(x11Spec)}); !errors.Is(sErr, ports.ErrUnsupported) {
		t.Fatalf("StartSubsystem with ForwardX11 = %v, want ErrUnsupported", sErr)
	}
	_ = subSess.Close()

	// StartShell with ForwardAgent + ForwardX11 + Env + PTY.
	sess, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession shell: %v", err)
	}
	inW, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	var outBuf bytes.Buffer
	if err := sess.StartShell(ctx, ports.ExecStreams{
		Stdout:       &outBuf,
		PTY:          algebraic.Some(ptyReq),
		Env:          map[string]string{"FOO": "bar"},
		ForwardAgent: algebraic.Some(faSpec),
		ForwardX11:   algebraic.Some(x11Spec),
	}); err != nil {
		t.Fatalf("StartShell: %v", err)
	}

	spec.mu.Lock()
	order := slices.Clone(spec.seenReqOrder)
	reqs := slices.Clone(spec.seenX11Reqs)
	spec.mu.Unlock()

	wantOrder := []string{"auth-agent-req@openssh.com", "x11-req", "env", "pty-req", "shell"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("request order = %v, want %v", order, wantOrder)
	}
	if len(reqs) != 1 || reqs[0].SingleConnection || reqs[0].AuthProtocol != chanconn.X11AuthProtoMIT || reqs[0].ScreenNumber != 3 {
		t.Fatalf("unexpected x11-req payload: %+v", reqs)
	}
	fakeCookie, err := hex.DecodeString(reqs[0].AuthCookie)
	if err != nil || len(fakeCookie) != chanconn.X11CookieBytes || bytes.Equal(fakeCookie, realCookie) {
		t.Fatalf("remote received invalid or real cookie: %q", reqs[0].AuthCookie)
	}

	// Server opens inbound "x11" channel carrying the fake cookie -> client swaps to real cookie!
	assertLoopbackX11ChannelEcho(t, n, sConn, fakeCookie, []byte("x11-e2e-echo"))

	seenMu.Lock()
	if len(seenPkts) != 1 || !bytes.Equal(seenPkts[0].AuthData, realCookie) {
		seenMu.Unlock()
		t.Fatalf("local X server did not receive swapped real cookie: %+v", seenPkts)
	}
	seenMu.Unlock()

	_ = inW.Close()
	if _, err := sess.Wait(ctx); err != nil {
		t.Fatalf("sess.Wait: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("sess.Close: %v", err)
	}
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("expected X11 binding closed after session exit, active=%d", x11Port.ActiveBindings())
	}
}

func mustBuildX11SessionReqParts(t *testing.T) (ports.X11ForwardSpec, inventory.AgentSpec, ports.PTYRequest) {
	t.Helper()
	x11Spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: true,
		Strict:  true,
		Display: algebraic.Some(":0.3"),
	})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}
	faSpec, err := inventory.ParseAgentSpec("default")
	if err != nil {
		t.Fatalf("ParseAgentSpec: %v", err)
	}
	ptySize, err := ports.NewTerminalSize(80, 24)
	if err != nil {
		t.Fatalf("NewTerminalSize: %v", err)
	}
	ptyReq, err := ports.NewPTYRequest("xterm-256color", ptySize)
	if err != nil {
		t.Fatalf("NewPTYRequest: %v", err)
	}
	return x11Spec, faSpec, ptyReq
}

func assertLoopbackX11ChannelEcho(t *testing.T, n *conc.Nursery, sConn *ssh.ServerConn, fakeCookie, payload []byte) {
	t.Helper()
	extra := ssh.Marshal(struct {
		Addr string
		Port uint32
	}{Addr: "127.0.0.1", Port: 51234})
	xCh, xReqs, err := sConn.OpenChannel(chanconn.X11ChannelType, extra)
	if err != nil {
		t.Fatalf("server OpenChannel(x11): %v", err)
	}
	_ = n.Go(func(context.Context) error { ssh.DiscardRequests(xReqs); return nil })
	if _, err := xCh.Write(buildLoopbackX11Setup('l', 11, 0, chanconn.X11AuthProtoMIT, fakeCookie)); err != nil {
		t.Fatalf("xCh.Write setup: %v", err)
	}
	if _, err := xCh.Write(payload); err != nil {
		t.Fatalf("xCh.Write payload: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(xCh, reply); err != nil || !bytes.Equal(reply, payload) {
		t.Fatalf("x11 echo = %q, err=%v", reply, err)
	}
	_ = xCh.Close()
}

func TestDial_X11UntrustedTimeoutAndTrustCeiling(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	spec, pubInfo := newLoopbackSSHSpec(t)
	spec.allowX11Req = true

	clk := sim.NewSimClock(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
	x11Port := sim.NewSimX11Forward(sim.NewSeededRand(83))
	layer := option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(false)
	conn, sConn := mustDialX11TestHarness(t, ctx, spec, pubInfo, x11Port, clk, nil, false, layer)
	defer func() { _ = conn.Close() }()

	// Trusted request on untrusted hop must fail closed with ErrPermissionDenied.
	trustedSpec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{Trusted: true, Strict: true, Display: algebraic.Some(":0")})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec trusted: %v", err)
	}
	sDenied, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession denied: %v", err)
	}
	if err := sDenied.StartShell(ctx, ports.ExecStreams{ForwardX11: algebraic.Some(trustedSpec)}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("trusted on untrusted hop = %v, want ErrPermissionDenied", err)
	}
	_ = sDenied.Close()

	// Untrusted request with 15m timeout succeeds, then expires on virtual clock advance.
	untrustedSpec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: false,
		Strict:  true,
		Timeout: algebraic.FromStdDuration(15 * time.Minute),
		Display: algebraic.Some(":0"),
	})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec untrusted: %v", err)
	}
	sess, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession untrusted: %v", err)
	}
	inW, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := sess.StartShell(ctx, ports.ExecStreams{ForwardX11: algebraic.Some(untrustedSpec)}); err != nil {
		t.Fatalf("StartShell untrusted: %v", err)
	}

	clk.Advance(15 * time.Minute)
	if ch, _, oErr := sConn.OpenChannel(chanconn.X11ChannelType, nil); oErr == nil {
		_ = ch.Close()
		t.Fatal("expected server OpenChannel(x11) to be rejected after timeout expiry")
	}

	_ = inW.Close()
	_, _ = sess.Wait(ctx)
	_ = sess.Close()
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("expected bindings released, active=%d", x11Port.ActiveBindings())
	}
}

func TestDial_X11StrictVsNonStrictRemoteRejectionAndDisallow(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	spec, pubInfo := newLoopbackSSHSpec(t)
	spec.allowX11Req = false // remote sshd rejects x11-req

	diag := sim.NewSimDiagnosticSink()
	x11Port := sim.NewSimX11Forward(sim.NewSeededRand(89))
	layer := option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true)
	conn, _ := mustDialX11TestHarness(t, ctx, spec, pubInfo, x11Port, nil, diag, false, layer)
	defer func() { _ = conn.Close() }()

	strictSpec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{Trusted: true, Strict: true, Display: algebraic.Some(":0")})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec strict: %v", err)
	}
	sStrict, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession strict: %v", err)
	}
	if err := sStrict.StartShell(ctx, ports.ExecStreams{ForwardX11: algebraic.Some(strictSpec)}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("strict remote rejection = %v, want ErrUnsupported (KeyDialX11Rejected)", err)
	}
	_ = sStrict.Close()
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("strict rejection leaked binding: active=%d", x11Port.ActiveBindings())
	}

	nonStrictSpec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{Trusted: true, Strict: false, Display: algebraic.Some(":0")})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec non-strict: %v", err)
	}
	sRelaxed, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession non-strict: %v", err)
	}
	inW, err := sRelaxed.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	var outBuf bytes.Buffer
	if err := sRelaxed.StartShell(ctx, ports.ExecStreams{
		Stdout:     &outBuf,
		ForwardX11: algebraic.Some(nonStrictSpec),
	}); err != nil {
		t.Fatalf("non-strict remote rejection should continue session, got %v", err)
	}
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("non-strict rejection should revoke X11 binding immediately, active=%d", x11Port.ActiveBindings())
	}
	_, _ = inW.Write([]byte("still-alive"))
	_ = inW.Close()
	if _, err := sRelaxed.Wait(ctx); err != nil {
		t.Fatalf("Wait non-strict: %v", err)
	}
	_ = sRelaxed.Close()
	if outBuf.String() != "still-alive" {
		t.Fatalf("non-strict session stdout = %q, want still-alive", outBuf.String())
	}
	if len(diag.Records()) == 0 {
		t.Fatal("expected level-1 diagnostic emitted on non-strict x11-req rejection")
	}

	// DisallowForwardX11=true: strict fails closed, non-strict degrades cleanly.
	spec2, pubInfo2 := newLoopbackSSHSpec(t)
	spec2.allowX11Req = true
	connDis, _ := mustDialX11TestHarness(t, ctx, spec2, pubInfo2, x11Port, nil, diag, true, layer)
	defer func() { _ = connDis.Close() }()

	sDisStrict, err := connDis.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession disallowed strict: %v", err)
	}
	if err := sDisStrict.StartShell(ctx, ports.ExecStreams{ForwardX11: algebraic.Some(strictSpec)}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("disallowed strict = %v, want ErrPermissionDenied", err)
	}
	_ = sDisStrict.Close()

	sDisRelaxed, err := connDis.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession disallowed relaxed: %v", err)
	}
	inW2, _ := sDisRelaxed.StdinPipe()
	if err := sDisRelaxed.StartShell(ctx, ports.ExecStreams{ForwardX11: algebraic.Some(nonStrictSpec)}); err != nil {
		t.Fatalf("disallowed non-strict should continue session, got %v", err)
	}
	_ = inW2.Close()
	_, _ = sDisRelaxed.Wait(ctx)
	_ = sDisRelaxed.Close()
}
