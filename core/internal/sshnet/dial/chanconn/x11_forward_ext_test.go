package chanconn_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type fixedEntropy struct {
	data []byte
}

func (e fixedEntropy) Read(p []byte) (int, error) {
	if len(e.data) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, e.data)
	return n, nil
}

func newX11RFC4254NewChannel() *rfc4254NewChannel {
	return &rfc4254NewChannel{
		chType:   chanconn.X11ChannelType,
		ch:       newRFC4254Channel(),
		accepted: make(chan struct{}),
		rejected: make(chan ssh.RejectionReason, 1),
	}
}

func mustX11Spec(t *testing.T, trusted bool, timeout time.Duration) ports.X11ForwardSpec {
	t.Helper()
	spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: trusted,
		Strict:  true,
		Timeout: algebraic.FromStdDuration(timeout),
		Display: algebraic.Some(":0"),
	})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}
	return spec
}

func TestX11ForwardRouter_PolicyValidationAndEntropyErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	x11Port := sim.NewSimX11Forward(sim.NewSeededRand(7))
	router := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		X11:          x11Port,
		Entropy:      sim.NewSeededRand(11),
		AllowTrusted: false,
	})
	defer func() { _ = router.Close() }()

	var nilCtx context.Context
	if _, _, err := router.ActivateSession(nilCtx, mustX11Spec(t, false, 20*time.Minute)); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx = %v, want ErrNilContext", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := router.ActivateSession(canceledCtx, mustX11Spec(t, false, 20*time.Minute)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx = %v, want context.Canceled", err)
	}
	var zeroSpec ports.X11ForwardSpec
	if _, _, err := router.ActivateSession(ctx, zeroSpec); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("invalid spec = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := router.ActivateSession(ctx, mustX11Spec(t, true, 0)); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("trusted with AllowTrusted=false = %v, want ErrPermissionDenied", err)
	}

	disallowedRouter := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		X11:          x11Port,
		Disallow:     true,
		AllowTrusted: true,
	})
	if _, _, err := disallowedRouter.ActivateSession(ctx, mustX11Spec(t, false, 0)); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("disallowed router = %v, want ErrPermissionDenied", err)
	}

	nilPortRouter := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		AllowTrusted: true,
	})
	if _, _, err := nilPortRouter.ActivateSession(ctx, mustX11Spec(t, true, 0)); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("nil X11 port = %v, want ErrUnsupported", err)
	}

	zeroEntRouter := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		X11:          x11Port,
		Entropy:      fixedEntropy{data: make([]byte, 16)},
		AllowTrusted: true,
	})
	if _, _, err := zeroEntRouter.ActivateSession(ctx, mustX11Spec(t, true, 0)); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("all-zero entropy = %v, want ErrCorruptData", err)
	}
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("binding leaked after zero entropy error: active=%d", x11Port.ActiveBindings())
	}

	shortEntRouter := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		X11:          x11Port,
		Entropy:      fixedEntropy{data: nil},
		AllowTrusted: true,
	})
	if _, _, err := shortEntRouter.ActivateSession(ctx, mustX11Spec(t, true, 0)); !errors.Is(err, ports.ErrEntropyShortRead) {
		t.Fatalf("short entropy = %v, want ErrEntropyShortRead", err)
	}
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("binding leaked after short entropy error: active=%d", x11Port.ActiveBindings())
	}
}

func TestX11ForwardRouter_CookieSwapBadCookieAndNoRealAuth(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	realCookie := []byte{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc}
	x11Port := sim.NewSimX11Forward(sim.NewSeededRand(19))
	x11Port.SetScreenNumber(1)
	x11Port.SetRealCookie(realCookie)

	var (
		seenMu   sync.Mutex
		seenPkts []chanconn.X11SetupPacket
	)
	x11Port.SetDialHandler(func(_ context.Context, _ ports.X11ForwardSpec) (net.Conn, error) {
		c1, c2 := newHalfClosePipePair()
		_ = n.Go(func(context.Context) error {
			defer func() { _ = c2.Close() }()
			pkt, rErr := chanconn.ReadX11ConnectionSetup(c2)
			if rErr != nil {
				return nil
			}
			seenMu.Lock()
			seenPkts = append(seenPkts, pkt)
			seenMu.Unlock()
			_, _ = io.Copy(c2, c2)
			return nil
		})
		return c1, nil
	})

	router := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		X11:          x11Port,
		Entropy:      sim.NewSeededRand(23),
		AllowTrusted: true,
	})
	incoming := make(chan ssh.NewChannel, 8)
	if err := router.StartDrain(incoming); err != nil {
		t.Fatalf("StartDrain: %v", err)
	}
	defer func() {
		close(incoming)
		_ = n.Close()
		_ = router.Close()
	}()

	// 1. Precheck rejects before Accept when no session is active.
	unauthCh := newX11RFC4254NewChannel()
	incoming <- unauthCh
	if reason := <-unauthCh.rejected; reason != ssh.Prohibited {
		t.Fatalf("inactive session reject reason = %v, want Prohibited", reason)
	}

	act, ok, err := router.ActivateSession(ctx, mustX11Spec(t, true, 0))
	if err != nil || !ok || act.Revoke == nil {
		t.Fatalf("ActivateSession failed: ok=%v err=%v", ok, err)
	}
	if act.AuthProtocol != chanconn.X11AuthProtoMIT || act.ScreenNumber != 1 || len(act.FakeCookieHex) != 32 {
		t.Fatalf("unexpected activation: %+v", act)
	}
	fakeBytes, err := hex.DecodeString(act.FakeCookieHex)
	if err != nil {
		t.Fatalf("DecodeString fake cookie: %v", err)
	}
	if bytes.Equal(fakeBytes, realCookie) {
		t.Fatal("fake cookie must not equal real cookie")
	}

	// 2. Wrong cookie returns X11 Failed reply (LE) and NEVER dials local X server.
	assertX11BadCookieRejected(t, n, incoming, x11Port, fakeBytes)

	// 3. Valid fake cookie is swapped with REAL cookie and spliced bidirectionally (both 'l' and 'B').
	for _, bo := range []byte{'l', 'B'} {
		assertX11CookieSwapEcho(t, n, incoming, bo, fakeBytes, []byte("x11-window-frame-"+string(bo)))
	}

	seenMu.Lock()
	if len(seenPkts) != 2 {
		seenMu.Unlock()
		t.Fatalf("expected 2 packets at local X server, got %d", len(seenPkts))
	}
	for i, pkt := range seenPkts {
		if pkt.AuthName != chanconn.X11AuthProtoMIT || !bytes.Equal(pkt.AuthData, realCookie) {
			seenMu.Unlock()
			t.Fatalf("pkt[%d] did not receive real cookie: name=%q data=%x", i, pkt.AuthName, pkt.AuthData)
		}
	}
	seenMu.Unlock()

	act.Revoke()
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("expected binding released after Revoke, active=%d", x11Port.ActiveBindings())
	}

	// 4. Trusted mode without local real auth strips auth fields when forwarding to local X server.
	x11Port.SetRealCookie(nil)
	noAuthAct, ok, err := router.ActivateSession(ctx, mustX11Spec(t, true, 0))
	if err != nil || !ok {
		t.Fatalf("ActivateSession no-real-auth: ok=%v err=%v", ok, err)
	}
	noAuthFake, _ := hex.DecodeString(noAuthAct.FakeCookieHex)
	assertX11CookieSwapEcho(t, n, incoming, 'l', noAuthFake, []byte("no-auth-ok"))
	noAuthAct.Revoke()

	seenMu.Lock()
	last := seenPkts[len(seenPkts)-1]
	seenMu.Unlock()
	if last.AuthName != "" || len(last.AuthData) != 0 {
		t.Fatalf("expected empty local auth when HasRealAuth=false, got (%q,%x)", last.AuthName, last.AuthData)
	}
}

func assertX11BadCookieRejected(
	t *testing.T,
	n *conc.Nursery,
	incoming chan<- ssh.NewChannel,
	x11Port *sim.SimX11Forward,
	fakeBytes []byte,
) {
	t.Helper()
	badCh := newX11RFC4254NewChannel()
	incoming <- badCh
	<-badCh.accepted
	wrongCookie := bytes.Clone(fakeBytes)
	wrongCookie[0] ^= 0xff
	replyDone := make(chan []byte, 1)
	_ = n.Go(func(context.Context) error {
		got, _ := io.ReadAll(badCh.ch.peerR)
		replyDone <- got
		return nil
	})
	_, _ = badCh.ch.peerW.Write(buildRawX11Setup('l', 11, 0, chanconn.X11AuthProtoMIT, wrongCookie))
	reply := <-replyDone
	<-badCh.ch.closedCh
	if len(reply) < 8 || reply[0] != 0 || binary.LittleEndian.Uint16(reply[2:4]) != 11 {
		t.Fatalf("expected X11 Failed reply in LE, got %x", reply)
	}
	if x11Port.DialCount() != 0 {
		t.Fatalf("local X server must NOT be dialed on cookie mismatch, got DialCount=%d", x11Port.DialCount())
	}
}

func assertX11CookieSwapEcho(
	t *testing.T,
	n *conc.Nursery,
	incoming chan<- ssh.NewChannel,
	byteOrder byte,
	fakeCookie []byte,
	payload []byte,
) {
	t.Helper()
	ch := newX11RFC4254NewChannel()
	incoming <- ch
	<-ch.accepted
	echoDone := make(chan []byte, 1)
	_ = n.Go(func(context.Context) error {
		got, _ := io.ReadAll(ch.ch.peerR)
		echoDone <- got
		return nil
	})
	_, _ = ch.ch.peerW.Write(buildRawX11Setup(byteOrder, 11, 0, chanconn.X11AuthProtoMIT, fakeCookie))
	_, _ = ch.ch.peerW.Write(payload)
	_ = ch.ch.peerW.Close()
	gotEcho := <-echoDone
	<-ch.ch.closedCh
	if !bytes.Equal(gotEcho, payload) {
		t.Fatalf("byteOrder=%c echo mismatch: got=%q want=%q", byteOrder, gotEcho, payload)
	}
}

func TestX11ForwardRouter_TimeoutExpiryAndSetupDeadlineWithSimClock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	clk := sim.NewSimClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	x11Port := sim.NewSimX11Forward(sim.NewSeededRand(31))
	x11Port.SetDialHandler(func(_ context.Context, _ ports.X11ForwardSpec) (net.Conn, error) {
		c1, c2 := newHalfClosePipePair()
		_ = n.Go(func(context.Context) error {
			defer func() { _ = c2.Close() }()
			if _, rErr := chanconn.ReadX11ConnectionSetup(c2); rErr != nil {
				return nil
			}
			_, _ = io.Copy(c2, c2)
			return nil
		})
		return c1, nil
	})

	router := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		X11:          x11Port,
		Clock:        clk,
		Entropy:      sim.NewSeededRand(37),
		AllowTrusted: true,
		SetupTimeout: 10 * time.Second,
	})
	incoming := make(chan ssh.NewChannel, 8)
	if err := router.StartDrain(incoming); err != nil {
		t.Fatalf("StartDrain: %v", err)
	}
	defer func() {
		close(incoming)
		_ = n.Close()
		_ = router.Close()
	}()

	// Activate untrusted session with 20m timeout.
	untrustedAct, ok, err := router.ActivateSession(ctx, mustX11Spec(t, false, 20*time.Minute))
	if err != nil || !ok {
		t.Fatalf("ActivateSession untrusted: ok=%v err=%v", ok, err)
	}
	defer untrustedAct.Revoke()
	untrustedFake, _ := hex.DecodeString(untrustedAct.FakeCookieHex)

	// Open an active channel BEFORE timeout expires.
	liveCh := newX11RFC4254NewChannel()
	incoming <- liveCh
	<-liveCh.accepted
	_, _ = liveCh.ch.peerW.Write(buildRawX11Setup('l', 11, 0, chanconn.X11AuthProtoMIT, untrustedFake))
	_, _ = liveCh.ch.peerW.Write([]byte("before-expiry"))
	buf := make([]byte, len("before-expiry"))
	if _, err := io.ReadFull(liveCh.ch.peerR, buf); err != nil || string(buf) != "before-expiry" {
		t.Fatalf("before-expiry read = %q, err=%v", buf, err)
	}

	// Advance clock past 20m timeout.
	clk.Advance(20 * time.Minute)

	// Existing channel continues unaffected!
	_, _ = liveCh.ch.peerW.Write([]byte("after-expiry"))
	buf2 := make([]byte, len("after-expiry"))
	if _, err := io.ReadFull(liveCh.ch.peerR, buf2); err != nil || string(buf2) != "after-expiry" {
		t.Fatalf("after-expiry existing channel read = %q, err=%v", buf2, err)
	}
	_ = liveCh.ch.peerW.Close()
	<-liveCh.ch.closedCh

	// New incoming channel rejected at precheck when only expired session exists.
	expPrecheckCh := newX11RFC4254NewChannel()
	incoming <- expPrecheckCh
	if reason := <-expPrecheckCh.rejected; reason != ssh.Prohibited {
		t.Fatalf("expired precheck reason = %v, want Prohibited", reason)
	}

	// Activate a trusted session so precheck passes; presenting expired untrusted fake cookie still returns X11 Failed!
	trustedAct, ok, err := router.ActivateSession(ctx, mustX11Spec(t, true, 0))
	if err != nil || !ok {
		t.Fatalf("ActivateSession trusted: ok=%v err=%v", ok, err)
	}
	defer trustedAct.Revoke()

	dialsBefore := x11Port.DialCount()
	expMatchCh := newX11RFC4254NewChannel()
	incoming <- expMatchCh
	<-expMatchCh.accepted
	replyDone := make(chan []byte, 1)
	_ = n.Go(func(context.Context) error {
		got, _ := io.ReadAll(expMatchCh.ch.peerR)
		replyDone <- got
		return nil
	})
	_, _ = expMatchCh.ch.peerW.Write(buildRawX11Setup('B', 11, 0, chanconn.X11AuthProtoMIT, untrustedFake))
	reply := <-replyDone
	<-expMatchCh.ch.closedCh
	if len(reply) < 8 || reply[0] != 0 || !bytes.Contains(reply, []byte("timeout expired")) {
		t.Fatalf("expected timeout expired X11 Failed reply, got %q", reply)
	}
	if x11Port.DialCount() != dialsBefore {
		t.Fatalf("expired fake cookie must not dial local display")
	}

	// Stalled setup handshake triggers 10s PausableDeadline on virtual clock without leaking.
	stalledCh := newX11RFC4254NewChannel()
	incoming <- stalledCh
	<-stalledCh.accepted
	waitCtx, waitCancel := context.WithTimeout(ctx, 2*time.Second)
	defer waitCancel()
	if err := clk.WaitPending(waitCtx, 1); err != nil {
		t.Fatalf("WaitPending for 10s setup timer: %v", err)
	}
	clk.Advance(10 * time.Second)
	select {
	case <-stalledCh.ch.closedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("stalled setup channel was not closed after 10s virtual clock deadline")
	}
}

func TestX11ForwardRouter_ConcurrencyCapAndRevokeRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	x11Port := sim.NewSimX11Forward(sim.NewSeededRand(41))

	dialEntered := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	x11Port.SetDialHandler(func(_ context.Context, _ ports.X11ForwardSpec) (net.Conn, error) {
		select {
		case dialEntered <- struct{}{}:
		default:
		}
		<-releaseDial
		c1, c2 := newHalfClosePipePair()
		_ = n.Go(func(context.Context) error {
			defer func() { _ = c2.Close() }()
			_, _ = io.Copy(io.Discard, c2)
			return nil
		})
		return c1, nil
	})

	router := chanconn.NewX11ForwardRouter(chanconn.X11ForwardRouterConfig{
		LifeNursery:  n,
		X11:          x11Port,
		Entropy:      sim.NewSeededRand(43),
		AllowTrusted: true,
	})
	incoming := make(chan ssh.NewChannel, 80)
	if err := router.StartDrain(incoming); err != nil {
		t.Fatalf("StartDrain: %v", err)
	}
	defer func() {
		close(incoming)
		_ = n.Close()
		_ = router.Close()
	}()

	// 1. Concurrent Revoke while serveX11Channel is inside DialDisplay -> no race, binding stays open until setup finishes, then closes cleanly.
	raceAct, ok, err := router.ActivateSession(ctx, mustX11Spec(t, true, 0))
	if err != nil || !ok {
		t.Fatalf("ActivateSession race: ok=%v err=%v", ok, err)
	}
	raceFake, _ := hex.DecodeString(raceAct.FakeCookieHex)
	raceCh := newX11RFC4254NewChannel()
	incoming <- raceCh
	<-raceCh.accepted
	_, _ = raceCh.ch.peerW.Write(buildRawX11Setup('l', 11, 0, chanconn.X11AuthProtoMIT, raceFake))
	<-dialEntered
	// Revoke concurrently while DialDisplay is in flight!
	raceAct.Revoke()
	if x11Port.ActiveBindings() != 1 {
		t.Fatalf("binding must remain alive while in-flight setup holds ref, active=%d", x11Port.ActiveBindings())
	}
	close(releaseDial)
	_ = raceCh.ch.peerW.Close()
	<-raceCh.ch.closedCh
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("binding must close once in-flight setup releases ref, active=%d", x11Port.ActiveBindings())
	}

	// 2. Concurrency cap 64: 64 held channels accepted, 65th rejected with Prohibited.
	x11Port.SetDialHandler(func(_ context.Context, _ ports.X11ForwardSpec) (net.Conn, error) {
		c1, c2 := newHalfClosePipePair()
		_ = c2.Close()
		return c1, nil
	})
	capAct, ok, err := router.ActivateSession(ctx, mustX11Spec(t, true, 0))
	if err != nil || !ok {
		t.Fatalf("ActivateSession cap: ok=%v err=%v", ok, err)
	}
	defer capAct.Revoke()

	held := make([]*rfc4254NewChannel, 64)
	for i := range 64 {
		nc := newX11RFC4254NewChannel()
		held[i] = nc
		incoming <- nc
		<-nc.accepted
	}
	overflow := newX11RFC4254NewChannel()
	incoming <- overflow
	if reason := <-overflow.rejected; reason != ssh.Prohibited {
		t.Fatalf("65th channel reject reason = %v, want Prohibited", reason)
	}
	for _, nc := range held {
		_ = nc.ch.peerW.Close()
		<-nc.ch.closedCh
	}
}
