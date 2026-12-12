package muxstream_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func mustX11MuxSpec(t *testing.T, in ports.X11ForwardSpecInput) ports.X11ForwardSpec {
	t.Helper()
	spec, err := ports.NewX11ForwardSpec(in)
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}
	return spec
}

func TestMuxStream_CapAndForwardX11CodecRoundTripAndCorrupt(t *testing.T) {
	if !muxstream.AllXOpsCaps.Has(muxstream.CapXOpsForwardX11) {
		t.Fatal("AllXOpsCaps must include CapXOpsForwardX11")
	}
	exts := map[string]string{
		muxstream.ExtXOpsStreamMux:     "1",
		muxstream.ExtXOpsStreamMuxCaps: muxstream.FormatXOpsCaps(muxstream.AllXOpsCaps),
	}
	parsed := muxstream.ParseXOpsCaps(exts)
	if !parsed.Has(muxstream.CapXOpsForwardX11) {
		t.Fatalf("ParseXOpsCaps missing CapXOpsForwardX11 from %q", exts[muxstream.ExtXOpsStreamMuxCaps])
	}

	// Remaining() == 0 (old client) -> None, nil.
	emptyRd := muxstream.NewReader(nil)
	if got, err := muxstream.DecodeForwardX11Opt(&emptyRd); err != nil || got.IsSome() {
		t.Fatalf("empty reader = (%v,%v), want (None,nil)", got, err)
	}

	// None round-trip.
	noneWire := muxstream.EncodeForwardX11Opt(nil, algebraic.None[ports.X11ForwardSpec]())
	noneRd := muxstream.NewReader(noneWire)
	if got, err := muxstream.DecodeForwardX11Opt(&noneRd); err != nil || got.IsSome() {
		t.Fatalf("None round-trip = (%v,%v), want (None,nil)", got, err)
	}

	// Full untrusted round-trip.
	xa, err := pathalg.ParseLocalSourcePath("/tmp/.Xauthority")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	xl, err := option.ParseXAuthLocation("/opt/X11/bin/xauth")
	if err != nil {
		t.Fatalf("ParseXAuthLocation: %v", err)
	}
	fullSpec := mustX11MuxSpec(t, ports.X11ForwardSpecInput{
		Trusted:       false,
		Strict:        true,
		Timeout:       algebraic.FromStdDuration(20 * time.Minute),
		Display:       algebraic.Some(":10.1"),
		XAuthority:    algebraic.Some(xa),
		XAuthLocation: algebraic.Some(xl),
	})
	wire := muxstream.EncodeForwardX11Opt(nil, algebraic.Some(fullSpec))
	rd := muxstream.NewReader(wire)
	gotOpt, err := muxstream.DecodeForwardX11Opt(&rd)
	if err != nil {
		t.Fatalf("DecodeForwardX11Opt full: %v", err)
	}
	got, ok := gotOpt.Get()
	if !ok || !got.Equal(fullSpec) || rd.Remaining() != 0 {
		t.Fatalf("full round-trip mismatch: got=%+v ok=%v rem=%d", got, ok, rd.Remaining())
	}

	// Corrupt cases fail closed.
	badFlag := muxstream.AppendU32(nil, 2)
	r1 := muxstream.NewReader(badFlag)
	if _, err := muxstream.DecodeForwardX11Opt(&r1); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("bad flag = %v, want ErrCorruptData", err)
	}

	// Unknown bits.
	badBits := muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendU32(muxstream.AppendU32(muxstream.AppendU32(nil, 1), 1<<10), 0), ""), ""), "")
	r2 := muxstream.NewReader(badBits)
	if _, err := muxstream.DecodeForwardX11Opt(&r2); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("unknown bits = %v, want ErrCorruptData", err)
	}

	// Trusted with non-zero timeout.
	badTrustedTO := muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendU32(muxstream.AppendU32(muxstream.AppendU32(nil, 1), 1), 60), ""), ""), "")
	r3 := muxstream.NewReader(badTrustedTO)
	if _, err := muxstream.DecodeForwardX11Opt(&r3); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("trusted with non-zero timeout = %v, want ErrCorruptData", err)
	}
}

type x11CaptureSession struct {
	ports.RemoteSession
	gotStreams ports.ExecStreams
}

func (s *x11CaptureSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.gotStreams = streams
	return s.RemoteSession.Start(ctx, cmd, streams)
}

func (s *x11CaptureSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	s.gotStreams = streams
	return s.RemoteSession.StartShell(ctx, streams)
}

func (s *x11CaptureSession) StartSubsystem(ctx context.Context, sub string, streams ports.ExecStreams) error {
	s.gotStreams = streams
	if ss, ok := s.RemoteSession.(ports.SubsystemRemoteSession); ok {
		return ss.StartSubsystem(ctx, sub, streams)
	}
	return s.RemoteSession.StartShell(ctx, streams)
}

func TestMuxStream_X11FrameAlignmentWithoutAgentCapAndSubsystemReject(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	wantSpec := mustX11MuxSpec(t, ports.X11ForwardSpecInput{
		Trusted: true,
		Strict:  true,
		Display: algebraic.Some(":0"),
	})

	// 1. Peer negotiates CapXOpsForwardX11 WITHOUT CapXOpsForwardAgent: frame alignment MUST still hold!
	c1, c2 := net.Pipe()
	rawSess, err := up.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	capSess := &x11CaptureSession{RemoteSession: rawSess}
	srvDone := make(chan struct{})
	_ = n.Go(func(c context.Context) error {
		defer close(srvDone)
		defer func() { _ = c2.Close() }()
		muxstream.ServeSessionBridgeWithPolicies(c, c2, capSess, nil, nil)
		return nil
	})
	cliSess, err := muxstream.NewRemoteSessionWithCaps(n, func() bool { return true }, c1, muxstream.CapXOpsStreamMux|muxstream.CapXOpsForwardX11)
	if err != nil {
		t.Fatalf("NewRemoteSessionWithCaps: %v", err)
	}
	if err := cliSess.StartShell(ctx, ports.ExecStreams{ForwardX11: algebraic.Some(wantSpec)}); err != nil {
		t.Fatalf("StartShell X11-only caps: %v", err)
	}
	_ = cliSess.Close()
	<-srvDone
	_ = rawSess.Close()

	if capSess.gotStreams.ForwardAgent.IsSome() {
		t.Fatalf("ForwardAgent should be None, got %v", capSess.gotStreams.ForwardAgent)
	}
	gotX11, ok := capSess.gotStreams.ForwardX11.Get()
	if !ok || !gotX11.Equal(wantSpec) {
		t.Fatalf("decoded ForwardX11 = (%+v, %v), want %+v", gotX11, ok, wantSpec)
	}

	// 2. Client without CapXOpsForwardX11 fails closed with ErrUnsupported.
	c3, c4 := net.Pipe()
	defer func() { _ = c3.Close(); _ = c4.Close() }()
	oldCli, err := muxstream.NewRemoteSessionWithCaps(n, func() bool { return true }, c3, muxstream.CapXOpsStreamMux|muxstream.CapXOpsForwardAgent)
	if err != nil {
		t.Fatalf("NewRemoteSessionWithCaps old: %v", err)
	}
	if err := oldCli.StartShell(ctx, ports.ExecStreams{ForwardX11: algebraic.Some(wantSpec)}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("StartShell without CapXOpsForwardX11 = %v, want ErrUnsupported", err)
	}
	_ = oldCli.Close()

	// 3. Client StartSubsystem rejects ForwardX11 with ErrUnsupported.
	c5, c6 := net.Pipe()
	defer func() { _ = c5.Close(); _ = c6.Close() }()
	subCli, err := muxstream.NewRemoteSessionWithCaps(n, func() bool { return true }, c5, muxstream.AllXOpsCaps)
	if err != nil {
		t.Fatalf("NewRemoteSessionWithCaps sub: %v", err)
	}
	if err := subCli.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardX11: algebraic.Some(wantSpec)}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("StartSubsystem with ForwardX11 = %v, want ErrUnsupported", err)
	}
	_ = subCli.Close()

	// 4. Forged wire SessMsgStartSubsystem carrying ForwardX11 is rejected server-side with ErrUnsupported.
	c7, c8 := net.Pipe()
	rawSubSess, err := up.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession forged sub: %v", err)
	}
	forgedDone := make(chan struct{})
	_ = n.Go(func(c context.Context) error {
		defer close(forgedDone)
		defer func() { _ = c8.Close() }()
		muxstream.ServeSessionBridgeWithPolicies(c, c8, rawSubSess, nil, nil)
		return nil
	})
	body := muxstream.AppendStr(nil, "sftp")
	body = muxstream.EncodePTYAndEnv(body, algebraic.None[ports.PTYRequest](), nil)
	body = muxstream.EncodeForwardAgentOpt(body, algebraic.None[inventory.AgentSpec]())
	body = muxstream.EncodeForwardX11Opt(body, algebraic.Some(wantSpec))
	if err := muxstream.WritePacket(c7, muxstream.SessMsgStartSubsystem, body); err != nil {
		t.Fatalf("WritePacket forged subsystem: %v", err)
	}
	respType, respBody, err := muxstream.ReadPacket(c7)
	if err != nil || respType != muxstream.SessMsgStarted {
		t.Fatalf("ReadPacket forged subsystem reply: type=%#x err=%v", respType, err)
	}
	rr := muxstream.NewReader(respBody)
	okFlag, _ := rr.ReadUint32()
	if okFlag != 0 {
		t.Fatal("forged subsystem with ForwardX11 must be rejected server-side")
	}
	_ = c7.Close()
	<-forgedDone
	_ = rawSubSess.Close()
}
