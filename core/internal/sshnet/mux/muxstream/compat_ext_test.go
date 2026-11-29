package muxstream_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/ports"
)

// 编译期断言：RemoteSession 必须满足具名可选接口 ports.SubsystemRemoteSession。
var _ ports.SubsystemRemoteSession = (*muxstream.RemoteSession)(nil)

type recordingSubsystemSession struct {
	*scriptedRemoteSession
	mu            sync.Mutex
	lastSubsystem string
	lastAgent     algebraic.Option[inventory.AgentSpec]
}

func newRecordingSubsystemSession() *recordingSubsystemSession {
	base := newScriptedSession(func(_ context.Context, _ execution.CommandPlan, streams ports.ExecStreams, outW, errW *io.PipeWriter) (execution.ExecutionOutcome, error) {
		_ = outW.Close()
		_ = errW.Close()
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}, nil)
	return &recordingSubsystemSession{scriptedRemoteSession: base}
}

func (s *recordingSubsystemSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	s.mu.Lock()
	s.lastAgent = streams.ForwardAgent
	s.mu.Unlock()
	return s.scriptedRemoteSession.StartShell(ctx, streams)
}

func (s *recordingSubsystemSession) StartSubsystem(ctx context.Context, subsystem string, streams ports.ExecStreams) error {
	s.mu.Lock()
	s.lastSubsystem = subsystem
	s.lastAgent = streams.ForwardAgent
	s.mu.Unlock()
	return s.scriptedRemoteSession.StartShell(ctx, streams)
}

func TestMuxStream_HelloCapsAndForwardWireExt(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertHelloCapsRoundTrip(t)
	assertForwardWireExtRoundTrip(t)
}

func assertHelloCapsRoundTrip(t *testing.T) {
	t.Helper()
	var v2Buf bytes.Buffer
	if err := muxstream.WriteHello(&v2Buf, true); err != nil {
		t.Fatalf("WriteHello(v2): %v", err)
	}
	v2Exts, err := muxstream.ReadHello(&v2Buf)
	if err != nil || !muxstream.ParseXOpsCaps(v2Exts).Has(muxstream.AllXOpsCaps) {
		t.Fatalf("v2 HELLO 能力位异常: exts=%v err=%v", v2Exts, err)
	}

	var v1Buf bytes.Buffer
	if err := muxstream.WriteHelloEx(&v1Buf, true, muxstream.CapXOpsStreamMux, nil); err != nil {
		t.Fatalf("WriteHelloEx(v1): %v", err)
	}
	v1Exts, err := muxstream.ReadHello(&v1Buf)
	v1Caps := muxstream.ParseXOpsCaps(v1Exts)
	if err != nil || !v1Caps.Has(muxstream.CapXOpsStreamMux) || v1Caps.Has(muxstream.CapXOpsInspect) || v1Caps.Has(muxstream.CapXOpsSubsystem) {
		t.Fatalf("v1 HELLO 能力位异常: caps=%#x err=%v", v1Caps, err)
	}

	var nativeBuf bytes.Buffer
	if err := muxstream.WriteHello(&nativeBuf, false); err != nil {
		t.Fatalf("WriteHello(native): %v", err)
	}
	nativeExts, err := muxstream.ReadHello(&nativeBuf)
	if err != nil || muxstream.ParseXOpsCaps(nativeExts) != 0 {
		t.Fatalf("原生 HELLO 应无 XOps 能力位: exts=%v err=%v", nativeExts, err)
	}

	unsupBody := muxstream.AppendStr(muxstream.AppendU32(nil, 1), "unsupported mux message 0x7f00000a")
	if err := muxstream.DecodeServerError(muxstream.SFailure, unsupBody); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未知 opcode SFailure = %v, 期望 ErrUnsupported", err)
	}
}

func assertForwardWireExtRoundTrip(t *testing.T) {
	t.Helper()
	dynUnix, err := ports.NewTypedForwardSpec(ports.ForwardDynamic, ports.ForwardEndpointUnix, "/tmp/xops-dyn.sock", ports.ForwardEndpointInvalid, "")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec(-D Unix): %v", err)
	}
	msgType, body, err := muxstream.EncodeForwardWire(7, dynUnix)
	if err != nil || msgType != muxstream.COpenFwd {
		t.Fatalf("EncodeForwardWire(-D Unix) = (%#x, %v)", msgType, err)
	}
	gotID, decDyn, err := muxstream.DecodeForwardWire(body)
	if err != nil || gotID != 7 || !decDyn.Equal(dynUnix) || decDyn.BindKind() != ports.ForwardEndpointUnix {
		t.Fatalf("DecodeForwardWire(-D Unix) = (%d, %+v, %v)", gotID, decDyn, err)
	}

	revDyn, err := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:1080", "")
	if err != nil || !revDyn.IsReverseDynamic() {
		t.Fatalf("NewForwardSpec(-R reverse dynamic): (%+v, %v)", revDyn, err)
	}
	msgType, body, err = muxstream.EncodeForwardWire(9, revDyn)
	if err != nil || msgType != muxstream.COpenFwd {
		t.Fatalf("EncodeForwardWire(-R revDyn) = (%#x, %v)", msgType, err)
	}
	gotID, decRev, err := muxstream.DecodeForwardWire(body)
	if err != nil || gotID != 9 || !decRev.Equal(revDyn) || !decRev.IsReverseDynamic() {
		t.Fatalf("DecodeForwardWire(-R revDyn) = (%d, %+v, %v)", gotID, decRev, err)
	}
}

func TestMuxStream_StartSubsystemAndForwardAgent(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	agA, _ := inventory.ParseAgentSpec("/run/agent-a.sock")
	agB, _ := inventory.ParseAgentSpec("/run/agent-b.sock")

	t.Run("SubsystemRoundTripWithAgent", func(t *testing.T) {
		runSubsystemRoundTripCheck(t, ctx, agA)
	})
	t.Run("AgentPolicyRejectAndStrip", func(t *testing.T) {
		runAgentPolicyBridgeCheck(t, ctx, agA, agB)
	})
	t.Run("V1CapsRejectSubsystemAndAgent", func(t *testing.T) {
		runV1CapsRejectCheck(t, ctx, agA)
	})
	t.Run("RejectInvalidEscapeCharAndNoneAgent", func(t *testing.T) {
		runInvalidStreamArgsRejectCheck(t, ctx)
	})
}

func runInvalidStreamArgsRejectCheck(t *testing.T, ctx context.Context) {
	t.Helper()
	cli, srv := net.Pipe()
	defer func() { _ = srv.Close() }()
	noneAg, _ := inventory.ParseAgentSpec("none")
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		rs, rErr := muxstream.NewRemoteSession(n, func() bool { return true }, cli)
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rs.Close() }()
		if sErr := rs.StartShell(ctx, ports.ExecStreams{EscapeChar: algebraic.Some(muxstream.ZeroVal[option.EscapeCharSpec]())}); !errors.Is(sErr, ports.ErrInvalidArgument) {
			return errors.New("非法 EscapeChar 须返回 ErrInvalidArgument")
		}
		if sErr := rs.StartShell(ctx, ports.ExecStreams{ForwardAgent: algebraic.Some(noneAg)}); !errors.Is(sErr, ports.ErrInvalidArgument) {
			return errors.New("ForwardAgent=none 须返回 ErrInvalidArgument")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("muxstream 参数校验失败: %v", err)
	}
}

func runSubsystemRoundTripCheck(t *testing.T, ctx context.Context, ag inventory.AgentSpec) {
	t.Helper()
	srvSess := newRecordingSubsystemSession()
	cliPipe, srvPipe := net.Pipe()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			muxstream.ServeSessionBridgeWithPolicy(c, srvPipe, srvSess, func(req algebraic.Option[inventory.AgentSpec]) (algebraic.Option[inventory.AgentSpec], error) {
				return req, nil
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		rs, rErr := muxstream.NewRemoteSession(n, func() bool { return true }, cliPipe)
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rs.Close() }()
		if sErr := rs.StartSubsystem(ctx, "netconf", ports.ExecStreams{ForwardAgent: algebraic.Some(ag)}); sErr != nil {
			return sErr
		}
		if dupErr := rs.StartSubsystem(ctx, "netconf", ports.ExecStreams{}); !errors.Is(dupErr, ports.ErrInvalidArgument) {
			return errors.New("重复 StartSubsystem 必须拒绝")
		}
		out, wErr := rs.Wait(ctx)
		if wErr != nil || out == nil || !out.IsValid() {
			return errors.Join(errors.New("StartSubsystem Wait 失败"), wErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StartSubsystem 往返失败: %v", err)
	}
	if srvSess.lastSubsystem != "netconf" {
		t.Fatalf("上游子系统名 = %q, 期望 netconf", srvSess.lastSubsystem)
	}
	if got, ok := srvSess.lastAgent.Get(); !ok || !got.Equal(ag) {
		t.Fatalf("上游 ForwardAgent = (%+v, %v), 期望 %s", got, ok, ag.String())
	}
}

func runAgentPolicyBridgeCheck(t *testing.T, ctx context.Context, wantAg, wrongAg inventory.AgentSpec) {
	t.Helper()
	assertAgentMismatchRejected(t, ctx, wantAg, wrongAg)
	assertAgentDisabledWithheld(t, ctx)
}

func assertAgentMismatchRejected(t *testing.T, ctx context.Context, wantAg, wrongAg inventory.AgentSpec) {
	t.Helper()
	srvSess := newRecordingSubsystemSession()
	cli, srv := net.Pipe()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			muxstream.ServeSessionBridgeWithPolicy(c, srv, srvSess, func(req algebraic.Option[inventory.AgentSpec]) (algebraic.Option[inventory.AgentSpec], error) {
				if spec, ok := req.Get(); ok && !spec.Equal(wantAg) {
					return algebraic.None[inventory.AgentSpec](), ports.ErrPermissionDenied
				}
				return req, nil
			})
			return nil
		})
		rs, rErr := muxstream.NewRemoteSession(n, func() bool { return true }, cli)
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rs.Close() }()
		if sErr := rs.StartShell(ctx, ports.ExecStreams{ForwardAgent: algebraic.Some(wrongAg)}); !errors.Is(sErr, ports.ErrPermissionDenied) {
			return errors.New("策略拒绝的 ForwardAgent 须返回 ErrPermissionDenied")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ForwardAgent 策略拒绝失败: %v", err)
	}
}

func assertAgentDisabledWithheld(t *testing.T, ctx context.Context) {
	t.Helper()
	srvSess := newRecordingSubsystemSession()
	cli, srv := net.Pipe()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			muxstream.ServeSessionBridgeWithPolicy(c, srv, srvSess, func(req algebraic.Option[inventory.AgentSpec]) (algebraic.Option[inventory.AgentSpec], error) {
				return req, nil
			})
			return nil
		})
		rs, rErr := muxstream.NewRemoteSession(n, func() bool { return true }, cli)
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rs.Close() }()
		if sErr := rs.StartShell(ctx, ports.ExecStreams{}); sErr != nil {
			return sErr
		}
		_, wErr := rs.Wait(ctx)
		return wErr
	})
	if err != nil {
		t.Fatalf("乘客禁用 ForwardAgent 失败: %v", err)
	}
	if srvSess.lastAgent.IsSome() {
		t.Fatal("乘客禁用 ForwardAgent 时上游不应收到 AgentSpec")
	}
}

func runV1CapsRejectCheck(t *testing.T, ctx context.Context, ag inventory.AgentSpec) {
	t.Helper()
	cli, srv := net.Pipe()
	defer func() { _ = srv.Close() }()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		rs, rErr := muxstream.NewRemoteSessionWithCaps(n, func() bool { return true }, cli, muxstream.CapXOpsStreamMux)
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rs.Close() }()
		if sErr := rs.StartSubsystem(ctx, "netconf", ports.ExecStreams{}); !errors.Is(sErr, ports.ErrUnsupported) {
			return errors.New("v1 能力集 StartSubsystem 须返回 ErrUnsupported")
		}
		if sErr := rs.StartShell(ctx, ports.ExecStreams{ForwardAgent: algebraic.Some(ag)}); !errors.Is(sErr, ports.ErrUnsupported) {
			return errors.New("v1 能力集 ForwardAgent 须返回 ErrUnsupported")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("v1 能力降级拒绝检查失败: %v", err)
	}
}

// packetRecorderTUN 模拟 OpenSSH tun@openssh.com 上游通道：严格记录每一次 Write 收到的单包边界并原样按单包回显。
type packetRecorderTUN struct {
	mu      sync.Mutex
	writes  [][]byte
	echoCh  chan []byte
	closeCh chan struct{}
	once    sync.Once
}

func newPacketRecorderTUN() *packetRecorderTUN {
	return &packetRecorderTUN{echoCh: make(chan []byte, 64), closeCh: make(chan struct{})}
}

func (p *packetRecorderTUN) Write(b []byte) (int, error) {
	cp := bytes.Clone(b)
	p.mu.Lock()
	p.writes = append(p.writes, cp)
	p.mu.Unlock()
	select {
	case p.echoCh <- cp:
		return len(b), nil
	case <-p.closeCh:
		return 0, io.ErrClosedPipe
	}
}

func (p *packetRecorderTUN) Read(dst []byte) (int, error) {
	select {
	case pkt := <-p.echoCh:
		return copy(dst, pkt), nil
	case <-p.closeCh:
		return 0, io.EOF
	}
}

func (p *packetRecorderTUN) Close() error {
	p.once.Do(func() { close(p.closeCh) })
	return nil
}

func (p *packetRecorderTUN) recorded() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]byte, len(p.writes))
	copy(out, p.writes)
	return out
}

func makeRealIPWirePacket(af uint32, bodyLen int, fill byte) []byte {
	if af == tunframe.OpenSSHAFInet {
		totalLen := max(bodyLen, 20)
		pkt := make([]byte, 4+totalLen)
		binary.BigEndian.PutUint32(pkt[:4], tunframe.OpenSSHAFInet)
		pkt[4] = 0x45
		binary.BigEndian.PutUint16(pkt[6:8], uint16(totalLen))
		pkt[12] = 64
		for i := 24; i < len(pkt); i++ {
			pkt[i] = fill
		}
		return pkt
	}
	payloadLen := max(bodyLen-40, 1)
	totalLen := 40 + payloadLen
	pkt := make([]byte, 4+totalLen)
	binary.BigEndian.PutUint32(pkt[:4], tunframe.OpenSSHAFInet6)
	pkt[4] = 0x60
	binary.BigEndian.PutUint16(pkt[8:10], uint16(payloadLen))
	pkt[10] = 58
	pkt[11] = 64
	for i := 44; i < len(pkt); i++ {
		pkt[i] = fill
	}
	return pkt
}

// TestMuxStream_TUNSinglePacketFramingNoCoalescing 验证 A1-mux 经共享 tunframe [4B len][4B AF][真实 IPv4/IPv6 包] 单包帧边界：
// 连续写回 12 个不同大小真实 IPv4/IPv6 包，上游 Write 与客户端 Read 均精确保持 12 个独立单包（0 粘包）且校验非法长度。
func TestMuxStream_TUNSinglePacketFramingNoCoalescing(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	assertTUNFrameLengthBounds(t)
	pkts := buildTestTUNPackets(12)
	cliPipe, srvPipe := net.Pipe()
	upstream := newPacketRecorderTUN()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return tunframe.BridgeMux(c, srvPipe, upstream)
		})
		return exerciseFramedTUNPackets(n, cliPipe, pkts)
	})
	if err != nil {
		t.Fatalf("tunframe.BridgeMux 双向边界测试失败: %v", err)
	}
	assertRecordedTUNPackets(t, upstream.recorded(), pkts)
}

func assertTUNFrameLengthBounds(t *testing.T) {
	t.Helper()
	var dummy bytes.Buffer
	if err := tunframe.WriteMuxFrame(&dummy, []byte{1, 2, 3}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("WriteMuxFrame(<4B) = %v, 期望 ErrInvalidArgument", err)
	}
	if err := tunframe.WriteMuxFrame(&dummy, make([]byte, tunframe.MaxWirePayloadBytes+1)); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("WriteMuxFrame(>32768B) = %v, 期望 ErrLimitExceeded", err)
	}
	badHdr := binary.BigEndian.AppendUint32(nil, 2)
	if _, err := tunframe.ReadMuxFrame(bytes.NewReader(badHdr), nil); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("ReadMuxFrame(len=2) = %v, 期望 ErrCorruptData", err)
	}
}

func buildTestTUNPackets(count int) [][]byte {
	pkts := make([][]byte, count)
	for i := range pkts {
		if i%2 == 0 {
			pkts[i] = makeRealIPWirePacket(tunframe.OpenSSHAFInet, 24+i*13, byte('A'+i))
		} else {
			pkts[i] = makeRealIPWirePacket(tunframe.OpenSSHAFInet6, 48+i*13, byte('A'+i))
		}
	}
	return pkts
}

func exerciseFramedTUNPackets(n *conc.Nursery, cliPipe net.Conn, pkts [][]byte) error {
	ft, fErr := tunframe.NewFramedConn(cliPipe)
	if fErr != nil {
		return fErr
	}
	defer func() { _ = ft.Close() }()
	if gErr := n.Go(func(context.Context) error {
		for _, pkt := range pkts {
			if _, wErr := ft.Write(pkt); wErr != nil {
				return wErr
			}
		}
		return nil
	}); gErr != nil {
		return gErr
	}
	return readAndVerifyFramedTUNPackets(ft, pkts)
}

func readSegmentedTUNPacket(ft *tunframe.FramedConn, want []byte) error {
	got := make([]byte, len(want))
	if _, rErr := io.ReadFull(ft, got[:4]); rErr != nil {
		return rErr
	}
	if _, rErr := io.ReadFull(ft, got[4:]); rErr != nil {
		return rErr
	}
	if !bytes.Equal(got, want) {
		return errors.New("首包分段读取内容不匹配")
	}
	return nil
}

func readAndVerifyFramedTUNPackets(ft *tunframe.FramedConn, pkts [][]byte) error {
	readBuf := make([]byte, tunframe.MaxWirePayloadBytes)
	for i, want := range pkts {
		if i == 0 {
			if err := readSegmentedTUNPacket(ft, want); err != nil {
				return err
			}
			continue
		}
		nRead, rErr := ft.Read(readBuf)
		if rErr != nil {
			return rErr
		}
		if !bytes.Equal(readBuf[:nRead], want) {
			return errors.New("TUN 帧发生粘包或内容错位")
		}
	}
	return nil
}

func assertRecordedTUNPackets(t *testing.T, gotWrites, pkts [][]byte) {
	t.Helper()
	if len(gotWrites) != len(pkts) {
		t.Fatalf("上游 Write 次数 = %d, 期望 %d（不得粘包）", len(gotWrites), len(pkts))
	}
	for i, want := range pkts {
		if !bytes.Equal(gotWrites[i], want) {
			t.Fatalf("第 %d 包上游内容不匹配", i)
		}
	}
}
