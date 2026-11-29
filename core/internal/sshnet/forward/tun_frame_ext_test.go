package forward_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	testOpenSSHAFInet  uint32 = 2
	testOpenSSHAFInet6 uint32 = 24
)

func makeTestIPv4(ihl int, payload []byte) []byte {
	hdrLen := ihl * 4
	total := hdrLen + len(payload)
	pkt := make([]byte, total)
	pkt[0] = byte(4<<4 | (ihl & 0x0f))
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[hdrLen:], payload)
	return pkt
}

func makeTestIPv6(payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 6
	pkt[7] = 64
	copy(pkt[40:], payload)
	return pkt
}

func wrapOpenSSHTUNFrame(af uint32, pkt []byte) []byte {
	out := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(out[:4], af)
	copy(out[4:], pkt)
	return out
}

// packetQueueDev 模拟按完整数据报交付的本机 TUN 设备，支持按包注入 TX 并观测写入的 RX 包。
type packetQueueDev struct {
	txCh   chan []byte
	rxCh   chan []byte
	closed chan struct{}
	once   sync.Once
}

func newPacketQueueDev(capSize int) *packetQueueDev {
	return &packetQueueDev{
		txCh:   make(chan []byte, capSize),
		rxCh:   make(chan []byte, capSize),
		closed: make(chan struct{}),
	}
}

func (d *packetQueueDev) enqueueTX(pkt []byte) {
	d.txCh <- append([]byte(nil), pkt...)
}

func (d *packetQueueDev) Read(p []byte) (int, error) {
	select {
	case pkt := <-d.txCh:
		return copy(p, pkt), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *packetQueueDev) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	select {
	case d.rxCh <- append([]byte(nil), p...):
		return len(p), nil
	case <-d.closed:
		return 0, io.ErrClosedPipe
	}
}

func (d *packetQueueDev) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

type stubQueueTUNPort struct {
	dev     io.ReadWriteCloser
	iface   string
	openCnt int
}

func (p *stubQueueTUNPort) OpenLocalTUN(_ context.Context, _ ports.TUNSpec) (io.ReadWriteCloser, string, error) {
	p.openCnt++
	return p.dev, p.iface, nil
}

// chunkedRemoteStream 模拟可观测每次写入帧长及按任意小窗口分片交付字节的远端 tun@openssh.com 流。
type chunkedRemoteStream struct {
	mu           sync.Mutex
	writeFrames  [][]byte
	wireSegments [][]byte
	windowBytes  int
	writeNotify  chan struct{}
	rxCh         chan []byte
	pendingRX    []byte
	rxEOF        bool
	closed       chan struct{}
	once         sync.Once
}

func newChunkedRemoteStream(windowBytes int) *chunkedRemoteStream {
	return &chunkedRemoteStream{
		windowBytes: windowBytes,
		writeNotify: make(chan struct{}, 32),
		rxCh:        make(chan []byte, 64),
		closed:      make(chan struct{}),
	}
}

func (s *chunkedRemoteStream) pushRX(chunk []byte) {
	s.rxCh <- append([]byte(nil), chunk...)
}

func (s *chunkedRemoteStream) closeRX() {
	close(s.rxCh)
}

func (s *chunkedRemoteStream) Read(p []byte) (int, error) {
	for len(s.pendingRX) == 0 {
		if s.rxEOF {
			return 0, io.EOF
		}
		select {
		case chunk, ok := <-s.rxCh:
			if !ok {
				s.rxEOF = true
				return 0, io.EOF
			}
			s.pendingRX = chunk
		case <-s.closed:
			return 0, io.EOF
		}
	}
	n := copy(p, s.pendingRX)
	s.pendingRX = s.pendingRX[n:]
	return n, nil
}

func (s *chunkedRemoteStream) Write(p []byte) (int, error) {
	select {
	case <-s.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	cp := append([]byte(nil), p...)
	s.mu.Lock()
	s.writeFrames = append(s.writeFrames, cp)
	if s.windowBytes > 0 {
		for off := 0; off < len(cp); off += s.windowBytes {
			end := min(off+s.windowBytes, len(cp))
			s.wireSegments = append(s.wireSegments, append([]byte(nil), cp[off:end]...))
		}
	} else {
		s.wireSegments = append(s.wireSegments, cp)
	}
	s.mu.Unlock()
	select {
	case s.writeNotify <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (s *chunkedRemoteStream) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *chunkedRemoteStream) snapshotWrites() (frames [][]byte, segments [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.writeFrames...), append([][]byte(nil), s.wireSegments...)
}

// TestForwarder_TUNL2EthernetRejectedWithErrUnsupported 验证 L2 以太网 TUN 始终 fail-closed 返回 ErrUnsupported，
// 即使已配置有效 TUNDevicePort 也绝不打开本地或远端设备。
func TestForwarder_TUNL2EthernetRejectedWithErrUnsupported(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	localPort := &stubQueueTUNPort{dev: newPacketQueueDev(4), iface: "tap0"}
	tr := newWatchableTransport()
	tr.remoteTUN = newChunkedRemoteStream(0)
	fwd := forward.NewForwarder(forward.Config{TUNDevice: localPort})

	ethSpec, err := ports.NewTUNSpec(ports.TUNModeEthernet, 0, 0)
	if err != nil {
		t.Fatalf("NewTUNSpec(ethernet): %v", err)
	}
	fwdSpec, err := ports.NewForwardTUNSpec(ethSpec)
	if err != nil {
		t.Fatalf("NewForwardTUNSpec: %v", err)
	}
	if _, err := fwd.StartForward(ctx, tr, fwdSpec, ports.DefaultForwardBindOptions()); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("L2 TUNModeEthernet 须返回 ErrUnsupported，实际 %v", err)
	}
	if localPort.openCnt != 0 || tr.tunOpened != 0 {
		t.Fatalf("L2 拒绝前不得打开任何设备: localOpen=%d remoteOpen=%d", localPort.openCnt, tr.tunOpened)
	}
}

// TestForwarder_TUNL3RoundTripIPv4AndIPv6 验证 L3 OpenSSH tun@openssh.com IPv4/IPv6 双向 4B AF 编解码与诊断埋点。
func TestForwarder_TUNL3RoundTripIPv4AndIPv6(t *testing.T) {
	defer goleak.VerifyNone(t)
	tid, err := trace.ParseTraceID("trace-tun-roundtrip-01")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	var zeroOp trace.OpID
	ctx, err := trace.WithTrace(context.Background(), tid, zeroOp)
	if err != nil {
		t.Fatalf("WithTrace: %v", err)
	}
	diag := sim.NewSimDiagnosticSink()
	localDev := newPacketQueueDev(8)
	remote := newChunkedRemoteStream(0)
	tr := newWatchableTransport()
	tr.remoteTUN = remote
	fwd := forward.NewForwarder(forward.Config{
		TUNDevice:      &stubQueueTUNPort{dev: localDev, iface: "tun-l3"},
		DiagnosticSink: diag,
	})
	tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
	h, err := fwd.StartForward(ctx, tr, fwdSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(TUN L3): %v", err)
	}

	v4Pkt := makeTestIPv4(6, []byte("hello-ipv4-tun"))
	v6Pkt := makeTestIPv6([]byte("hello-ipv6-tun"))
	localDev.enqueueTX(v4Pkt)
	localDev.enqueueTX(v6Pkt)

	waitForWrites(t, remote, 2)
	frames, _ := remote.snapshotWrites()
	if !bytes.Equal(frames[0], wrapOpenSSHTUNFrame(testOpenSSHAFInet, v4Pkt)) {
		t.Fatalf("TX IPv4 帧不匹配: got=%x", frames[0])
	}
	if !bytes.Equal(frames[1], wrapOpenSSHTUNFrame(testOpenSSHAFInet6, v6Pkt)) {
		t.Fatalf("TX IPv6 帧不匹配: got=%x", frames[1])
	}

	// RX：远端同时发送 IPv4 与 IPv6 帧，验证剥离 4B AF 后精确交付本机设备。
	remote.pushRX(wrapOpenSSHTUNFrame(testOpenSSHAFInet, v4Pkt))
	remote.pushRX(wrapOpenSSHTUNFrame(testOpenSSHAFInet6, v6Pkt))
	gotV4 := waitForLocalPacket(t, localDev)
	gotV6 := waitForLocalPacket(t, localDev)
	if !bytes.Equal(gotV4, v4Pkt) || !bytes.Equal(gotV6, v6Pkt) {
		t.Fatalf("RX IPv4/IPv6 包还原失配: v4=%x v6=%x", gotV4, gotV6)
	}

	if err := h.Close(); err != nil {
		t.Fatalf("Handle.Close: %v", err)
	}
	if h.Err() != nil {
		t.Fatalf("正常关闭不应记录错误，实际 %v", h.Err())
	}
	assertTUNLifecycleDiag(t, diag.Records(), tid)
}

func assertTUNLifecycleDiag(t *testing.T, recs []ports.DiagnosticRecord, tid trace.TraceID) {
	t.Helper()
	hasStart, hasStop := false, false
	for _, r := range recs {
		if r.Scope() != "forward.tun" {
			continue
		}
		if gotTID, ok := r.TraceID().Get(); !ok || !gotTID.Equal(tid) {
			t.Fatalf("TUN 诊断记录须携带 TraceID=%s，实际 %v", tid, r.TraceID())
		}
		hasStart = hasStart || strings.Contains(r.Message(), "started")
		hasStop = hasStop || strings.Contains(r.Message(), "stopped")
	}
	if !hasStart || !hasStop {
		t.Fatalf("DiagnosticSink 应包含 TUN 启动与停止诊断记录，实际 %d 条", len(recs))
	}
}

// TestForwarder_TUNTXMalformedDroppedWithoutCorruptingStream 验证畸形本地 TX 包触发脱敏诊断并安全丢弃，
// 后续合法 IPv4/IPv6 包仍在完整帧边界上无损送达远端。
func TestForwarder_TUNTXMalformedDroppedWithoutCorruptingStream(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	diag := sim.NewSimDiagnosticSink()
	localDev := newPacketQueueDev(16)
	remote := newChunkedRemoteStream(0)
	tr := newWatchableTransport()
	tr.remoteTUN = remote
	fwd := forward.NewForwarder(forward.Config{
		TUNDevice:      &stubQueueTUNPort{dev: localDev, iface: "tun-drop"},
		DiagnosticSink: diag,
	})
	tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
	h, err := fwd.StartForward(ctx, tr, fwdSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(TUN): %v", err)
	}
	defer func() { _ = h.Close() }()

	goodV4 := makeTestIPv4(5, []byte("before-malformed"))
	goodV6 := makeTestIPv6([]byte("after-malformed"))

	badVer := []byte{0x50, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	badIHL := makeTestIPv4(5, []byte("bad-ihl"))
	badIHL[0] = 0x44 // ihl=4 (<5)
	badV4Len := makeTestIPv4(5, []byte("bad-len"))
	binary.BigEndian.PutUint16(badV4Len[2:4], uint16(len(badV4Len)+2))
	badV6Jumbo := make([]byte, 40)
	badV6Jumbo[0] = 0x60 // payloadLen == 0
	badV6Len := makeTestIPv6([]byte("abcd"))
	binary.BigEndian.PutUint16(badV6Len[4:6], 99)
	oversizeV4 := makeTestIPv4(5, make([]byte, 32768-20)) // 4+32768 = 32772 > 32768

	localDev.enqueueTX(goodV4)
	for _, malformed := range [][]byte{badVer, badIHL, badV4Len, badV6Jumbo, badV6Len, oversizeV4} {
		localDev.enqueueTX(malformed)
	}
	localDev.enqueueTX(goodV6)

	waitForWrites(t, remote, 2)
	frames, _ := remote.snapshotWrites()
	if len(frames) != 2 {
		t.Fatalf("期望仅写入 2 个合法帧，实际 %d", len(frames))
	}
	if !bytes.Equal(frames[0], wrapOpenSSHTUNFrame(testOpenSSHAFInet, goodV4)) ||
		!bytes.Equal(frames[1], wrapOpenSSHTUNFrame(testOpenSSHAFInet6, goodV6)) {
		t.Fatal("丢弃畸形包后远端帧边界或载荷失配")
	}

	dropDiags := 0
	for _, r := range diag.Records() {
		if r.Level() == 2 && r.Scope() == "forward.tun" && strings.Contains(r.Message(), "dropped malformed local TUN TX packet") {
			dropDiags++
		}
	}
	if dropDiags < 6 {
		t.Fatalf("期望记录至少 6 条畸形 TX 丢弃诊断告警，实际 %d", dropDiags)
	}
}

// TestForwarder_TUNRXMalformedImmediateTeardown 验证远端 RX 出现任意非法 AF/版本/IHL/长度/jumbogram/超限/截断时
// 必须立即 fail-closed 返回 ErrCorruptData 并拆断隧道（绝不尝试丢弃续读）。
func TestForwarder_TUNRXMalformedImmediateTeardown(t *testing.T) {
	defer goleak.VerifyNone(t)
	trailingValid := wrapOpenSSHTUNFrame(testOpenSSHAFInet, makeTestIPv4(5, []byte("must-not-resync")))

	badAFWrongLinuxV6 := append(wrapOpenSSHTUNFrame(10, makeTestIPv6([]byte("x"))), trailingValid...)
	badAFWrongDarwinV6 := append(wrapOpenSSHTUNFrame(30, makeTestIPv6([]byte("x"))), trailingValid...)
	badV4Ver := append(wrapOpenSSHTUNFrame(testOpenSSHAFInet, makeTestIPv6([]byte("x"))[:20]), trailingValid...)
	badV4IHL := makeTestIPv4(5, []byte("ihl"))
	badV4IHL[0] = 0x43
	badV4TotalLTHeader := makeTestIPv4(6, []byte("short"))
	binary.BigEndian.PutUint16(badV4TotalLTHeader[2:4], 20) // totalLen=20 < ihl*4=24
	badV4Oversize := makeTestIPv4(5, make([]byte, 32765-20))
	badV6Ver := append(wrapOpenSSHTUNFrame(testOpenSSHAFInet6, append(makeTestIPv4(5, []byte("x")), make([]byte, 20)...)), trailingValid...)
	badV6Jumbo := make([]byte, 40)
	badV6Jumbo[0] = 0x60
	badV6Oversize := makeTestIPv6(make([]byte, 32765-40))

	cases := []struct {
		name string
		wire []byte
	}{
		{"InvalidAF_Linux10", badAFWrongLinuxV6},
		{"InvalidAF_Darwin30", badAFWrongDarwinV6},
		{"IPv4_WrongVersion", badV4Ver},
		{"IPv4_IHLBelow5", append(wrapOpenSSHTUNFrame(testOpenSSHAFInet, badV4IHL), trailingValid...)},
		{"IPv4_TotalLenBelowIHL", append(wrapOpenSSHTUNFrame(testOpenSSHAFInet, badV4TotalLTHeader), trailingValid...)},
		{"IPv4_Oversize", wrapOpenSSHTUNFrame(testOpenSSHAFInet, badV4Oversize)},
		{"IPv6_WrongVersion", badV6Ver},
		{"IPv6_JumbogramZeroPayload", append(wrapOpenSSHTUNFrame(testOpenSSHAFInet6, badV6Jumbo), trailingValid...)},
		{"IPv6_Oversize", wrapOpenSSHTUNFrame(testOpenSSHAFInet6, badV6Oversize)},
		{"TruncatedAF", []byte{0, 0}},
		{"TruncatedIPv4Header", append([]byte{0, 0, 0, 2}, make([]byte, 10)...)},
		{"TruncatedIPv6Body", wrapOpenSSHTUNFrame(testOpenSSHAFInet6, makeTestIPv6([]byte("abcdef")))[:46]},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diag := sim.NewSimDiagnosticSink()
			localDev := newPacketQueueDev(4)
			remote := newChunkedRemoteStream(0)
			tr := newWatchableTransport()
			tr.remoteTUN = remote
			fwd := forward.NewForwarder(forward.Config{
				TUNDevice:      &stubQueueTUNPort{dev: localDev, iface: "tun-rx-fail"},
				DiagnosticSink: diag,
			})
			tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
			fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
			h, err := fwd.StartForward(context.Background(), tr, fwdSpec, ports.DefaultForwardBindOptions())
			if err != nil {
				t.Fatalf("StartForward(TUN): %v", err)
			}
			remote.pushRX(tc.wire)
			remote.closeRX()

			select {
			case <-h.Done():
			case <-time.After(2 * time.Second):
				_ = h.Close()
				t.Fatalf("%s: RX 畸形帧未在 2s 内拆断隧道", tc.name)
			}
			if !errors.Is(h.Err(), ports.ErrCorruptData) {
				t.Fatalf("%s: 期望 Handle.Err() 包装 ErrCorruptData，实际 %v", tc.name, h.Err())
			}
			select {
			case leaked := <-localDev.rxCh:
				t.Fatalf("%s: 畸形帧或后续失步字节绝不可送入 localDev，实际收到 %x", tc.name, leaked)
			default:
			}
			_ = h.Close()
		})
	}
}

// TestForwarder_TUNRXFragmentedChunkedAndCoalescedReads 验证 1B 碎片、3B 分片与多帧粘包合并读取均精确还原完整 IP 包。
func TestForwarder_TUNRXFragmentedChunkedAndCoalescedReads(t *testing.T) {
	defer goleak.VerifyNone(t)
	localDev := newPacketQueueDev(8)
	remote := newChunkedRemoteStream(0)
	tr := newWatchableTransport()
	tr.remoteTUN = remote
	fwd := forward.NewForwarder(forward.Config{
		TUNDevice: &stubQueueTUNPort{dev: localDev, iface: "tun-chunk"},
	})
	tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
	h, err := fwd.StartForward(context.Background(), tr, fwdSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(TUN): %v", err)
	}
	defer func() { _ = h.Close() }()

	p1 := makeTestIPv4(5, []byte("one-byte-chunks"))
	p2 := makeTestIPv6([]byte("three-byte-chunks"))
	p3 := makeTestIPv4(6, []byte("coalesced-a"))
	p4 := makeTestIPv6([]byte("coalesced-b"))

	// 1. 逐字节碎片推送 p1。
	f1 := wrapOpenSSHTUNFrame(testOpenSSHAFInet, p1)
	for i := range f1 {
		remote.pushRX(f1[i : i+1])
	}
	// 2. 3 字节分片推送 p2。
	f2 := wrapOpenSSHTUNFrame(testOpenSSHAFInet6, p2)
	for i := 0; i < len(f2); i += 3 {
		remote.pushRX(f2[i:min(i+3, len(f2))])
	}
	// 3. 单次合并粘包推送 p3+p4。
	coalesced := append(wrapOpenSSHTUNFrame(testOpenSSHAFInet, p3), wrapOpenSSHTUNFrame(testOpenSSHAFInet6, p4)...)
	remote.pushRX(coalesced)

	for i, want := range [][]byte{p1, p2, p3, p4} {
		got := waitForLocalPacket(t, localDev)
		if !bytes.Equal(got, want) {
			t.Fatalf("第 %d 个分片/粘包还原失配: got=%x want=%x", i, got, want)
		}
	}
}

// TestForwarder_TUNSmallRemoteWindowSplitSimulation 仿真验证 ADR-019 §2.3 A1 已知残余风险（x/crypto/ssh remoteWin.reserve）：
//   - forward 层每包严格以单次 Write 发送完整 [4B AF][IP pkt] 帧，绝不主动预切分；
//   - 当模拟远端窗口极小（17B）迫使底层切分为多条线缆段时，流式 RX 对端仍可无损重组完整 IPv4/IPv6 包，同时显式观测到切分边界；
//   - 当远端窗口足够大（4096B）时，单帧精确对应单条线缆数据段。
func TestForwarder_TUNSmallRemoteWindowSplitSimulation(t *testing.T) {
	defer goleak.VerifyNone(t)

	runWindowCase := func(window int) (writeCalls, wireSegs int) {
		localDev := newPacketQueueDev(8)
		remote := newChunkedRemoteStream(window)
		tr := newWatchableTransport()
		tr.remoteTUN = remote
		fwd := forward.NewForwarder(forward.Config{
			TUNDevice: &stubQueueTUNPort{dev: localDev, iface: "tun-win"},
		})
		tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
		fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
		h, err := fwd.StartForward(context.Background(), tr, fwdSpec, ports.DefaultForwardBindOptions())
		if err != nil {
			t.Fatalf("StartForward(window=%d): %v", window, err)
		}
		defer func() { _ = h.Close() }()

		v4 := makeTestIPv4(5, bytes.Repeat([]byte("A"), 40)) // 60B IP + 4B AF = 64B
		v6 := makeTestIPv6(bytes.Repeat([]byte("B"), 40))    // 80B IP + 4B AF = 84B
		localDev.enqueueTX(v4)
		localDev.enqueueTX(v6)
		waitForWrites(t, remote, 2)

		frames, segs := remote.snapshotWrites()
		if len(frames) != 2 {
			t.Fatalf("window=%d: forward 层必须每包单次 Write，实际 %d 次", window, len(frames))
		}
		// 将被小窗口切分后的 wireSegments 逐段回灌至 RX，验证流式重组 100% 保真。
		for _, seg := range segs {
			remote.pushRX(seg)
		}
		if got4 := waitForLocalPacket(t, localDev); !bytes.Equal(got4, v4) {
			t.Fatalf("window=%d: 小窗口切分后 IPv4 重组失配", window)
		}
		if got6 := waitForLocalPacket(t, localDev); !bytes.Equal(got6, v6) {
			t.Fatalf("window=%d: 小窗口切分后 IPv6 重组失配", window)
		}
		return len(frames), len(segs)
	}

	smallCalls, smallSegs := runWindowCase(17)
	if smallCalls != 2 || smallSegs <= smallCalls {
		t.Fatalf("小窗口 (17B) 应触发单次 Write 切分为多线缆段: calls=%d segs=%d", smallCalls, smallSegs)
	}
	largeCalls, largeSegs := runWindowCase(4096)
	if largeCalls != 2 || largeSegs != 2 {
		t.Fatalf("充足窗口 (4096B) 应保持每帧单线缆段: calls=%d segs=%d", largeCalls, largeSegs)
	}
}

func waitForWrites(t *testing.T, s *chunkedRemoteStream, want int) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		frames, _ := s.snapshotWrites()
		if len(frames) >= want {
			return
		}
		select {
		case <-s.writeNotify:
		case <-deadline:
			frames, _ = s.snapshotWrites()
			t.Fatalf("等待远端写入 %d 帧超时，实际收到 %d 帧", want, len(frames))
		}
	}
}

func waitForLocalPacket(t *testing.T, dev *packetQueueDev) []byte {
	t.Helper()
	select {
	case pkt := <-dev.rxCh:
		return pkt
	case <-time.After(2 * time.Second):
		t.Fatal("等待本地 TUN 设备接收 RX 包超时")
		return nil
	}
}
