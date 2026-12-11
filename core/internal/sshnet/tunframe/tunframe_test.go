package tunframe_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/ports"
)

func makeIPv4(ihl int, payload []byte) []byte {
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

func makeIPv6(payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 6
	pkt[7] = 64
	copy(pkt[40:], payload)
	return pkt
}

func makeWireFrame(af uint32, pkt []byte) []byte {
	out := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(out[:4], af)
	copy(out[4:], pkt)
	return out
}

type duplexPipeConn struct {
	r    *io.PipeReader
	w    *io.PipeWriter
	once sync.Once
}

func newDuplexPipePair() (*duplexPipeConn, *duplexPipeConn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &duplexPipeConn{r: r1, w: w2}, &duplexPipeConn{r: r2, w: w1}
}

func (c *duplexPipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *duplexPipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *duplexPipeConn) Close() error {
	c.once.Do(func() {
		_ = c.r.Close()
		_ = c.w.Close()
	})
	return nil
}

type scriptedStreamConn struct {
	mu        sync.Mutex
	reads     []readStep
	readIdx   int
	writes    [][]byte
	written   chan struct{}
	closed    chan struct{}
	once      sync.Once
	blockEOF  bool
	onBlock   chan struct{}
	beforeEOF <-chan struct{}
}

type readStep struct {
	data []byte
	err  error
}

func newScriptedStreamConn(steps []readStep, blockAfterSteps bool) *scriptedStreamConn {
	return &scriptedStreamConn{
		reads:    steps,
		written:  make(chan struct{}, 64),
		closed:   make(chan struct{}),
		blockEOF: blockAfterSteps,
		onBlock:  make(chan struct{}, 1),
	}
}

func (s *scriptedStreamConn) waitBeforeEOFGate(waitCh <-chan struct{}) bool {
	if waitCh == nil {
		return true
	}
	select {
	case <-waitCh:
		return true
	case <-s.closed:
		return false
	}
}

func (s *scriptedStreamConn) consumeNextStep(p []byte) (n int, err error, hasStep bool) {
	s.mu.Lock()
	if s.readIdx >= len(s.reads) {
		s.mu.Unlock()
		return 0, nil, false
	}
	step := s.reads[s.readIdx]
	if s.beforeEOF != nil && errors.Is(step.err, io.EOF) {
		waitCh := s.beforeEOF
		s.mu.Unlock()
		if !s.waitBeforeEOFGate(waitCh) {
			return 0, io.EOF, true
		}
		s.mu.Lock()
		if s.readIdx >= len(s.reads) {
			s.mu.Unlock()
			return 0, io.EOF, true
		}
		step = s.reads[s.readIdx]
	}
	if len(step.data) == 0 {
		s.readIdx++
		s.mu.Unlock()
		return 0, step.err, true
	}
	n = copy(p, step.data)
	if n < len(step.data) {
		s.reads[s.readIdx].data = step.data[n:]
		s.mu.Unlock()
		return n, nil, true
	}
	s.readIdx++
	s.mu.Unlock()
	return n, step.err, true
}

func (s *scriptedStreamConn) Read(p []byte) (int, error) {
	if n, err, ok := s.consumeNextStep(p); ok {
		return n, err
	}
	s.mu.Lock()
	block := s.blockEOF
	s.mu.Unlock()
	if !block {
		return 0, io.EOF
	}
	select {
	case s.onBlock <- struct{}{}:
	default:
	}
	<-s.closed
	return 0, io.EOF
}

func (s *scriptedStreamConn) Write(p []byte) (int, error) {
	select {
	case <-s.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	s.mu.Lock()
	s.writes = append(s.writes, append([]byte(nil), p...))
	s.mu.Unlock()
	select {
	case s.written <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (s *scriptedStreamConn) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *scriptedStreamConn) snapshotWrites() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.writes))
	copy(out, s.writes)
	return out
}

type partialWriter struct {
	maxChunk int
	zeroOnce bool
	buf      bytes.Buffer
}

func (w *partialWriter) Write(p []byte) (int, error) {
	if w.zeroOnce {
		w.zeroOnce = false
		return 0, nil
	}
	n := min(len(p), w.maxChunk)
	w.buf.Write(p[:n])
	return n, nil
}

func TestWireFrame_ValidateEncodeReadRoundTripAndBoundaries(t *testing.T) {
	maxV4 := makeIPv4(5, make([]byte, tunframe.MaxIPPacketBytes-20))
	maxV6 := makeIPv6(make([]byte, tunframe.MaxIPPacketBytes-40))
	rxBuf := make([]byte, tunframe.MaxWirePayloadBytes)

	for _, pkt := range [][]byte{makeIPv4(5, nil), makeIPv4(6, []byte("opts")), maxV4, makeIPv6([]byte{1}), maxV6} {
		wire, reason, ok := tunframe.EncodeWireFrame(nil, pkt)
		if !ok || reason != "" {
			t.Fatalf("EncodeWireFrame 失败: reason=%q len=%d", reason, len(pkt))
		}
		if err := tunframe.ValidateWireFrame(wire); err != nil {
			t.Fatalf("ValidateWireFrame 意外拒绝合法帧: %v", err)
		}
		got, err := tunframe.ReadWireFrame(bytes.NewReader(wire), rxBuf)
		if err != nil || !bytes.Equal(got, wire) {
			t.Fatalf("ReadWireFrame 往返失配: err=%v eq=%v", err, bytes.Equal(got, wire))
		}
	}

	if _, err := tunframe.ReadWireFrame(bytes.NewReader(nil), make([]byte, tunframe.MaxWirePayloadBytes-1)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("过小缓冲区须返回 ErrInvalidArgument，实际 %v", err)
	}
	if _, err := tunframe.ReadWireFrame(bytes.NewReader(nil), rxBuf); !errors.Is(err, io.EOF) {
		t.Fatalf("帧边界 0B 须返回 io.EOF，实际 %v", err)
	}

	verifyInvalidWireFramesRejected(t, rxBuf)

	pw := &partialWriter{maxChunk: 3}
	if err := tunframe.WriteFull(pw, []byte("abcdefgh")); err != nil || pw.buf.String() != "abcdefgh" {
		t.Fatalf("WriteFull 分段补写异常: err=%v got=%q", err, pw.buf.String())
	}
	pwZero := &partialWriter{maxChunk: 3, zeroOnce: true}
	if err := tunframe.WriteFull(pwZero, []byte("abc")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("WriteFull 遇 0 字节短写须返回 io.ErrShortWrite，实际 %v", err)
	}
}

func verifyInvalidWireFramesRejected(t *testing.T, rxBuf []byte) {
	t.Helper()
	badIHL := makeIPv4(5, []byte("x"))
	badIHL[0] = 0x44
	badTotal := makeIPv4(6, []byte("abcd"))
	binary.BigEndian.PutUint16(badTotal[2:4], 20)
	jumbo := make([]byte, 40)
	jumbo[0] = 0x60

	const (
		linuxAFInet6  = 10
		darwinAFInet6 = 30
	)
	badFrames := []struct {
		name string
		raw  []byte
	}{
		{name: "truncated_af", raw: []byte{0, 0}},
		{name: "linux_af_inet6", raw: makeWireFrame(linuxAFInet6, makeIPv6([]byte("linux-af")))},
		{name: "darwin_af_inet6", raw: makeWireFrame(darwinAFInet6, makeIPv6([]byte("darwin-af")))},
		{name: "af_inet_with_ipv6_header", raw: makeWireFrame(tunframe.OpenSSHAFInet, makeIPv6([]byte("ver"))[:20])},
		{name: "af_inet6_with_ipv4_header", raw: makeWireFrame(tunframe.OpenSSHAFInet6, append(makeIPv4(5, []byte("x")), make([]byte, 20)...))},
		{name: "ipv4_invalid_ihl", raw: makeWireFrame(tunframe.OpenSSHAFInet, badIHL)},
		{name: "ipv4_short_total_len", raw: makeWireFrame(tunframe.OpenSSHAFInet, badTotal)},
		{name: "ipv4_oversized", raw: makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, make([]byte, tunframe.MaxIPPacketBytes-20+1)))},
		{name: "ipv6_zero_payload_jumbo", raw: makeWireFrame(tunframe.OpenSSHAFInet6, jumbo)},
		{name: "ipv6_oversized", raw: makeWireFrame(tunframe.OpenSSHAFInet6, makeIPv6(make([]byte, tunframe.MaxIPPacketBytes-40+1)))},
		{name: "ipv4_truncated", raw: makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, []byte("trunc")))[:14]},
		{name: "ipv6_truncated", raw: makeWireFrame(tunframe.OpenSSHAFInet6, makeIPv6([]byte("trunc")))[:42]},
	}
	for _, tc := range badFrames {
		if err := tunframe.ValidateWireFrame(tc.raw); !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("badFrame[%s] ValidateWireFrame = %v, 期望 ErrCorruptData", tc.name, err)
		}
		_, err := tunframe.ReadWireFrame(bytes.NewReader(tc.raw), rxBuf)
		if !errors.Is(err, ports.ErrCorruptData) || errors.Is(err, io.EOF) {
			t.Fatalf("badFrame[%s] ReadWireFrame = %v, 期望纯 ErrCorruptData 且绝不包装 io.EOF", tc.name, err)
		}
	}
}

func TestCancelThenCloseOrder(t *testing.T) {
	var order []string
	tunframe.CancelThenClose(
		func() { order = append(order, "cancel") },
		func() { order = append(order, "close") },
	)
	if len(order) != 2 || order[0] != "cancel" || order[1] != "close" {
		t.Fatalf("CancelThenClose order = %v, want [cancel close]", order)
	}
	tunframe.CancelThenClose(nil, nil)
}

func TestFramedConn_ContractsAndSegmentedReads(t *testing.T) {
	verifyFramedConnZeroAndBounds(t)
	verifyFramedConnIsolationAndSegmentedRead(t)
}

func verifyFramedConnZeroAndBounds(t *testing.T) {
	t.Helper()
	if _, err := tunframe.NewFramedConn(nil); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("NewFramedConn(nil) = %v, 期望 ErrClosed", err)
	}
	var zero tunframe.FramedConn
	if _, err := zero.Read(make([]byte, 8)); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 FramedConn.Read = %v", err)
	}
	if _, err := zero.Write([]byte{0, 0, 0, 2}); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 FramedConn.Write = %v", err)
	}
	if err := zero.Close(); err != nil {
		t.Fatalf("零值 FramedConn.Close = %v", err)
	}
	var buf bytes.Buffer
	if err := tunframe.WriteMuxFrame(&buf, []byte{1, 2, 3}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("WriteMuxFrame(<4) = %v", err)
	}
	if err := tunframe.WriteMuxFrame(&buf, make([]byte, tunframe.MaxWirePayloadBytes+1)); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("WriteMuxFrame(>32768) = %v", err)
	}
	if _, err := tunframe.ReadMuxFrame(bytes.NewReader([]byte{0, 0}), nil); !errors.Is(err, ports.ErrCorruptData) || errors.Is(err, io.EOF) {
		t.Fatalf("ReadMuxFrame(截断头) = %v", err)
	}
	if _, err := tunframe.ReadMuxFrame(bytes.NewReader([]byte{0, 0, 0, 8, 1, 2}), nil); !errors.Is(err, ports.ErrCorruptData) || errors.Is(err, io.EOF) {
		t.Fatalf("ReadMuxFrame(截断体) = %v", err)
	}
}

func verifyFramedConnIsolationAndSegmentedRead(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	f1 := makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, []byte("first-pkt")))
	f2 := makeWireFrame(tunframe.OpenSSHAFInet6, makeIPv6([]byte("second-pkt")))
	_ = tunframe.WriteMuxFrame(&buf, f1)
	_ = tunframe.WriteMuxFrame(&buf, f2)

	rawStream := newScriptedStreamConn([]readStep{{data: buf.Bytes(), err: io.EOF}}, false)
	fc, err := tunframe.NewFramedConn(rawStream)
	if err != nil {
		t.Fatalf("NewFramedConn: %v", err)
	}
	big := make([]byte, 512)
	n, err := fc.Read(big)
	if err != nil || !bytes.Equal(big[:n], f1) {
		t.Fatalf("FramedConn 单包隔离失败: n=%d err=%v", n, err)
	}
	got2 := make([]byte, len(f2))
	for _, seg := range [][]byte{got2[:1], got2[1:4], got2[4:]} {
		if _, err := io.ReadFull(fc, seg); err != nil {
			t.Fatalf("分段读取失败: %v", err)
		}
	}
	if !bytes.Equal(got2, f2) {
		t.Fatal("分段读第 2 个包失配")
	}
	if _, err := fc.Read(big); !errors.Is(err, io.EOF) {
		t.Fatalf("帧边界后应返回 io.EOF，实际 %v", err)
	}
	_ = fc.Close()
	_ = fc.Close()
}

func buildAdversarialRXStream(t *testing.T) ([]readStep, [][]byte) {
	t.Helper()
	pkt64 := makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, bytes.Repeat([]byte("S"), 40)))
	pktTail1 := makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, bytes.Repeat([]byte("A"), 21)))
	pktByte := makeWireFrame(tunframe.OpenSSHAFInet6, makeIPv6([]byte("byte-by-byte")))
	pktLastEOF := makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, bytes.Repeat([]byte("Z"), 40)))

	steps := []readStep{
		{data: pkt64[:62]}, {data: pkt64[62:]},
		{data: pktTail1[:44]}, {data: pktTail1[44:]},
	}
	wantRX := [][]byte{pkt64, pktTail1, pktByte}
	for i := range pktByte {
		steps = append(steps, readStep{data: pktByte[i : i+1]})
	}
	var burst []byte
	for i := range 40 {
		f := buildMixedBurstFrame(i)
		burst = append(burst, f...)
		wantRX = append(wantRX, f)
	}
	if len(burst) <= tunframe.MaxWirePayloadBytes {
		t.Fatalf("突发测试载荷须大于 32768B，实际 %d", len(burst))
	}
	steps = append(steps,
		readStep{data: burst},
		readStep{data: pktLastEOF[:62]},
		readStep{data: pktLastEOF[62:], err: io.EOF},
	)
	wantRX = append(wantRX, pktLastEOF)
	return steps, wantRX
}

func buildMixedBurstFrame(i int) []byte {
	if i%2 == 0 {
		return makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, bytes.Repeat([]byte{byte(i + 1)}, 1200)))
	}
	return makeWireFrame(tunframe.OpenSSHAFInet6, makeIPv6(bytes.Repeat([]byte{byte(i + 1)}, 1300)))
}

func assertFramedRXSequence(t *testing.T, fc *tunframe.FramedConn, wantRX [][]byte) error {
	t.Helper()
	buf := make([]byte, tunframe.MaxWirePayloadBytes)
	for i, want := range wantRX {
		gotN, rErr := fc.Read(buf)
		if rErr != nil {
			t.Errorf("RX 第 %d 包失败: %v", i, rErr)
			return rErr
		}
		if !bytes.Equal(buf[:gotN], want) {
			t.Errorf("RX 第 %d 包失配: gotLen=%d wantLen=%d", i, gotN, len(want))
			return ports.ErrCorruptData
		}
	}
	if _, rErr := fc.Read(buf); !errors.Is(rErr, io.EOF) {
		t.Errorf("RX 尾包后期望 io.EOF，实际 %v", rErr)
		return rErr
	}
	return nil
}

func writeTXFramesAndWait(ctx context.Context, fc *tunframe.FramedConn, remote *scriptedStreamConn, frames ...[]byte) error {
	for _, f := range frames {
		if _, err := fc.Write(f); err != nil {
			return err
		}
	}
	for range len(frames) {
		select {
		case <-remote.written:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func TestBridgeMux_AdversarialSplitsAndCoalescedBurst(t *testing.T) {
	defer goleak.VerifyNone(t)
	steps, wantRX := buildAdversarialRXStream(t)
	cliPipe, srvPipe := newDuplexPipePair()
	remote := newScriptedStreamConn(steps, false)
	releaseEOF := make(chan struct{})
	remote.beforeEOF = releaseEOF
	fc, err := tunframe.NewFramedConn(cliPipe)
	if err != nil {
		t.Fatalf("NewFramedConn: %v", err)
	}
	defer func() { _ = fc.Close() }()

	txV4 := makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, []byte("client-tx-v4")))
	txV6 := makeWireFrame(tunframe.OpenSSHAFInet6, makeIPv6([]byte("client-tx-v6")))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var bridgeErr error
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(bCtx context.Context) error {
			bridgeErr = tunframe.BridgeMux(bCtx, srvPipe, remote)
			return nil
		}); err != nil {
			return err
		}
		if err := n.Go(func(tCtx context.Context) error {
			defer close(releaseEOF)
			return writeTXFramesAndWait(tCtx, fc, remote, txV4, txV6)
		}); err != nil {
			return err
		}
		return assertFramedRXSequence(t, fc, wantRX)
	})
	if err != nil {
		t.Fatalf("并发桥接验证失败: %v", err)
	}
	if bridgeErr != nil {
		t.Fatalf("干净边界 EOF 下 BridgeMux 期望返回 nil，实际 %v", bridgeErr)
	}
	gotTX := remote.snapshotWrites()
	if len(gotTX) != 2 || !bytes.Equal(gotTX[0], txV4) || !bytes.Equal(gotTX[1], txV6) {
		t.Fatalf("客户端 TX 写往远端失配: count=%d", len(gotTX))
	}
}

func TestBridgeMux_MalformedDesyncTeardown(t *testing.T) {
	defer goleak.VerifyNone(t)
	trailing := makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, []byte("must-not-leak")))
	badIHL := makeIPv4(5, []byte("x"))
	badIHL[0] = 0x44
	jumbo := make([]byte, 40)
	jumbo[0] = 0x60

	rxCases := []struct {
		name string
		raw  []byte
	}{
		{"BadAF_Linux10", append(makeWireFrame(10, makeIPv6([]byte("x"))), trailing...)},
		{"IPv4_BadIHL", append(makeWireFrame(tunframe.OpenSSHAFInet, badIHL), trailing...)},
		{"IPv6_Jumbogram", append(makeWireFrame(tunframe.OpenSSHAFInet6, jumbo), trailing...)},
		{"Oversize", makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, make([]byte, tunframe.MaxIPPacketBytes-20+1)))},
		{"MidFrameEOF", makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, []byte("trunc")))[:12]},
	}
	for _, tc := range rxCases {
		t.Run("RX_"+tc.name, func(t *testing.T) {
			cliPipe, srvPipe := newDuplexPipePair()
			remote := newScriptedStreamConn([]readStep{{data: tc.raw, err: io.EOF}}, false)
			defer func() { _ = cliPipe.Close() }()
			fc, _ := tunframe.NewFramedConn(cliPipe)

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			bErr := tunframe.BridgeMux(ctx, srvPipe, remote)
			if !errors.Is(bErr, ports.ErrCorruptData) || errors.Is(bErr, io.EOF) {
				t.Fatalf("%s: BridgeMux = %v, 期望纯 ErrCorruptData", tc.name, bErr)
			}
			if _, rErr := fc.Read(make([]byte, 128)); rErr == nil {
				t.Fatalf("%s: 畸形帧绝不可泄露给客户端", tc.name)
			}
		})
	}

	t.Run("TX_BadFrameRejected", func(t *testing.T) {
		cliPipe, srvPipe := newDuplexPipePair()
		remote := newScriptedStreamConn(nil, true)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		var bErr error
		_ = conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
			if err := n.Go(func(bCtx context.Context) error {
				bErr = tunframe.BridgeMux(bCtx, srvPipe, remote)
				return nil
			}); err != nil {
				return err
			}
			_ = tunframe.WriteMuxFrame(cliPipe, makeWireFrame(10, makeIPv6([]byte("bad-af"))))
			_ = cliPipe.Close()
			return nil
		})
		if !errors.Is(bErr, ports.ErrCorruptData) {
			t.Fatalf("客户端畸形帧须触发 BridgeMux ErrCorruptData，实际 %v", bErr)
		}
		if len(remote.snapshotWrites()) != 0 {
			t.Fatal("客户端畸形帧绝不可透传写入远端 remoteTUN")
		}
	})
}

func TestBridgeMux_CleanShutdownMidFrameNoFalseCorruptData(t *testing.T) {
	defer goleak.VerifyNone(t)
	partial := makeWireFrame(tunframe.OpenSSHAFInet, makeIPv4(5, []byte("in-flight")))[:14]

	t.Run("MuxConnCleanEOF", func(t *testing.T) {
		cliPipe, srvPipe := newDuplexPipePair()
		remote := newScriptedStreamConn([]readStep{{data: partial}}, true)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		var bErr error
		_ = conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
			if err := n.Go(func(bCtx context.Context) error {
				bErr = tunframe.BridgeMux(bCtx, srvPipe, remote)
				return nil
			}); err != nil {
				return err
			}
			<-remote.onBlock
			_ = cliPipe.Close()
			return nil
		})
		if bErr != nil {
			t.Fatalf("帧中阻塞期间客户端正常关闭，BridgeMux 期望 nil，实际 %v", bErr)
		}
	})

	t.Run("ContextCanceled", func(t *testing.T) {
		cliPipe, srvPipe := newDuplexPipePair()
		defer func() { _ = cliPipe.Close() }()
		remote := newScriptedStreamConn([]readStep{{data: partial}}, true)
		ctx, cancel := context.WithCancel(context.Background())

		var bErr error
		_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
			if err := n.Go(func(context.Context) error {
				bErr = tunframe.BridgeMux(ctx, srvPipe, remote)
				return nil
			}); err != nil {
				return err
			}
			<-remote.onBlock
			cancel()
			return nil
		})
		if !errors.Is(bErr, context.Canceled) || errors.Is(bErr, ports.ErrCorruptData) {
			t.Fatalf("帧中阻塞期间 ctx 取消，BridgeMux 期望 context.Canceled，实际 %v", bErr)
		}
	})
}
