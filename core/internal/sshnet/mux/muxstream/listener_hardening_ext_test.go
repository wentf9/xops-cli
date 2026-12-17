package muxstream_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestMuxStream_RemoteListenerNoHOLDeadlockOnAcceptBurst(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	cliPipe, srvPipe := net.Pipe()
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()

	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(bridgeCtx, srvPipe, rawLn)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer cancelBridge()

		rl, rErr := muxstream.NewRemoteListener(n, cliPipe, "tcp", rawLn.Addr().String())
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rl.Close() }()

		return verifyNoHOLDeadlockUnderBurst(ctx, n, rawLn.Addr().String(), rl)
	})
	if err != nil {
		t.Fatalf("突发入站连接队头阻塞回归测试失败: %v", err)
	}
}

func verifyNoHOLDeadlockUnderBurst(
	ctx context.Context,
	n *conc.Nursery,
	dialAddr string,
	rl *muxstream.RemoteListener,
) error {
	const (
		acceptQueueCap = 16
		burstCount     = 32
		excessCount    = burstCount - acceptQueueCap
	)

	dialer := &net.Dialer{}
	activePeer, err := dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return fmt.Errorf("dial active peer: %w", err)
	}
	defer func() { _ = activePeer.Close() }()

	ac1, err := rl.Accept()
	if err != nil {
		return fmt.Errorf("accept active stream: %w", err)
	}
	defer func() { _ = ac1.Close() }()

	peerClosedCh := make(chan struct{}, burstCount)
	burstPeers, err := dialBurstPeers(ctx, n, dialer, dialAddr, burstCount, peerClosedCh)
	if err != nil {
		return err
	}
	defer closeAllConns(burstPeers)

	// 必须在不调用 rl.Accept() 的情况下观察到所有超额连接被非阻塞拒绝关闭，
	// 以确定性证明 acceptCh(16) 已满且 readLoop 持续存活。
	if err := waitPeerClosures(ctx, peerClosedCh, excessCount, "等待溢出连接被拒绝超时（疑似 readLoop HOL 阻塞）"); err != nil {
		return err
	}
	if err := verifyActiveStreamEchoWhileAcceptPaused(ctx, n, activePeer, ac1); err != nil {
		return err
	}

	// 排空队列中保留的 16 个有效入站连接并逐一关闭，确认无泄漏。
	for i := range acceptQueueCap {
		queued, aErr := rl.Accept()
		if aErr != nil {
			return fmt.Errorf("排空第 %d 个排队连接失败: %w", i+1, aErr)
		}
		_ = queued.Close()
	}
	return waitPeerClosures(ctx, peerClosedCh, acceptQueueCap, "等待排队对端关闭超时")
}

func dialBurstPeers(
	ctx context.Context,
	n *conc.Nursery,
	dialer *net.Dialer,
	dialAddr string,
	count int,
	peerClosedCh chan<- struct{},
) ([]net.Conn, error) {
	peers := make([]net.Conn, 0, count)
	for range count {
		c, err := dialer.DialContext(ctx, "tcp", dialAddr)
		if err != nil {
			closeAllConns(peers)
			return nil, fmt.Errorf("dial burst peer: %w", err)
		}
		peers = append(peers, c)
		connCopy := c
		if err := n.Go(func(context.Context) error {
			var scratch [16]byte
			_, _ = connCopy.Read(scratch[:])
			peerClosedCh <- struct{}{}
			return nil
		}); err != nil {
			closeAllConns(peers)
			return nil, err
		}
	}
	return peers, nil
}

func closeAllConns(conns []net.Conn) {
	for _, c := range conns {
		_ = c.Close()
	}
}

func waitPeerClosures(ctx context.Context, ch <-chan struct{}, want int, msg string) error {
	for i := range want {
		select {
		case <-ch:
		case <-ctx.Done():
			return fmt.Errorf("%s (%d/%d): %w", msg, i+1, want, ctx.Err())
		}
	}
	return nil
}

func verifyActiveStreamEchoWhileAcceptPaused(
	ctx context.Context,
	n *conc.Nursery,
	activePeer net.Conn,
	ac1 net.Conn,
) error {
	peerDone := make(chan error, 1)
	if err := n.Go(func(context.Context) error {
		peerDone <- driveActivePeerEcho(activePeer)
		return nil
	}); err != nil {
		return err
	}

	req, err := io.ReadAll(ac1)
	if err != nil {
		return fmt.Errorf("读取活跃流请求失败: %w", err)
	}
	if string(req) != "hol-free-request" {
		return fmt.Errorf("活跃流请求失配: got=%q", string(req))
	}
	if _, err := ac1.Write([]byte("HOL-FREE-RESPONSE")); err != nil {
		return fmt.Errorf("写出活跃流响应失败: %w", err)
	}
	if hc, ok := ac1.(muxstream.HalfWriteCloser); ok {
		if err := hc.CloseWrite(); err != nil {
			return fmt.Errorf("活跃流 CloseWrite 失败: %w", err)
		}
	}
	_ = ac1.Close()

	select {
	case err := <-peerDone:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func driveActivePeerEcho(activePeer net.Conn) error {
	if _, err := activePeer.Write([]byte("hol-free-request")); err != nil {
		return err
	}
	if tc, ok := activePeer.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(activePeer)
	if err != nil {
		return err
	}
	if string(got) != "HOL-FREE-RESPONSE" {
		return fmt.Errorf("活跃流回显内容不匹配: got=%q", string(got))
	}
	return nil
}

type capturedWireFrame struct {
	msgType  uint32
	streamID uint32
}

type streamFrameCounts struct {
	closeWrite int
	close      int
}

type c2sWireRecorder struct {
	mu       sync.Mutex
	frames   []capturedWireFrame
	closeChs map[uint32]chan struct{}
	closedID map[uint32]bool
	readErr  error
}

func newC2SWireRecorder() *c2sWireRecorder {
	return &c2sWireRecorder{
		closeChs: make(map[uint32]chan struct{}),
		closedID: make(map[uint32]bool),
	}
}

func (r *c2sWireRecorder) run(conn io.Reader) {
	for {
		msgType, body, err := muxstream.ReadPacket(conn)
		if err != nil {
			r.setReadErr(err)
			return
		}
		rd := muxstream.NewReader(body)
		id, err := rd.ReadUint32()
		if err != nil {
			r.setReadErr(err)
			return
		}
		r.recordFrame(msgType, id)
	}
}

func (r *c2sWireRecorder) setReadErr(err error) {
	r.mu.Lock()
	r.readErr = err
	r.mu.Unlock()
}

func (r *c2sWireRecorder) recordFrame(msgType, id uint32) {
	r.mu.Lock()
	r.frames = append(r.frames, capturedWireFrame{msgType: msgType, streamID: id})
	if msgType == muxstream.LstMsgClose && !r.closedID[id] {
		r.closedID[id] = true
		if ch, ok := r.closeChs[id]; ok {
			close(ch)
			delete(r.closeChs, id)
		}
	}
	r.mu.Unlock()
}

func (r *c2sWireRecorder) waitClose(ctx context.Context, id uint32) error {
	r.mu.Lock()
	if r.closedID[id] {
		r.mu.Unlock()
		return nil
	}
	ch, ok := r.closeChs[id]
	if !ok {
		ch = make(chan struct{})
		r.closeChs[id] = ch
	}
	r.mu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("等待流 %d 的 LstMsgClose 帧超时: %w", id, ctx.Err())
	}
}

func (r *c2sWireRecorder) assertStrictOrder(t *testing.T, firstID, lastID uint32) {
	t.Helper()
	r.mu.Lock()
	frames := append([]capturedWireFrame(nil), r.frames...)
	r.mu.Unlock()

	seen := make(map[uint32]*streamFrameCounts)
	for idx, f := range frames {
		st := seen[f.streamID]
		if st == nil {
			st = &streamFrameCounts{}
			seen[f.streamID] = st
		}
		assertSingleFrameOrder(t, idx, f, st)
	}
	for id := firstID; id <= lastID; id++ {
		got := 0
		if st := seen[id]; st != nil {
			got = st.close
		}
		if got != 1 {
			t.Fatalf("流 %d 期望恰好发送 1 次 LstMsgClose，实际=%d", id, got)
		}
	}
}

func assertSingleFrameOrder(t *testing.T, idx int, f capturedWireFrame, st *streamFrameCounts) {
	t.Helper()
	switch f.msgType {
	case muxstream.LstMsgData:
		if st.close > 0 {
			t.Fatalf("线缆帧 #%d: 流 %d 在 LstMsgClose 之后出现非法 LstMsgData", idx, f.streamID)
		}
		if st.closeWrite > 0 {
			t.Fatalf("线缆帧 #%d: 流 %d 在 LstMsgCloseWrite 之后出现非法 LstMsgData", idx, f.streamID)
		}
	case muxstream.LstMsgCloseWrite:
		if st.close > 0 {
			t.Fatalf("线缆帧 #%d: 流 %d 在 LstMsgClose 之后出现非法 LstMsgCloseWrite", idx, f.streamID)
		}
		st.closeWrite++
		if st.closeWrite > 1 {
			t.Fatalf("线缆帧 #%d: 流 %d 重复发送 LstMsgCloseWrite（count=%d）", idx, f.streamID, st.closeWrite)
		}
	case muxstream.LstMsgClose:
		st.close++
		if st.close > 1 {
			t.Fatalf("线缆帧 #%d: 流 %d 重复发送 LstMsgClose（count=%d）", idx, f.streamID, st.close)
		}
	default:
		t.Fatalf("线缆帧 #%d: 意外的客户端帧类型 %#x", idx, f.msgType)
	}
}

func TestMuxStream_WireOrderingWriteCloseAndOverflow(t *testing.T) {
	t.Run("ConcurrentWriteCloseWriteAndClose", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyConcurrentWriteAndCloseWireOrder(t)
	})
	t.Run("ConcurrentWriteAndOverflowClose", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyConcurrentWriteAndOverflowWireOrder(t)
	})
}

func verifyConcurrentWriteAndCloseWireOrder(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const rounds uint32 = 48
	cliPipe, srvPipe := net.Pipe()
	srvFW := muxstream.NewSyncFrameWriter(srvPipe)
	rec := newC2SWireRecorder()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			rec.run(srvPipe)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer func() { _ = srvPipe.Close() }()

		rl, rErr := muxstream.NewRemoteListener(n, cliPipe, "tcp", "127.0.0.1:0")
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rl.Close() }()

		multiChunk := bytes.Repeat([]byte("W"), 48*1024)
		smallChunk := bytes.Repeat([]byte("s"), 512)
		for id := uint32(1); id <= rounds; id++ {
			if err := runSingleWriteCloseRaceRound(ctx, srvFW, rl, rec, id, multiChunk, smallChunk); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("并发 Write/CloseWrite/Close 线缆序测试失败: %v", err)
	}
	rec.assertStrictOrder(t, 1, rounds)
}

func spawnWriteLoop(rn *conc.Nursery, startCh <-chan struct{}, ac net.Conn, chunk []byte, maxIters int) error {
	return rn.Go(func(context.Context) error {
		<-startCh
		for i := 0; maxIters == 0 || i < maxIters; i++ {
			if _, wErr := ac.Write(chunk); wErr != nil {
				return nil
			}
		}
		return nil
	})
}

func runSingleWriteCloseRaceRound(
	ctx context.Context,
	srvFW *muxstream.SyncFrameWriter,
	rl *muxstream.RemoteListener,
	rec *c2sWireRecorder,
	id uint32,
	multiChunk, smallChunk []byte,
) error {
	body := muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendU32(nil, id), "tcp"), "127.0.0.1:10000")
	if err := srvFW.Write(muxstream.LstMsgAccept, body); err != nil {
		return err
	}
	ac, err := rl.Accept()
	if err != nil {
		return err
	}
	startCh := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, rn *conc.Nursery) error {
		tasks := []func() error{
			func() error { return spawnWriteLoop(rn, startCh, ac, multiChunk, 8) },
			func() error { return spawnWriteLoop(rn, startCh, ac, smallChunk, 32) },
			func() error {
				return rn.Go(func(context.Context) error {
					<-startCh
					if hc, ok := ac.(muxstream.HalfWriteCloser); ok {
						_ = hc.CloseWrite()
					}
					return nil
				})
			},
			func() error { return rn.Go(func(context.Context) error { <-startCh; _ = ac.Close(); return nil }) },
			func() error { return rn.Go(func(context.Context) error { <-startCh; _ = ac.Close(); return nil }) },
		}
		for _, start := range tasks {
			if err := start(); err != nil {
				return err
			}
		}
		close(startCh)
		return nil
	})
	if err != nil {
		return err
	}
	return rec.waitClose(ctx, id)
}

func verifyConcurrentWriteAndOverflowWireOrder(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const rounds uint32 = 16
	cliPipe, srvPipe := net.Pipe()
	srvFW := muxstream.NewSyncFrameWriter(srvPipe)
	rec := newC2SWireRecorder()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			rec.run(srvPipe)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer func() { _ = srvPipe.Close() }()

		rl, rErr := muxstream.NewRemoteListener(n, cliPipe, "tcp", "127.0.0.1:0")
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rl.Close() }()

		overflowChunk := bytes.Repeat([]byte("O"), 256*1024)
		writeChunk := bytes.Repeat([]byte("D"), 40*1024)
		for id := uint32(1); id <= rounds; id++ {
			raceLocalClose := id%2 == 0
			if err := runSingleOverflowRaceRound(ctx, srvFW, rl, rec, id, overflowChunk, writeChunk, raceLocalClose); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("并发 Write 与接收缓冲溢出 LstMsgClose 线缆序测试失败: %v", err)
	}
	rec.assertStrictOrder(t, 1, rounds)
}

func runSingleOverflowRaceRound(
	ctx context.Context,
	srvFW *muxstream.SyncFrameWriter,
	rl *muxstream.RemoteListener,
	rec *c2sWireRecorder,
	id uint32,
	overflowChunk, writeChunk []byte,
	raceLocalClose bool,
) error {
	body := muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendU32(nil, id), "tcp"), "127.0.0.1:20000")
	if err := srvFW.Write(muxstream.LstMsgAccept, body); err != nil {
		return err
	}
	ac, err := rl.Accept()
	if err != nil {
		return err
	}
	if err := runOverflowRaceWorkers(ctx, srvFW, ac, id, overflowChunk, writeChunk, raceLocalClose); err != nil {
		return err
	}
	if err := rec.waitClose(ctx, id); err != nil {
		return err
	}
	if !raceLocalClose {
		if _, rErr := io.Copy(io.Discard, ac); !errors.Is(rErr, ports.ErrLimitExceeded) {
			return fmt.Errorf("流 %d 缓冲溢出后 Read 期望 ErrLimitExceeded，实际=%w", id, rErr)
		}
		// 溢出后本地再调 Close()，不得补发重复 LstMsgClose。
		_ = ac.Close()
	}
	return nil
}

func runOverflowRaceWorkers(
	ctx context.Context,
	srvFW *muxstream.SyncFrameWriter,
	ac net.Conn,
	id uint32,
	overflowChunk, writeChunk []byte,
	raceLocalClose bool,
) error {
	startCh := make(chan struct{})
	nearOverflowCh := make(chan struct{})
	return conc.RunWait(ctx, func(_ context.Context, rn *conc.Nursery) error {
		tasks := []func() error{
			func() error { return spawnWriteLoop(rn, startCh, ac, writeChunk, 0) },
			func() error { return spawnWriteLoop(rn, startCh, ac, writeChunk[:1024], 0) },
			func() error {
				return rn.Go(func(context.Context) error {
					<-nearOverflowCh
					if raceLocalClose {
						_ = ac.Close()
						return nil
					}
					if hc, ok := ac.(muxstream.HalfWriteCloser); ok {
						_ = hc.CloseWrite()
					}
					return nil
				})
			},
			func() error {
				return rn.Go(func(context.Context) error {
					<-startCh
					return pushOverflowChunks(srvFW, id, overflowChunk, nearOverflowCh)
				})
			},
		}
		for _, start := range tasks {
			if err := start(); err != nil {
				return err
			}
		}
		close(startCh)
		return nil
	})
}

func pushOverflowChunks(srvFW *muxstream.SyncFrameWriter, id uint32, chunk []byte, nearOverflowCh chan<- struct{}) error {
	// 16 * 256 KiB = 4 MiB（刚好填满上限），第 17 块触发溢出关闭。
	for i := range 17 {
		if i == 15 {
			close(nearOverflowCh)
		}
		payload := muxstream.AppendBytes(muxstream.AppendU32(nil, id), chunk)
		if err := srvFW.Write(muxstream.LstMsgData, payload); err != nil {
			return err
		}
	}
	return nil
}

func TestMuxStream_ListenerBridgeSymmetricHalfCloseEmitsClose(t *testing.T) {
	t.Run("PeerEOFFirstThenClientCloseWrite", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyListenerBridgeSymmetricHalfClose(t, true)
	})
	t.Run("ClientCloseWriteFirstThenPeerEOF", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyListenerBridgeSymmetricHalfClose(t, false)
	})
}

func verifyListenerBridgeSymmetricHalfClose(t *testing.T, peerEOFFirst bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	cliPipe, srvPipe := net.Pipe()
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()

	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(bridgeCtx, srvPipe, rawLn)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer cancelBridge()
		defer func() { _ = cliPipe.Close() }()

		return driveSymmetricHalfCloseWireCheck(ctx, n, rawLn.Addr().String(), cliPipe, peerEOFFirst)
	})
	if err != nil {
		t.Fatalf("对称半关闭 LstMsgClose 验证失败 (peerEOFFirst=%v): %v", peerEOFFirst, err)
	}
}

func driveSymmetricHalfCloseWireCheck(
	ctx context.Context,
	n *conc.Nursery,
	dialAddr string,
	cliPipe net.Conn,
	peerEOFFirst bool,
) error {
	peerConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return err
	}
	defer func() { _ = peerConn.Close() }()

	id, err := readAcceptStreamID(cliPipe)
	if err != nil {
		return err
	}

	fw := muxstream.NewSyncFrameWriter(cliPipe)
	peerDone := make(chan error, 1)
	if err := n.Go(func(context.Context) error {
		peerDone <- runHalfClosePeer(peerConn, peerEOFFirst)
		return nil
	}); err != nil {
		return err
	}
	if !peerEOFFirst {
		if err := sendClientHalfClosePayload(fw, id); err != nil {
			return err
		}
	}
	if err := verifyServerHalfCloseFrames(cliPipe, fw, id, peerEOFFirst); err != nil {
		return err
	}
	select {
	case err := <-peerDone:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func readAcceptStreamID(conn io.Reader) (uint32, error) {
	msgType, body, err := muxstream.ReadPacket(conn)
	if err != nil {
		return 0, fmt.Errorf("读取 LstMsgAccept 失败: %w", err)
	}
	if msgType != muxstream.LstMsgAccept {
		return 0, fmt.Errorf("期望 LstMsgAccept，得到 type=%#x", msgType)
	}
	rd := muxstream.NewReader(body)
	return rd.ReadUint32()
}

func runHalfClosePeer(peerConn net.Conn, peerEOFFirst bool) error {
	if peerEOFFirst {
		if err := writePeerPayloadAndHalfClose(peerConn); err != nil {
			return err
		}
		return verifyPeerReadClientPayload(peerConn)
	}
	if err := verifyPeerReadClientPayload(peerConn); err != nil {
		return err
	}
	return writePeerPayloadAndHalfClose(peerConn)
}

func writePeerPayloadAndHalfClose(peerConn net.Conn) error {
	if _, err := peerConn.Write([]byte("from-peer")); err != nil {
		return err
	}
	if tc, ok := peerConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	return nil
}

func verifyPeerReadClientPayload(peerConn net.Conn) error {
	got, err := io.ReadAll(peerConn)
	if err != nil {
		return err
	}
	if string(got) != "from-client" {
		return fmt.Errorf("peer 读取失配: got=%q", string(got))
	}
	return nil
}

func sendClientHalfClosePayload(fw *muxstream.SyncFrameWriter, id uint32) error {
	if err := fw.Write(muxstream.LstMsgData, muxstream.AppendBytes(muxstream.AppendU32(nil, id), []byte("from-client"))); err != nil {
		return err
	}
	return fw.Write(muxstream.LstMsgCloseWrite, muxstream.AppendU32(nil, id))
}

func verifyServerHalfCloseFrames(cliPipe io.Reader, fw *muxstream.SyncFrameWriter, id uint32, peerEOFFirst bool) error {
	var gotPeerData bytes.Buffer
	var sawCloseWrite, sawClose bool
	for !sawClose {
		mt, b, err := muxstream.ReadPacket(cliPipe)
		if err != nil {
			return fmt.Errorf("读取服务端帧失败: %w", err)
		}
		fr := muxstream.NewReader(b)
		fid, idErr := fr.ReadUint32()
		if idErr != nil {
			return fmt.Errorf("解析帧流 ID 失败: %w", idErr)
		}
		if fid != id {
			return fmt.Errorf("帧流 ID 失配: got=%d want=%d", fid, id)
		}
		if err := handleServerHalfCloseFrame(mt, &fr, fw, id, peerEOFFirst, &gotPeerData, &sawCloseWrite, &sawClose); err != nil {
			return err
		}
	}
	if gotPeerData.String() != "from-peer" {
		return fmt.Errorf("服务端转发数据失配: got=%q", gotPeerData.String())
	}
	return nil
}

func handleServerHalfCloseFrame(
	mt uint32,
	fr *muxstream.Reader,
	fw *muxstream.SyncFrameWriter,
	id uint32,
	peerEOFFirst bool,
	gotPeerData *bytes.Buffer,
	sawCloseWrite, sawClose *bool,
) error {
	switch mt {
	case muxstream.LstMsgData:
		if *sawCloseWrite || *sawClose {
			return errors.New("服务端在 CloseWrite/Close 后发送了 LstMsgData")
		}
		chunk, _ := fr.ReadBytes()
		gotPeerData.Write(chunk)
	case muxstream.LstMsgCloseWrite:
		if *sawCloseWrite || *sawClose {
			return errors.New("服务端重复发送 LstMsgCloseWrite 或在 Close 后发送")
		}
		*sawCloseWrite = true
		if peerEOFFirst {
			// 服务端对端读侧已 EOF，此时客户端写出并完成第二个半关闭，服务端应对称回发 LstMsgClose。
			return sendClientHalfClosePayload(fw, id)
		}
	case muxstream.LstMsgClose:
		if !*sawCloseWrite {
			return errors.New("服务端在 LstMsgCloseWrite 之前发送了 LstMsgClose")
		}
		*sawClose = true
	default:
		return fmt.Errorf("意外的服务端帧类型: %#x", mt)
	}
	return nil
}

type chanListener struct {
	mu       sync.Mutex
	closed   bool
	ch       chan net.Conn
	closedCh chan struct{}
}

func newChanListener(capLen int) *chanListener {
	return &chanListener{ch: make(chan net.Conn, capLen), closedCh: make(chan struct{})}
}

func (l *chanListener) enqueue(c net.Conn) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = c.Close()
		return
	}
	select {
	case l.ch <- c:
		l.mu.Unlock()
	default:
		l.mu.Unlock()
		_ = c.Close()
		panic("chanListener buffer overflow")
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.closedCh:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closedCh:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.closedCh)
	var pending []net.Conn
	for draining := true; draining; {
		select {
		case c := <-l.ch:
			pending = append(pending, c)
		default:
			draining = false
		}
	}
	l.mu.Unlock()
	for _, c := range pending {
		_ = c.Close()
	}
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

type writeErrPeerConn struct {
	net.Conn
	writeErr error
	closedCh chan struct{}
	once     sync.Once
}

func newWriteErrPeerConn(writeErr error) *writeErrPeerConn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &writeErrPeerConn{Conn: c1, writeErr: writeErr, closedCh: make(chan struct{})}
}

func (c *writeErrPeerConn) Read(p []byte) (int, error) {
	<-c.closedCh
	return 0, net.ErrClosed
}

func (c *writeErrPeerConn) Write([]byte) (int, error) { return 0, c.writeErr }

func (c *writeErrPeerConn) Close() error {
	c.once.Do(func() { close(c.closedCh) })
	return c.Conn.Close()
}

func TestMuxStream_ListenerBridgeServerWriteErrorAndNoServerHOL(t *testing.T) {
	t.Run("PeerWriteErrorClosesStreamAndNotifiesClient", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyServerPeerWriteErrorClosesStream(t)
	})
	t.Run("StalledPeerWriteDoesNotHOLBlockActiveStreamAndEvictsOnOverflow", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyNoServerHOLOnStalledPeerWrite(t)
	})
	t.Run("S2CWireOrderUnderConcurrentEOFAndWriteError", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyServerS2CWireOrderUnderRaces(t)
	})
}

func verifyServerPeerWriteErrorClosesStream(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ln := newChanListener(2)
	cliPipe, srvPipe := net.Pipe()
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(bridgeCtx, srvPipe, ln)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer cancelBridge()

		rl, rErr := muxstream.NewRemoteListener(n, cliPipe, "tcp", ln.Addr().String())
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rl.Close() }()

		badPeer := newWriteErrPeerConn(errors.New("peer broken pipe"))
		ln.enqueue(badPeer)
		ac, aErr := rl.Accept()
		if aErr != nil {
			return fmt.Errorf("Accept: %w", aErr)
		}
		defer func() { _ = ac.Close() }()

		if _, wErr := ac.Write([]byte("trigger-write-err")); wErr != nil {
			return fmt.Errorf("首次写入失败: %w", wErr)
		}
		var scratch [16]byte
		if _, rErr := ac.Read(scratch[:]); !errors.Is(rErr, io.EOF) {
			return fmt.Errorf("服务端写错误后客户端 Read 期望 io.EOF，实际=%w", rErr)
		}
		select {
		case <-badPeer.closedCh:
			return nil
		case <-ctx.Done():
			return errors.New("服务端未在写错误后关闭故障对端连接")
		}
	})
	if err != nil {
		t.Fatalf("服务端写错误闭流验证失败: %v", err)
	}
}

func verifyNoServerHOLOnStalledPeerWrite(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ln := newChanListener(4)
	cliPipe, srvPipe := net.Pipe()
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(bridgeCtx, srvPipe, ln)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer cancelBridge()

		rl, rErr := muxstream.NewRemoteListener(n, cliPipe, "tcp", ln.Addr().String())
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rl.Close() }()

		return driveStalledVsActiveServerStreams(ctx, n, ln, rl)
	})
	if err != nil {
		t.Fatalf("服务端慢对端无 HOL 阻塞与溢出闭流验证失败: %v", err)
	}
}

func driveStalledVsActiveServerStreams(ctx context.Context, n *conc.Nursery, ln *chanListener, rl *muxstream.RemoteListener) error {
	stalledSrv, stalledPeer := net.Pipe()
	defer func() { _ = stalledPeer.Close() }()
	ln.enqueue(stalledSrv)
	acStalled, err := rl.Accept()
	if err != nil {
		return fmt.Errorf("accept stalled: %w", err)
	}
	defer func() { _ = acStalled.Close() }()

	activeSrv, activePeer := net.Pipe()
	defer func() { _ = activePeer.Close() }()
	ln.enqueue(activeSrv)
	acActive, err := rl.Accept()
	if err != nil {
		return fmt.Errorf("accept active: %w", err)
	}
	defer func() { _ = acActive.Close() }()

	// 先向慢流写入 1 块，使服务端 pumpClientToPeer 永久阻塞在 stalledSrv.Write 上（stalledPeer 永不读取）。
	if _, wErr := acStalled.Write(bytes.Repeat([]byte("S"), 32*1024)); wErr != nil {
		return fmt.Errorf("write stalled chunk 1: %w", wErr)
	}

	// 在慢流完全卡死的情况下，健康活跃流必须能够完成双向收发（证明 readClientFrames 无 HOL 阻塞）。
	peerDone := make(chan error, 1)
	if gErr := n.Go(func(context.Context) error {
		buf := make([]byte, len("active-ping"))
		if _, rErr := io.ReadFull(activePeer, buf); rErr != nil {
			peerDone <- rErr
			return nil
		}
		_, wErr := activePeer.Write(bytes.ToUpper(buf))
		_ = activePeer.Close()
		peerDone <- wErr
		return nil
	}); gErr != nil {
		return gErr
	}
	if _, wErr := acActive.Write([]byte("active-ping")); wErr != nil {
		return fmt.Errorf("write active: %w", wErr)
	}
	got, rErr := io.ReadAll(acActive)
	if rErr != nil {
		return fmt.Errorf("read active: %w", rErr)
	}
	if string(got) != "ACTIVE-PING" {
		return fmt.Errorf("活跃流回显失配: got=%q", string(got))
	}
	if pErr := <-peerDone; pErr != nil {
		return fmt.Errorf("active peer: %w", pErr)
	}

	// 继续向慢流灌入超过 4 MiB 的数据，验证服务端有界出站队列触发溢出关闭并通知客户端 EOF。
	bigChunk := bytes.Repeat([]byte("X"), 256*1024)
	for range 20 {
		if _, wErr := acStalled.Write(bigChunk); wErr != nil {
			break
		}
	}
	var drain [16]byte
	if _, rErr := acStalled.Read(drain[:]); !errors.Is(rErr, io.EOF) {
		return fmt.Errorf("慢流溢出驱逐后客户端 Read 期望 io.EOF，实际=%w", rErr)
	}
	return nil
}

type raceEOFWritePeerConn struct {
	net.Conn
	eofCh    chan struct{}
	closedCh chan struct{}
	once     sync.Once
}

func newRaceEOFWritePeerConn() *raceEOFWritePeerConn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &raceEOFWritePeerConn{Conn: c1, eofCh: make(chan struct{}), closedCh: make(chan struct{})}
}

func (c *raceEOFWritePeerConn) Read([]byte) (int, error) {
	select {
	case <-c.eofCh:
		return 0, io.EOF
	case <-c.closedCh:
		return 0, net.ErrClosed
	}
}

func (c *raceEOFWritePeerConn) Write([]byte) (int, error) {
	<-c.eofCh
	return 0, errors.New("write reset racing eof")
}

func (c *raceEOFWritePeerConn) Close() error {
	c.once.Do(func() { close(c.closedCh) })
	return c.Conn.Close()
}

type s2cWireRecorder struct {
	mu       sync.Mutex
	frames   []capturedWireFrame
	closeChs map[uint32]chan struct{}
	acceptCh chan uint32
}

func newS2CWireRecorder(capLen int) *s2cWireRecorder {
	return &s2cWireRecorder{
		closeChs: make(map[uint32]chan struct{}),
		acceptCh: make(chan uint32, capLen),
	}
}

func (r *s2cWireRecorder) run(conn io.Reader) {
	for {
		mt, body, rErr := muxstream.ReadPacket(conn)
		if rErr != nil {
			return
		}
		if mt == muxstream.LstMsgListenerClosed {
			continue
		}
		rd := muxstream.NewReader(body)
		id, idErr := rd.ReadUint32()
		if idErr != nil {
			return
		}
		if mt == muxstream.LstMsgAccept {
			r.acceptCh <- id
			continue
		}
		r.record(mt, id)
	}
}

func (r *s2cWireRecorder) record(mt, id uint32) {
	r.mu.Lock()
	r.frames = append(r.frames, capturedWireFrame{msgType: mt, streamID: id})
	if mt == muxstream.LstMsgClose {
		if ch, ok := r.closeChs[id]; ok {
			close(ch)
			delete(r.closeChs, id)
		}
	}
	r.mu.Unlock()
}

func (r *s2cWireRecorder) registerCloseWait(id uint32) chan struct{} {
	ch := make(chan struct{})
	r.mu.Lock()
	r.closeChs[id] = ch
	r.mu.Unlock()
	return ch
}

func (r *s2cWireRecorder) snapshot() []capturedWireFrame {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]capturedWireFrame(nil), r.frames...)
}

func verifyServerS2CWireOrderUnderRaces(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const rounds uint32 = 32
	ln := newChanListener(int(rounds))
	cliPipe, srvPipe := net.Pipe()
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()
	rec := newS2CWireRecorder(int(rounds))

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(bridgeCtx, srvPipe, ln)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer cancelBridge()
		defer func() { _ = cliPipe.Close() }()

		if gErr := n.Go(func(context.Context) error {
			rec.run(cliPipe)
			return nil
		}); gErr != nil {
			return gErr
		}
		if err := driveS2CWireRaceRounds(ctx, ln, muxstream.NewSyncFrameWriter(cliPipe), rec, rounds); err != nil {
			return err
		}
		cancelBridge()
		_ = cliPipe.Close()
		return nil
	})
	if err != nil {
		t.Fatalf("服务端 S2C 并发线缆序回归测试失败: %v", err)
	}
	assertRecordedWireOrder(t, rec.snapshot())
}

func driveS2CWireRaceRounds(
	ctx context.Context,
	ln *chanListener,
	fw *muxstream.SyncFrameWriter,
	rec *s2cWireRecorder,
	rounds uint32,
) error {
	for range rounds {
		peer := newRaceEOFWritePeerConn()
		ln.enqueue(peer)
		id := <-rec.acceptCh
		doneCh := rec.registerCloseWait(id)
		if wErr := fw.Write(muxstream.LstMsgData, muxstream.AppendBytes(muxstream.AppendU32(nil, id), []byte("race"))); wErr != nil {
			return wErr
		}
		close(peer.eofCh)
		if id%2 == 0 {
			_ = fw.Write(muxstream.LstMsgClose, muxstream.AppendU32(nil, id))
			continue
		}
		select {
		case <-doneCh:
		case <-ctx.Done():
			return fmt.Errorf("等待服务端流 %d LstMsgClose 超时: %w", id, ctx.Err())
		}
	}
	return nil
}

func assertRecordedWireOrder(t *testing.T, frames []capturedWireFrame) {
	t.Helper()
	seen := make(map[uint32]*streamFrameCounts)
	for idx, f := range frames {
		st := seen[f.streamID]
		if st == nil {
			st = &streamFrameCounts{}
			seen[f.streamID] = st
		}
		assertSingleFrameOrder(t, idx, f, st)
	}
}

type blockingWriteEOFMuxConn struct {
	net.Conn
	readRelease chan struct{}
	writeEnter  chan struct{}
	closedCh    chan struct{}
	enterOnce   sync.Once
	closeOnce   sync.Once
}

func newBlockingWriteEOFMuxConn() *blockingWriteEOFMuxConn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &blockingWriteEOFMuxConn{
		Conn:        c1,
		readRelease: make(chan struct{}),
		writeEnter:  make(chan struct{}),
		closedCh:    make(chan struct{}),
	}
}

func (c *blockingWriteEOFMuxConn) Read([]byte) (int, error) {
	select {
	case <-c.readRelease:
		return 0, io.EOF
	case <-c.closedCh:
		return 0, net.ErrClosed
	}
}

func (c *blockingWriteEOFMuxConn) Write([]byte) (int, error) {
	c.enterOnce.Do(func() { close(c.writeEnter) })
	<-c.closedCh
	return 0, net.ErrClosed
}

func (c *blockingWriteEOFMuxConn) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return c.Conn.Close()
}

func TestMuxStream_ServeListenerBridgeCloseAllUnblocksBlockedMuxWrite(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ln := newChanListener(2)
	muxConn := newBlockingWriteEOFMuxConn()
	peerSrv, peerCli := net.Pipe()
	defer func() { _ = peerCli.Close() }()

	done := make(chan struct{})
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			defer close(done)
			muxstream.ServeListenerBridge(ctx, muxConn, ln)
			return nil
		}); gErr != nil {
			return gErr
		}
		ln.enqueue(peerSrv)
		select {
		case <-muxConn.writeEnter:
		case <-ctx.Done():
			return errors.New("timed out waiting for acceptRemoteListenerIntoMux to block on mux Write")
		}
		// Trigger readClientFrames EOF without cancelling ctx: closeAll() must close b.conn
		// to unblock acceptRemoteListenerIntoMux's blocked fw.Write!
		close(muxConn.readRelease)
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return errors.New("ServeListenerBridge hung after readClientFrames EOF while mux Write was blocked")
		}
	})
	if err != nil {
		t.Fatalf("closeAll unblock test failed: %v", err)
	}
}

func TestMuxStream_RemoteListenerAcceptCloseRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for round := range 48 {
		if err := runSingleAcceptCloseRaceRound(ctx, round); err != nil {
			t.Fatalf("Accept/Close 竞态测试第 %d 轮失败: %v", round, err)
		}
	}
}

func runSingleAcceptCloseRaceRound(ctx context.Context, round int) error {
	cliPipe, srvPipe := net.Pipe()
	defer func() { _ = srvPipe.Close() }()
	srvFW := muxstream.NewSyncFrameWriter(srvPipe)

	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, _ = io.Copy(io.Discard, srvPipe)
			return nil
		}); err != nil {
			return err
		}
		rl, err := muxstream.NewRemoteListener(n, cliPipe, "tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer func() { _ = rl.Close() }()

		ac1, err := seedBufferedAccepts(srvFW, rl, 4)
		if err != nil {
			return err
		}
		defer func() { _ = ac1.Close() }()

		return raceAcceptAgainstListenerClose(ctx, rl, round)
	})
}

func seedBufferedAccepts(srvFW *muxstream.SyncFrameWriter, rl *muxstream.RemoteListener, extra int) (net.Conn, error) {
	if err := writeAcceptFrame(srvFW, 1); err != nil {
		return nil, err
	}
	ac1, err := rl.Accept()
	if err != nil {
		return nil, err
	}
	for i := range extra {
		if err := writeAcceptFrame(srvFW, uint32(i+2)); err != nil {
			_ = ac1.Close()
			return nil, err
		}
	}
	// 利用 readLoop 的单协程 FIFO 顺序：当 ac1 收到后续 Data 帧时，前述 Accept 帧必定已进入 acceptCh。
	if err := srvFW.Write(muxstream.LstMsgData, muxstream.AppendBytes(muxstream.AppendU32(nil, 1), []byte("sync"))); err != nil {
		_ = ac1.Close()
		return nil, err
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(ac1, buf); err != nil {
		_ = ac1.Close()
		return nil, err
	}
	return ac1, nil
}

func writeAcceptFrame(fw *muxstream.SyncFrameWriter, id uint32) error {
	body := muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendU32(nil, id), "tcp"), "127.0.0.1:30000")
	return fw.Write(muxstream.LstMsgAccept, body)
}

func spawnAcceptRaceWorker(rn *conc.Nursery, startCh <-chan struct{}, rl *muxstream.RemoteListener, closedReturned, lateAccept *atomic.Bool) error {
	return rn.Go(func(context.Context) error {
		<-startCh
		for {
			afterClose := closedReturned.Load()
			c, aErr := rl.Accept()
			if aErr != nil {
				return nil
			}
			_ = c.Close()
			if afterClose {
				lateAccept.Store(true)
			}
		}
	})
}

func raceAcceptAgainstListenerClose(ctx context.Context, rl *muxstream.RemoteListener, round int) error {
	var closedReturned atomic.Bool
	var lateAccept atomic.Bool
	startCh := make(chan struct{})
	err := conc.RunWait(ctx, func(_ context.Context, rn *conc.Nursery) error {
		for range 4 {
			if gErr := spawnAcceptRaceWorker(rn, startCh, rl, &closedReturned, &lateAccept); gErr != nil {
				return gErr
			}
		}
		if gErr := rn.Go(func(context.Context) error {
			<-startCh
			_ = rl.Close()
			closedReturned.Store(true)
			return nil
		}); gErr != nil {
			return gErr
		}
		close(startCh)
		return nil
	})
	if err != nil {
		return err
	}
	if lateAccept.Load() {
		return fmt.Errorf("round %d: Accept() 在 Close() 返回后仍返回了缓冲连接", round)
	}
	if c, aErr := rl.Accept(); !errors.Is(aErr, net.ErrClosed) {
		if c != nil {
			_ = c.Close()
		}
		return fmt.Errorf("round %d: Close() 后 Accept() 期望 net.ErrClosed，实际 err=%w", round, aErr)
	}
	return nil
}

func TestMuxStream_ServeListenerBridgeNoFramesAfterListenerClosed(t *testing.T) {
	t.Run("StreamFramesStrictlyBeforeListenerClosedOverTCP", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		for round := range 12 {
			verifyNoFramesAfterListenerClosedRound(t, round)
		}
	})
	t.Run("RemoteListenerReceivesListenerClosedOverTCP", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyRemoteListenerReceivesCloseOverTCP(t)
	})
}

func newLoopbackTCPPair(ctx context.Context) (net.Conn, net.Conn, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = ln.Close() }()

	var cli, srv net.Conn
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			var aErr error
			srv, aErr = ln.Accept()
			return aErr
		}); gErr != nil {
			return gErr
		}
		var dErr error
		cli, dErr = (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if dErr != nil {
			_ = ln.Close()
			return dErr
		}
		return nil
	}); err != nil {
		if cli != nil {
			_ = cli.Close()
		}
		if srv != nil {
			_ = srv.Close()
		}
		return nil, nil, err
	}
	return cli, srv, nil
}

func verifyNoFramesAfterListenerClosedRound(t *testing.T, round int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cliTCP, srvTCP, err := newLoopbackTCPPair(ctx)
	if err != nil {
		t.Fatalf("round %d newLoopbackTCPPair: %v", round, err)
	}
	ln := newChanListener(8)
	defer func() { _ = ln.Close() }()
	var frames []uint32
	var sawData atomic.Int32
	dataReady := make(chan struct{})
	var readyOnce sync.Once

	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(ctx, srvTCP, ln)
			return nil
		}); gErr != nil {
			return gErr
		}
		if gErr := spawnStreamingPeers(n, ln, 4); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(context.Context) error {
			defer func() { _ = cliTCP.Close() }()
			frames = readAllServerFrameTypes(cliTCP, &sawData, dataReady, &readyOnce)
			return nil
		}); gErr != nil {
			return gErr
		}
		select {
		case <-dataReady:
		case <-ctx.Done():
			return errors.New("等待活跃流产生 S2C 数据帧超时")
		}
		_ = ln.Close()
		return nil
	})
	if err != nil {
		t.Fatalf("round %d 失败: %v", round, err)
	}
	assertListenerClosedIsFinalFrame(t, round, frames)
}

func spawnStreamingPeers(n *conc.Nursery, ln *chanListener, count int) error {
	payload := bytes.Repeat([]byte("P"), 2048)
	for i := range count {
		srvSide, peerSide := net.Pipe()
		ln.enqueue(srvSide)
		peerIdx := i
		if err := n.Go(func(context.Context) error {
			defer func() { _ = peerSide.Close() }()
			for j := range 200 {
				if _, wErr := peerSide.Write(payload); wErr != nil {
					return nil
				}
				if peerIdx == 0 && j == 4 {
					return nil
				}
			}
			return nil
		}); err != nil {
			_ = srvSide.Close()
			_ = peerSide.Close()
			return err
		}
	}
	return nil
}

func readAllServerFrameTypes(conn net.Conn, sawData *atomic.Int32, dataReady chan struct{}, readyOnce *sync.Once) []uint32 {
	var out []uint32
	for {
		mt, _, err := muxstream.ReadPacket(conn)
		if err != nil {
			return out
		}
		out = append(out, mt)
		if mt == muxstream.LstMsgData && sawData.Add(1) >= 4 {
			readyOnce.Do(func() { close(dataReady) })
		}
		if mt == muxstream.LstMsgListenerClosed {
			// 继续读到 EOF，确保服务端不会在 LstMsgListenerClosed 之后再发送任何帧。
			continue
		}
	}
}

func assertListenerClosedIsFinalFrame(t *testing.T, round int, frames []uint32) {
	t.Helper()
	closedIdx := -1
	for i, mt := range frames {
		if mt == muxstream.LstMsgListenerClosed {
			if closedIdx >= 0 {
				t.Fatalf("round %d: 重复收到 LstMsgListenerClosed (idx=%d, prev=%d)", round, i, closedIdx)
			}
			closedIdx = i
			continue
		}
		if closedIdx >= 0 {
			t.Fatalf("round %d: 在 LstMsgListenerClosed(idx=%d) 之后收到非法帧 type=%#x (idx=%d)", round, closedIdx, mt, i)
		}
	}
	if closedIdx < 0 {
		t.Fatalf("round %d: 未收到 LstMsgListenerClosed（可能被立即 closesocket 截断），frames=%d", round, len(frames))
	}
}

func verifyRemoteListenerReceivesCloseOverTCP(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cliTCP, srvTCP, err := newLoopbackTCPPair(ctx)
	if err != nil {
		t.Fatalf("newLoopbackTCPPair: %v", err)
	}
	ln := newChanListener(2)
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(ctx, srvTCP, ln)
			return nil
		}); gErr != nil {
			return gErr
		}
		rl, rErr := muxstream.NewRemoteListener(n, cliTCP, "tcp", ln.Addr().String())
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rl.Close() }()

		srvPeer, cliPeer := net.Pipe()
		defer func() { _ = cliPeer.Close() }()
		ln.enqueue(srvPeer)
		ac, aErr := rl.Accept()
		if aErr != nil {
			return aErr
		}
		defer func() { _ = ac.Close() }()

		_ = ln.Close()
		if _, rErr := ac.Read(make([]byte, 8)); !errors.Is(rErr, io.EOF) {
			return fmt.Errorf("监听关闭后活跃流 Read 期望 io.EOF，实际=%w", rErr)
		}
		if _, aErr := rl.Accept(); !errors.Is(aErr, net.ErrClosed) {
			return fmt.Errorf("监听关闭后 Accept 期望 net.ErrClosed，实际=%w", aErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("TCP 传输 LstMsgListenerClosed 半关闭排空验证失败: %v", err)
	}
}

type partialFailWriter struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	failOnCall   int
	calls        int
	callsAfterEr int
	failed       bool
}

func (w *partialFailWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	if w.failed {
		w.callsAfterEr++
		return 0, io.ErrClosedPipe
	}
	if w.calls == w.failOnCall {
		w.failed = true
		// 模拟半帧写出后底层断开，后续若再写将破坏线缆帧边界。
		n := min(3, len(p))
		_, _ = w.buf.Write(p[:n])
		return n, io.ErrClosedPipe
	}
	return w.buf.Write(p)
}

func TestMuxStream_SyncFrameWriterErrorLatchAndWriteFinal(t *testing.T) {
	t.Run("OversizedDoesNotPoisonAndTransportErrorLatches", verifySyncFrameWriterErrorLatch)
	t.Run("WriteFinalSealsConcurrentWriters", verifySyncFrameWriterWriteFinalSeals)
}

func verifySyncFrameWriterErrorLatch(t *testing.T) {
	t.Helper()
	pw := &partialFailWriter{failOnCall: 2}
	fw := muxstream.NewSyncFrameWriter(pw)

	oversized := make([]byte, muxstream.MaxPacketBytes)
	if err := fw.Write(muxstream.LstMsgData, oversized); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超长包期望 ErrLimitExceeded，实际=%v", err)
	}
	if fw.Failed() {
		t.Fatal("写前超长包校验失败不应污染 SyncFrameWriter")
	}
	if err := fw.Write(muxstream.LstMsgClose, muxstream.AppendU32(nil, 1)); err != nil {
		t.Fatalf("首帧写入失败: %v", err)
	}
	if err := fw.Write(muxstream.LstMsgClose, muxstream.AppendU32(nil, 2)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("第二帧期望 ErrClosedPipe，实际=%v", err)
	}
	if !fw.Failed() {
		t.Fatal("底层写失败后 Failed() 必须为 true")
	}
	if err := fw.Write(muxstream.LstMsgClose, muxstream.AppendU32(nil, 3)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("锁存错误后 Write 期望 ErrClosedPipe，实际=%v", err)
	}
	if err := fw.WriteFinal(muxstream.LstMsgListenerClosed, nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("锁存错误后 WriteFinal 期望 ErrClosedPipe，实际=%v", err)
	}
	if pw.callsAfterEr != 0 {
		t.Fatalf("底层写失败后不应再次调用 Write，实际=%d", pw.callsAfterEr)
	}
}

func verifySyncFrameWriterWriteFinalSeals(t *testing.T) {
	t.Helper()
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var buf bytes.Buffer
	fw := muxstream.NewSyncFrameWriter(&buf)
	startCh := make(chan struct{})
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for i := range 8 {
			sid := uint32(i + 1)
			if gErr := spawnFrameBurstWriter(n, startCh, fw, sid); gErr != nil {
				return gErr
			}
		}
		if gErr := n.Go(func(context.Context) error {
			<-startCh
			return fw.WriteFinal(muxstream.LstMsgListenerClosed, muxstream.AppendStr(nil, "closed"))
		}); gErr != nil {
			return gErr
		}
		close(startCh)
		return nil
	})
	if err != nil {
		t.Fatalf("并发 WriteFinal 失败: %v", err)
	}
	assertListenerClosedIsFinalFrame(t, 0, decodeAllFrameTypes(t, buf.Bytes()))
}

func spawnFrameBurstWriter(n *conc.Nursery, startCh <-chan struct{}, fw *muxstream.SyncFrameWriter, sid uint32) error {
	return n.Go(func(context.Context) error {
		<-startCh
		for range 64 {
			if wErr := fw.Write(muxstream.LstMsgData, muxstream.AppendBytes(muxstream.AppendU32(nil, sid), []byte("x"))); wErr != nil {
				return nil
			}
		}
		return nil
	})
}

func decodeAllFrameTypes(t *testing.T, raw []byte) []uint32 {
	t.Helper()
	var types []uint32
	rd := bytes.NewReader(raw)
	for {
		mt, _, rErr := muxstream.ReadPacket(rd)
		if errors.Is(rErr, io.EOF) {
			return types
		}
		if rErr != nil {
			t.Fatalf("解码帧失败: %v", rErr)
		}
		types = append(types, mt)
	}
}

type closeWriteErrPeerConn struct {
	net.Conn
	cwErr    error
	closedCh chan struct{}
	once     sync.Once
}

func newCloseWriteErrPeerConn(cwErr error) *closeWriteErrPeerConn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &closeWriteErrPeerConn{Conn: c1, cwErr: cwErr, closedCh: make(chan struct{})}
}

func (c *closeWriteErrPeerConn) Read([]byte) (int, error) {
	<-c.closedCh
	return 0, net.ErrClosed
}

func (c *closeWriteErrPeerConn) CloseWrite() error { return c.cwErr }

func (c *closeWriteErrPeerConn) Close() error {
	c.once.Do(func() { close(c.closedCh) })
	return c.Conn.Close()
}

func TestMuxStream_ListenerBridgeHalfCloseEdgeCases(t *testing.T) {
	t.Run("NonHalfWriteCloserEmitsCloseOnClientCloseWrite", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyClientHalfCloseEdgeCase(t, false)
	})
	t.Run("CloseWriteErrorClosesStreamAndEmitsClose", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		verifyClientHalfCloseEdgeCase(t, true)
	})
}

func enqueueHalfCloseTestPeer(n *conc.Nursery, ln *chanListener, useCloseWriteErrConn bool) (<-chan struct{}, func(), error) {
	if useCloseWriteErrConn {
		badPeer := newCloseWriteErrPeerConn(errors.New("closewrite broken"))
		ln.enqueue(badPeer)
		return badPeer.closedCh, func() {}, nil
	}
	srvPeer, cliPeer := net.Pipe()
	ch := make(chan struct{})
	if gErr := n.Go(func(context.Context) error {
		defer close(ch)
		_, _ = io.Copy(io.Discard, cliPeer)
		return nil
	}); gErr != nil {
		_ = srvPeer.Close()
		_ = cliPeer.Close()
		return nil, func() {}, gErr
	}
	ln.enqueue(srvPeer)
	return ch, func() { _ = cliPeer.Close() }, nil
}

func driveHalfCloseEdgeCaseFrames(cliPipe net.Conn, sendData bool) error {
	id, aErr := readAcceptStreamID(cliPipe)
	if aErr != nil {
		return aErr
	}
	fw := muxstream.NewSyncFrameWriter(cliPipe)
	if sendData {
		if wErr := fw.Write(muxstream.LstMsgData, muxstream.AppendBytes(muxstream.AppendU32(nil, id), []byte("hello"))); wErr != nil {
			return wErr
		}
	}
	if wErr := fw.Write(muxstream.LstMsgCloseWrite, muxstream.AppendU32(nil, id)); wErr != nil {
		return wErr
	}
	mt, body, rErr := muxstream.ReadPacket(cliPipe)
	if rErr != nil {
		return fmt.Errorf("等待服务端 LstMsgClose 失败: %w", rErr)
	}
	if mt != muxstream.LstMsgClose {
		return fmt.Errorf("期望服务端返回 LstMsgClose，实际=%#x", mt)
	}
	rd := muxstream.NewReader(body)
	if gotID, _ := rd.ReadUint32(); gotID != id {
		return fmt.Errorf("LstMsgClose 流 ID 失配: got=%d want=%d", gotID, id)
	}
	return nil
}

func verifyClientHalfCloseEdgeCase(t *testing.T, useCloseWriteErrConn bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ln := newChanListener(2)
	cliPipe, srvPipe := net.Pipe()
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(bridgeCtx, srvPipe, ln)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer cancelBridge()
		defer func() { _ = cliPipe.Close() }()

		peerClosed, cleanupPeer, pErr := enqueueHalfCloseTestPeer(n, ln, useCloseWriteErrConn)
		if pErr != nil {
			return pErr
		}
		defer cleanupPeer()

		if err := driveHalfCloseEdgeCaseFrames(cliPipe, !useCloseWriteErrConn); err != nil {
			return err
		}
		select {
		case <-peerClosed:
			return nil
		case <-ctx.Done():
			return errors.New("等待对端连接关闭超时")
		}
	})
	if err != nil {
		t.Fatalf("handleClientHalfClose 边界测试失败 (useCloseWriteErrConn=%v): %v", useCloseWriteErrConn, err)
	}
}
