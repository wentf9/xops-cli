package muxstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
)

const maxBridgedStreamWriteBufBytes = maxAcceptedConnBufBytes

type bridgedStream struct {
	// conn 创建后不可变，底层 net.Conn 的并发 Read/Write/Close 由实现保证线程安全。
	conn net.Conn

	// 以下 3 个半关闭/生命周期字段一律在 listenerBridge.mu 下访问。
	peerReadEOF       bool
	clientWriteClosed bool
	clientClosed      bool

	// outMu 保护每流有界出站写缓冲队列（客户端 LstMsgData/LstMsgCloseWrite -> bs.conn），
	// 由独立写协程消费，避免慢对端阻塞 readClientFrames 引发服务端队头死锁。
	outMu         sync.Mutex
	outCond       *sync.Cond
	outChunks     [][]byte
	outBytes      int
	outCloseWrite bool
	outClosed     bool
	outOverflow   bool

	// s2cMu 严格串行化服务端发往客户端的帧（LstMsgData / LstMsgCloseWrite / LstMsgClose），
	// 锁顺序严格单向（s2cMu -> fw.mu），绝不在持锁期间获取 b.mu 或 outMu。
	s2cMu             sync.Mutex
	s2cCloseWriteSent bool
	s2cCloseSent      bool
	suppressS2C       atomic.Bool
}

func newBridgedStream(conn net.Conn) *bridgedStream {
	bs := &bridgedStream{conn: conn}
	bs.outCond = sync.NewCond(&bs.outMu)
	return bs
}

func (bs *bridgedStream) enqueueData(data []byte) bool {
	bs.outMu.Lock()
	defer bs.outMu.Unlock()
	if bs.outClosed || bs.outCloseWrite {
		return true
	}
	if bs.outBytes+len(data) > maxBridgedStreamWriteBufBytes {
		bs.outOverflow = true
		bs.outClosed = true
		bs.outChunks = nil
		bs.outBytes = 0
		bs.outCond.Broadcast()
		return false
	}
	bs.outChunks = append(bs.outChunks, bytes.Clone(data))
	bs.outBytes += len(data)
	bs.outCond.Signal()
	return true
}

func (bs *bridgedStream) enqueueCloseWrite() {
	bs.outMu.Lock()
	if !bs.outClosed && !bs.outCloseWrite {
		bs.outCloseWrite = true
		bs.outCond.Signal()
	}
	bs.outMu.Unlock()
}

func (bs *bridgedStream) closeOutbound() {
	bs.outMu.Lock()
	if !bs.outClosed {
		bs.outClosed = true
		bs.outChunks = nil
		bs.outBytes = 0
		bs.outCond.Broadcast()
	}
	bs.outMu.Unlock()
}

func (bs *bridgedStream) popOutbound() (chunk []byte, doCloseWrite, overflow, closed bool) {
	bs.outMu.Lock()
	defer bs.outMu.Unlock()
	for len(bs.outChunks) == 0 && !bs.outCloseWrite && !bs.outClosed {
		bs.outCond.Wait()
	}
	if bs.outClosed {
		return nil, false, bs.outOverflow, true
	}
	if len(bs.outChunks) > 0 {
		chunk = bs.outChunks[0]
		bs.outChunks[0] = nil
		bs.outChunks = bs.outChunks[1:]
		if len(bs.outChunks) == 0 {
			bs.outChunks = nil
		}
		bs.outBytes -= len(chunk)
		return chunk, false, false, false
	}
	bs.outClosed = true
	return nil, true, false, false
}

func (bs *bridgedStream) emitS2CData(fw *SyncFrameWriter, id uint32, chunk []byte) error {
	bs.s2cMu.Lock()
	defer bs.s2cMu.Unlock()
	if bs.s2cCloseSent || bs.s2cCloseWriteSent || bs.suppressS2C.Load() {
		return net.ErrClosed
	}
	return fw.Write(LstMsgData, AppendBytes(AppendU32(nil, id), chunk))
}

func (bs *bridgedStream) emitS2CCloseWrite(fw *SyncFrameWriter, id uint32) error {
	bs.s2cMu.Lock()
	defer bs.s2cMu.Unlock()
	if bs.s2cCloseSent || bs.s2cCloseWriteSent || bs.suppressS2C.Load() {
		return net.ErrClosed
	}
	bs.s2cCloseWriteSent = true
	return fw.Write(LstMsgCloseWrite, AppendU32(nil, id))
}

func (bs *bridgedStream) emitS2CClose(fw *SyncFrameWriter, id uint32) error {
	bs.s2cMu.Lock()
	defer bs.s2cMu.Unlock()
	if bs.s2cCloseSent || bs.suppressS2C.Load() {
		return nil
	}
	bs.s2cCloseSent = true
	return fw.Write(LstMsgClose, AppendU32(nil, id))
}

type listenerBridge struct {
	conn    net.Conn
	ln      net.Listener
	fw      *SyncFrameWriter
	mu      sync.Mutex
	closed  bool
	streams map[uint32]*bridgedStream
	nextID  atomic.Uint32
}

func ServeListenerBridge(ctx context.Context, conn net.Conn, ln net.Listener) {
	b := &listenerBridge{
		conn:    conn,
		ln:      ln,
		fw:      NewSyncFrameWriter(conn),
		streams: make(map[uint32]*bridgedStream),
	}
	defer b.closeAll()

	_ = conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		clientReadDone := make(chan struct{})
		_ = n.Go(func(c context.Context) error {
			<-c.Done()
			b.closeAll()
			return nil
		})
		_ = n.Go(func(context.Context) error {
			defer close(clientReadDone)
			b.readClientFrames()
			return nil
		})
		return b.acceptRemoteListenerIntoMux(wCtx, n, clientReadDone)
	})
}

func (b *listenerBridge) detachStreamsForClose() ([]*bridgedStream, bool) {
	b.mu.Lock()
	wasClosed := b.closed
	b.closed = true
	list := make([]*bridgedStream, 0, len(b.streams))
	for id, bs := range b.streams {
		bs.clientClosed = true
		bs.suppressS2C.Store(true)
		list = append(list, bs)
		delete(b.streams, id)
	}
	b.mu.Unlock()
	return list, wasClosed
}

func closeBridgedStreams(list []*bridgedStream) {
	for _, bs := range list {
		bs.closeOutbound()
		_ = bs.conn.Close()
	}
}

func (b *listenerBridge) closeAll() {
	list, _ := b.detachStreamsForClose()
	closeBridgedStreams(list)
	b.fw.Close()
	_ = b.ln.Close()
	if b.conn != nil {
		_ = b.conn.Close()
	}
}

func (b *listenerBridge) emitS2CCloseOrCloseAll(id uint32, bs *bridgedStream) {
	if err := bs.emitS2CClose(b.fw, id); err != nil && b.fw.Failed() {
		b.closeAll()
	}
}

func (b *listenerBridge) acceptRemoteListenerIntoMux(ctx context.Context, n *conc.Nursery, clientReadDone <-chan struct{}) error {
	for {
		rc, err := b.ln.Accept()
		if err != nil {
			// 先抑制并关闭所有活跃流，再通过 WriteFinal 原子写出 LstMsgListenerClosed 并封锁后续帧，
			// 最后半关闭排空对端读结束（防 Windows afunix.sys 立即 closesocket 触发 WSAECONNRESET）。
			list, wasClosed := b.detachStreamsForClose()
			closeBridgedStreams(list)
			if !wasClosed {
				if wErr := b.fw.WriteFinal(LstMsgListenerClosed, AppendStr(nil, err.Error())); wErr == nil {
					waitPeerHalfClose(ctx, b.conn, clientReadDone)
				}
			}
			return nil
		}
		id := b.nextID.Add(1)
		bs := newBridgedStream(rc)
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			_ = rc.Close()
			return nil
		}
		b.streams[id] = bs
		b.mu.Unlock()
		rNet, rAddr := "tcp", ""
		if rc.RemoteAddr() != nil {
			rNet, rAddr = rc.RemoteAddr().Network(), rc.RemoteAddr().String()
		}
		if err := b.fw.Write(LstMsgAccept, AppendStr(AppendStr(AppendU32(nil, id), rNet), rAddr)); err != nil {
			b.removeAndCloseStream(id)
			return nil
		}
		if err := n.Go(func(context.Context) error {
			b.pumpAcceptedToMuxFrames(id, bs)
			return nil
		}); err != nil {
			b.removeAndCloseStream(id)
			return nil
		}
		if err := n.Go(func(context.Context) error {
			b.pumpClientToPeer(id, bs)
			return nil
		}); err != nil {
			b.removeAndCloseStream(id)
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

func (b *listenerBridge) pumpAcceptedToMuxFrames(id uint32, bs *bridgedStream) {
	buf := make([]byte, CopyChunkBytes)
	for {
		n, err := bs.conn.Read(buf)
		if n > 0 {
			if wErr := bs.emitS2CData(b.fw, id, buf[:n]); wErr != nil {
				if b.fw.Failed() {
					b.closeAll()
					return
				}
				b.failStreamAndNotify(id, bs)
				return
			}
		}
		if err != nil {
			b.handlePeerReadDone(id, bs, err)
			return
		}
	}
}

func (b *listenerBridge) pumpClientToPeer(id uint32, bs *bridgedStream) {
	for {
		chunk, doCloseWrite, overflow, closed := bs.popOutbound()
		if closed {
			if overflow {
				b.failStreamAndNotify(id, bs)
			}
			return
		}
		if doCloseWrite {
			b.handleClientHalfClose(id, bs)
			return
		}
		if err := writeAllToPeer(bs.conn, chunk); err != nil {
			b.failStreamAndNotify(id, bs)
			return
		}
	}
}

func writeAllToPeer(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (b *listenerBridge) handlePeerReadDone(id uint32, bs *bridgedStream, readErr error) {
	if errors.Is(readErr, io.EOF) {
		if err := bs.emitS2CCloseWrite(b.fw, id); err != nil {
			if b.fw.Failed() {
				b.closeAll()
				return
			}
			b.failStreamAndNotify(id, bs)
			return
		}
		sendClose, needConnClose := b.completePeerReadEOF(id, bs)
		if needConnClose {
			bs.closeOutbound()
			_ = bs.conn.Close()
		}
		if sendClose {
			b.emitS2CCloseOrCloseAll(id, bs)
		}
		return
	}
	b.failStreamAndNotify(id, bs)
}

func (b *listenerBridge) completePeerReadEOF(id uint32, bs *bridgedStream) (sendClose, needConnClose bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	bs.peerReadEOF = true
	if !bs.clientWriteClosed {
		return false, false
	}
	if b.streams[id] == bs {
		delete(b.streams, id)
		needConnClose = true
	}
	return !bs.clientClosed, needConnClose
}

func (b *listenerBridge) failStreamAndNotify(id uint32, bs *bridgedStream) {
	b.mu.Lock()
	needConnClose := false
	if b.streams[id] == bs {
		delete(b.streams, id)
		needConnClose = true
	}
	clientClosed := bs.clientClosed
	b.mu.Unlock()
	bs.closeOutbound()
	if needConnClose {
		_ = bs.conn.Close()
	}
	if !clientClosed {
		b.emitS2CCloseOrCloseAll(id, bs)
	}
}

func (b *listenerBridge) abortStreamOnOverflow(id uint32, bs *bridgedStream) {
	b.mu.Lock()
	if b.streams[id] == bs {
		delete(b.streams, id)
	}
	b.mu.Unlock()
	_ = bs.conn.Close()
}

func (b *listenerBridge) removeAndCloseStream(id uint32) {
	b.mu.Lock()
	bs := b.streams[id]
	if bs != nil {
		bs.clientClosed = true
		bs.suppressS2C.Store(true)
		delete(b.streams, id)
	}
	b.mu.Unlock()
	if bs != nil {
		bs.closeOutbound()
		_ = bs.conn.Close()
	}
}

func (b *listenerBridge) readClientFrames() {
	defer b.closeAll()
	for {
		msgType, body, err := ReadPacket(b.conn)
		if err != nil {
			return
		}
		b.dispatchClientFrame(msgType, body)
	}
}

func (b *listenerBridge) dispatchClientFrame(msgType uint32, body []byte) {
	rd := NewReader(body)
	id, err := rd.ReadUint32()
	if err != nil {
		return
	}
	b.mu.Lock()
	bs := b.streams[id]
	b.mu.Unlock()
	if bs == nil {
		return
	}
	switch msgType {
	case LstMsgData:
		if data, err := rd.ReadBytes(); err == nil && len(data) > 0 {
			if !bs.enqueueData(data) {
				b.abortStreamOnOverflow(id, bs)
			}
		}
	case LstMsgCloseWrite:
		bs.enqueueCloseWrite()
	case LstMsgClose:
		b.removeAndCloseStream(id)
	}
}

func (b *listenerBridge) handleClientHalfClose(id uint32, bs *bridgedStream) {
	hasHalfClose := false
	if hc, ok := bs.conn.(HalfWriteCloser); ok {
		hasHalfClose = true
		if err := hc.CloseWrite(); err != nil {
			b.failStreamAndNotify(id, bs)
			return
		}
	}
	b.mu.Lock()
	bs.clientWriteClosed = true
	done := bs.peerReadEOF || !hasHalfClose
	needConnClose := false
	if done && b.streams[id] == bs {
		delete(b.streams, id)
		needConnClose = true
	}
	// 当对端读侧早已 EOF 或底层连接不支持半关闭时，对称回发 LstMsgClose，确保客户端及时回收流。
	sendClose := done && !bs.clientClosed
	b.mu.Unlock()
	if needConnClose {
		bs.closeOutbound()
		_ = bs.conn.Close()
	}
	if sendClose {
		b.emitS2CCloseOrCloseAll(id, bs)
	}
}
