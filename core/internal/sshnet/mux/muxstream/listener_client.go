package muxstream

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
)

type muxAddr struct {
	network string
	address string
}

func (a muxAddr) Network() string { return a.network }
func (a muxAddr) String() string  { return a.address }

const (
	maxAcceptQueueLen       = 16
	maxPendingCloseQueueLen = 4096
	maxAcceptedConnBufBytes = 4 << 20
)

type pendingStreamClose struct {
	id   uint32
	conn *muxAcceptedConn
}

//xops:opaque
//xops:failclosed
type RemoteListener struct {
	lifeNursery *conc.Nursery
	conn        io.ReadWriteCloser
	fw          *SyncFrameWriter
	localAddr   net.Addr

	acceptCh   chan net.Conn
	closedCh   chan struct{}
	readerDone chan struct{}
	writerDone chan struct{}

	mu        sync.Mutex
	streams   map[uint32]*muxAcceptedConn
	closed    atomic.Bool
	closeOnce sync.Once
	valid     bool

	closeQueueMu     sync.Mutex
	closeQueueCond   *sync.Cond
	closeQueue       []pendingStreamClose
	closeQueueClosed bool
}

func NewRemoteListener(lifeNursery *conc.Nursery, conn io.ReadWriteCloser, network, boundAddr string) (*RemoteListener, error) {
	if lifeNursery == nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ports.ErrClosed
	}
	l := &RemoteListener{
		lifeNursery: lifeNursery,
		conn:        conn,
		fw:          NewSyncFrameWriter(conn),
		localAddr:   muxAddr{network: network, address: boundAddr},
		acceptCh:    make(chan net.Conn, maxAcceptQueueLen),
		closedCh:    make(chan struct{}),
		readerDone:  make(chan struct{}),
		writerDone:  make(chan struct{}),
		streams:     make(map[uint32]*muxAcceptedConn),
		valid:       true,
	}
	l.closeQueueCond = sync.NewCond(&l.closeQueueMu)
	if err := lifeNursery.Go(func(context.Context) error {
		defer close(l.writerDone)
		l.closeSenderLoop()
		return nil
	}); err != nil {
		close(l.writerDone)
		close(l.readerDone)
		_ = conn.Close()
		return nil, ports.ErrClosed
	}
	if err := lifeNursery.Go(func(nurseryCtx context.Context) error {
		defer close(l.readerDone)
		stop := context.AfterFunc(nurseryCtx, l.closeConnOnly)
		defer stop()
		l.readLoop()
		return nil
	}); err != nil {
		close(l.readerDone)
		l.closeConnOnly()
		<-l.writerDone
		return nil, ports.ErrClosed
	}
	return l, nil
}

func (l *RemoteListener) Accept() (net.Conn, error) {
	if l == nil || !l.valid {
		return nil, ports.ErrClosed
	}
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	select {
	case c := <-l.acceptCh:
		if l.closed.Load() {
			if ac, ok := c.(*muxAcceptedConn); ok {
				ac.closeLocalOnly()
			}
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.closedCh:
		return nil, net.ErrClosed
	}
}

func (l *RemoteListener) Addr() net.Addr {
	if l == nil || !l.valid {
		return muxAddr{network: "mux", address: ""}
	}
	return l.localAddr
}

func (l *RemoteListener) Close() error {
	if l == nil || !l.valid {
		return nil
	}
	l.closeConnOnly()
	<-l.readerDone
	<-l.writerDone
	return nil
}

func (l *RemoteListener) closeConnOnly() {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.closedCh)
		l.fw.Close()
		l.closeQueueMu.Lock()
		l.closeQueueClosed = true
		l.closeQueue = nil
		l.closeQueueCond.Broadcast()
		l.closeQueueMu.Unlock()
		l.closeAllStreams()
		l.drainAcceptQueue()
		_ = l.conn.Close()
	})
}

func (l *RemoteListener) drainAcceptQueue() {
	for {
		select {
		case c := <-l.acceptCh:
			if ac, ok := c.(*muxAcceptedConn); ok {
				ac.closeLocalOnly()
			}
		default:
			return
		}
	}
}

func (l *RemoteListener) enqueueClose(item pendingStreamClose) bool {
	l.closeQueueMu.Lock()
	defer l.closeQueueMu.Unlock()
	if l.closeQueueClosed {
		return true
	}
	if len(l.closeQueue) >= maxPendingCloseQueueLen {
		return false
	}
	l.closeQueue = append(l.closeQueue, item)
	l.closeQueueCond.Signal()
	return true
}

func (l *RemoteListener) popPendingClose() (pendingStreamClose, bool) {
	l.closeQueueMu.Lock()
	defer l.closeQueueMu.Unlock()
	for len(l.closeQueue) == 0 && !l.closeQueueClosed {
		l.closeQueueCond.Wait()
	}
	if l.closeQueueClosed {
		return pendingStreamClose{}, false
	}
	item := l.closeQueue[0]
	l.closeQueue[0] = pendingStreamClose{}
	l.closeQueue = l.closeQueue[1:]
	if len(l.closeQueue) == 0 {
		l.closeQueue = nil
	}
	return item, true
}

func (l *RemoteListener) closeSenderLoop() {
	for {
		item, ok := l.popPendingClose()
		if !ok {
			return
		}
		if item.conn != nil {
			item.conn.emitCloseOnce()
			continue
		}
		if !l.closed.Load() {
			if err := l.fw.Write(LstMsgClose, AppendU32(nil, item.id)); err != nil && l.fw.Failed() {
				l.closeConnOnly()
				return
			}
		}
	}
}

func (l *RemoteListener) closeAllStreams() {
	l.mu.Lock()
	list := make([]*muxAcceptedConn, 0, len(l.streams))
	for id, c := range l.streams {
		list = append(list, c)
		delete(l.streams, id)
	}
	l.mu.Unlock()
	for _, c := range list {
		c.closeLocalOnly()
	}
}

func (l *RemoteListener) readLoop() {
	defer l.closeConnOnly()
	for {
		msgType, body, err := ReadPacket(l.conn)
		if err != nil {
			return
		}
		if done, _ := l.handleFrame(msgType, body); done {
			return
		}
	}
}

func (l *RemoteListener) handleFrame(msgType uint32, body []byte) (bool, error) {
	rd := NewReader(body)
	switch msgType {
	case LstMsgAccept:
		return l.handleAcceptFrame(&rd)
	case LstMsgData:
		id, e1 := rd.ReadUint32()
		data, e2 := rd.ReadBytes()
		if err := cmp.Or(e1, e2); err != nil {
			return true, err
		}
		if ac := l.lookupStream(id); ac != nil {
			if pErr := ac.pushData(data); pErr != nil {
				l.removeStreamByID(id)
				if !l.enqueueClose(pendingStreamClose{id: id, conn: ac}) {
					return true, ports.ErrLimitExceeded
				}
			}
		}
	case LstMsgCloseWrite:
		id, err := rd.ReadUint32()
		if err != nil {
			return true, err
		}
		if ac := l.lookupStream(id); ac != nil {
			ac.markReadEOF()
		}
	case LstMsgClose:
		id, err := rd.ReadUint32()
		if err != nil {
			return true, err
		}
		l.closeStreamByID(id)
	case LstMsgListenerClosed:
		return true, nil
	}
	return false, nil
}

func (l *RemoteListener) handleAcceptFrame(rd *Reader) (bool, error) {
	id, e1 := rd.ReadUint32()
	rNet, e2 := rd.ReadString()
	rAddr, e3 := rd.ReadString()
	if err := cmp.Or(e1, e2, e3); err != nil {
		return true, err
	}
	ac := newMuxAcceptedConn(id, l, l.localAddr, muxAddr{network: rNet, address: rAddr})
	l.mu.Lock()
	if l.closed.Load() {
		l.mu.Unlock()
		ac.closeLocalOnly()
		return true, nil
	}
	if _, exists := l.streams[id]; exists {
		l.mu.Unlock()
		ac.closeLocalOnly()
		return false, nil
	}
	select {
	case l.acceptCh <- ac:
		l.streams[id] = ac
		l.mu.Unlock()
		return false, nil
	default:
		l.mu.Unlock()
	}
	// acceptCh 已满时非阻塞拒绝溢出连接并异步回发 LstMsgClose，防止 readLoop 阻塞导致活跃流队头死锁。
	ac.closeLocalOnly()
	if !l.enqueueClose(pendingStreamClose{id: id}) {
		return true, ports.ErrLimitExceeded
	}
	return false, nil
}

func (l *RemoteListener) removeStreamByID(id uint32) {
	l.mu.Lock()
	delete(l.streams, id)
	l.mu.Unlock()
}

func (l *RemoteListener) closeStreamByID(id uint32) {
	l.mu.Lock()
	ac := l.streams[id]
	delete(l.streams, id)
	l.mu.Unlock()
	if ac != nil {
		ac.closeLocalOnly()
	}
}

func (l *RemoteListener) lookupStream(id uint32) *muxAcceptedConn {
	l.mu.Lock()
	ac := l.streams[id]
	l.mu.Unlock()
	return ac
}

type muxAcceptedConn struct {
	id         uint32
	parent     *RemoteListener
	localAddr  net.Addr
	remoteAddr net.Addr

	// mu 仅保护入站缓冲与 Read 生命周期状态，绝不在持锁期间执行阻塞 I/O。
	mu          sync.Mutex
	cond        *sync.Cond
	buf         bytes.Buffer
	eof         bool
	closed      bool
	localClosed bool
	overflowErr error
	once        sync.Once

	// closedFlag / remoteClosed 供出站快速感知关闭而无需获取 mu，保持锁顺序严格单向（writeMu -> fw.mu）。
	closedFlag   atomic.Bool
	remoteClosed atomic.Bool

	// writeMu 严格串行化本流的出站帧（LstMsgData / LstMsgCloseWrite / LstMsgClose）与关闭状态。
	writeMu   sync.Mutex
	wClosed   bool
	outClosed bool
	closeSent bool
}

func newMuxAcceptedConn(id uint32, parent *RemoteListener, localAddr, remoteAddr net.Addr) *muxAcceptedConn {
	c := &muxAcceptedConn{id: id, parent: parent, localAddr: localAddr, remoteAddr: remoteAddr}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *muxAcceptedConn) pushData(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.localClosed {
		return nil
	}
	if c.buf.Len()+len(data) > maxAcceptedConnBufBytes {
		c.closed = true
		c.closedFlag.Store(true)
		c.overflowErr = ports.ErrLimitExceeded
		c.cond.Broadcast()
		return ports.ErrLimitExceeded
	}
	_, err := c.buf.Write(data)
	c.cond.Broadcast()
	return err
}

func (c *muxAcceptedConn) markReadEOF() {
	c.mu.Lock()
	c.eof = true
	c.cond.Broadcast()
	c.mu.Unlock()
}

func (c *muxAcceptedConn) closeLocalOnly() {
	c.mu.Lock()
	c.eof = true
	c.closed = true
	c.closedFlag.Store(true)
	c.remoteClosed.Store(true)
	c.cond.Broadcast()
	c.mu.Unlock()
}

func (c *muxAcceptedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.buf.Len() == 0 && !c.eof && !c.closed && !c.localClosed {
		c.cond.Wait()
	}
	if c.localClosed {
		return 0, net.ErrClosed
	}
	if c.buf.Len() > 0 {
		return c.buf.Read(p)
	}
	if c.overflowErr != nil {
		return 0, c.overflowErr
	}
	return 0, io.EOF
}

func (c *muxAcceptedConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		c.writeMu.Lock()
		closed := c.outClosed || c.wClosed || c.closedFlag.Load()
		c.writeMu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	total := 0
	for total < len(p) {
		end := min(total+CopyChunkBytes, len(p))
		if err := c.writeDataChunk(p[total:end]); err != nil {
			return total, err
		}
		total = end
	}
	return total, nil
}

func (c *muxAcceptedConn) writeDataChunk(chunk []byte) error {
	c.writeMu.Lock()
	if c.outClosed || c.wClosed || c.closedFlag.Load() {
		c.writeMu.Unlock()
		return net.ErrClosed
	}
	err := c.parent.fw.Write(LstMsgData, AppendBytes(AppendU32(nil, c.id), chunk))
	c.writeMu.Unlock()
	if err != nil && c.parent.fw.Failed() {
		c.parent.closeConnOnly()
	}
	return err
}

func (c *muxAcceptedConn) CloseWrite() error {
	c.writeMu.Lock()
	if c.wClosed || c.outClosed || c.closedFlag.Load() {
		c.writeMu.Unlock()
		return nil
	}
	c.wClosed = true
	err := c.parent.fw.Write(LstMsgCloseWrite, AppendU32(nil, c.id))
	c.writeMu.Unlock()
	if err != nil && c.parent.fw.Failed() {
		c.parent.closeConnOnly()
	}
	return err
}

func (c *muxAcceptedConn) emitCloseOnce() {
	c.writeMu.Lock()
	if c.closeSent {
		c.writeMu.Unlock()
		return
	}
	c.outClosed = true
	c.closeSent = true
	if c.remoteClosed.Load() || c.parent.closed.Load() {
		c.writeMu.Unlock()
		return
	}
	err := c.parent.fw.Write(LstMsgClose, AppendU32(nil, c.id))
	c.writeMu.Unlock()
	if err != nil && c.parent.fw.Failed() {
		c.parent.closeConnOnly()
	}
}

func (c *muxAcceptedConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.localClosed = true
		c.eof = true
		c.closed = true
		c.closedFlag.Store(true)
		c.cond.Broadcast()
		c.mu.Unlock()
		c.parent.removeStreamByID(c.id)
		c.emitCloseOnce()
	})
	return nil
}

func (c *muxAcceptedConn) LocalAddr() net.Addr              { return c.localAddr }
func (c *muxAcceptedConn) RemoteAddr() net.Addr             { return c.remoteAddr }
func (c *muxAcceptedConn) SetDeadline(time.Time) error      { return nil }
func (c *muxAcceptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *muxAcceptedConn) SetWriteDeadline(time.Time) error { return nil }
