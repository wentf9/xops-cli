package sftp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type sftpReply struct {
	pktType byte
	payload []byte
	err     error
}

//xops:opaque
//xops:failclosed
type Client struct {
	rw          io.ReadWriteCloser
	entropy     ports.Entropy
	lifeNursery *conc.Nursery
	maxReadLen  int
	maxWriteLen int

	hasPosixRename bool
	hasHardlink    bool
	hasFsync       bool
	hasLimits      bool
	hasStatVFS     bool

	writeMu sync.Mutex
	nextID  atomic.Uint32
	nsState atomic.Uint32

	pendMu   sync.Mutex
	pending  map[uint32]chan sftpReply
	closedCh chan struct{}
	readErr  error

	closed    atomic.Bool
	dead      atomic.Bool
	closeOnce sync.Once
	closeErr  error
	valid     bool
}

func newClient(ctx context.Context, rw io.ReadWriteCloser, cfg Config) (*Client, error) {
	exts, err := performHandshake(ctx, rw)
	if err != nil {
		return nil, err
	}
	lifeN, err := conc.NewNursery(context.Background())
	if err != nil {
		return nil, err
	}
	chunk := clampChunkSize(cfg.MaxPacketSize)
	c := &Client{
		rw:             rw,
		entropy:        cfg.Entropy,
		lifeNursery:    lifeN,
		maxReadLen:     chunk,
		maxWriteLen:    chunk,
		hasPosixRename: exts[extPosixRename] == "1",
		hasHardlink:    exts[extHardlink] == "1",
		hasFsync:       exts[extFsync] == "1",
		hasLimits:      exts[extLimits] == "1",
		hasStatVFS:     exts[extStatVFS] == "2",
		pending:        make(map[uint32]chan sftpReply),
		closedCh:       make(chan struct{}),
		valid:          true,
	}
	if err := c.startWorkers(cfg.WaitDone); err != nil {
		_ = c.Close()
		return nil, err
	}
	if c.hasLimits && cfg.MaxPacketSize <= 0 {
		if err := c.negotiateServerLimits(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *Client) startWorkers(waitDone <-chan struct{}) error {
	if err := c.lifeNursery.Go(func(context.Context) error {
		c.readLoop()
		return nil
	}); err != nil {
		return ports.ErrClosed
	}
	if waitDone != nil {
		if err := c.lifeNursery.Go(func(nCtx context.Context) error {
			select {
			case <-waitDone:
				c.failAllPending(ports.ErrClosed)
				_ = c.rw.Close()
			case <-c.closedCh:
			case <-nCtx.Done():
			}
			return nil
		}); err != nil {
			return ports.ErrClosed
		}
	}
	return nil
}

func performHandshake(ctx context.Context, rw io.ReadWriteCloser) (map[string]string, error) {
	var exts map[string]string
	err := chanconn.RunWithAbortWatchdog(ctx, func() { _ = rw.Close() }, func() error {
		initPkt := make([]byte, 9)
		binary.BigEndian.PutUint32(initPkt[0:4], 5)
		initPkt[4] = fxpInit
		binary.BigEndian.PutUint32(initPkt[5:9], sftpProtocolVersion)
		if err := writeFull(rw, initPkt); err != nil {
			return err
		}
		pktType, body, err := readRawPacket(rw)
		if err != nil {
			return err
		}
		if pktType != fxpVersion {
			return domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(pktType)), domi18n.Str("expected", "SSH_FXP_VERSION"))
		}
		parsed, err := decodeVersionPacket(body)
		if err != nil {
			return err
		}
		exts = parsed
		return nil
	})
	if err != nil {
		return nil, err
	}
	return exts, nil
}

func (c *Client) negotiateServerLimits(ctx context.Context) error {
	payload := appendWireString(nil, extLimits)
	pktType, body, err := c.roundTrip(ctx, fxpExtended, payload)
	if err != nil {
		return err
	}
	if pktType != fxpExtendedReply {
		return nil
	}
	r := newWireReader(body)
	maxPacketLen, e1 := r.readUint64()
	_ = maxPacketLen
	maxRead, e2 := r.readUint64()
	maxWrite, e3 := r.readUint64()
	if e1 != nil || e2 != nil || e3 != nil {
		return nil
	}
	if maxRead > 0 {
		c.maxReadLen = clampChunkSize(int(min(maxRead, uint64(maxChunkBytes))))
	}
	if maxWrite > 0 {
		c.maxWriteLen = clampChunkSize(int(min(maxWrite, uint64(maxChunkBytes))))
	}
	return nil
}

func (c *Client) IsAlive() bool {
	return c != nil && c.valid && !c.closed.Load() && !c.dead.Load()
}

func (c *Client) Close() error {
	if c == nil || !c.valid {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.dead.Store(true)
		c.failAllPending(ports.ErrClosed)
		rwErr := c.rw.Close()
		if errors.Is(rwErr, io.EOF) || errors.Is(rwErr, net.ErrClosed) {
			rwErr = nil
		}
		nErr := c.lifeNursery.Close()
		c.closeErr = errors.Join(rwErr, nErr)
	})
	return c.closeErr
}

func (c *Client) checkOpen(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || !c.valid || c.closed.Load() {
		return ports.ErrClosed
	}
	return nil
}

func (c *Client) readLoop() {
	for {
		pktType, body, err := readRawPacket(c.rw)
		if err != nil {
			c.failAllPending(mapReadLoopErr(err))
			return
		}
		if len(body) < 4 {
			c.failAllPending(domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPPacketTruncated))
			return
		}
		reqID := binary.BigEndian.Uint32(body[:4])
		c.deliverReply(reqID, sftpReply{pktType: pktType, payload: body[4:]})
	}
}

func mapReadLoopErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return ports.ErrClosed
	}
	return err
}

func (c *Client) deliverReply(reqID uint32, rep sftpReply) {
	c.pendMu.Lock()
	ch, ok := c.pending[reqID]
	if ok {
		delete(c.pending, reqID)
	}
	c.pendMu.Unlock()
	if ok {
		ch <- rep
	}
}

func (c *Client) failAllPending(err error) {
	c.dead.Store(true)
	c.pendMu.Lock()
	if c.readErr == nil {
		c.readErr = err
		close(c.closedCh)
	}
	pending := c.pending
	c.pending = nil
	c.pendMu.Unlock()
	for _, ch := range pending {
		ch <- sftpReply{err: err}
	}
}

func (c *Client) registerPending(reqID uint32) (chan sftpReply, error) {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	if c.pending == nil {
		if c.readErr != nil {
			return nil, c.readErr
		}
		return nil, ports.ErrClosed
	}
	ch := make(chan sftpReply, 1)
	c.pending[reqID] = ch
	return ch, nil
}

func (c *Client) unregisterPending(reqID uint32) {
	c.pendMu.Lock()
	if c.pending != nil {
		delete(c.pending, reqID)
	}
	c.pendMu.Unlock()
}

func (c *Client) roundTrip(ctx context.Context, pktType byte, bodyWithoutID []byte) (byte, []byte, error) {
	if err := c.checkOpen(ctx); err != nil {
		return 0, nil, err
	}
	reqID := c.nextID.Add(1)
	ch, err := c.registerPending(reqID)
	if err != nil {
		return 0, nil, err
	}
	if err := c.writeRequestPacket(ctx, pktType, reqID, bodyWithoutID); err != nil {
		c.unregisterPending(reqID)
		return 0, nil, err
	}
	select {
	case rep := <-ch:
		if rep.err != nil {
			return 0, nil, rep.err
		}
		return rep.pktType, rep.payload, nil
	case <-c.closedCh:
		c.unregisterPending(reqID)
		return 0, nil, c.closedError()
	case <-ctx.Done():
		c.unregisterPending(reqID)
		return 0, nil, ctx.Err()
	}
}

func (c *Client) closedError() error {
	c.pendMu.Lock()
	err := c.readErr
	c.pendMu.Unlock()
	if err != nil {
		return err
	}
	return ports.ErrClosed
}

func (c *Client) writeRequestPacket(ctx context.Context, pktType byte, reqID uint32, bodyWithoutID []byte) error {
	pktLen := 1 + 4 + len(bodyWithoutID)
	frame := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(frame[0:4], uint32(pktLen))
	frame[4] = pktType
	binary.BigEndian.PutUint32(frame[5:9], reqID)
	copy(frame[9:], bodyWithoutID)

	return chanconn.RunWithAbortWatchdog(ctx, func() {
		c.failAllPending(ports.ErrClosed)
		_ = c.rw.Close()
	}, func() error {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if c.closed.Load() {
			return ports.ErrClosed
		}
		if err := writeFull(c.rw, frame); err != nil {
			c.failAllPending(ports.ErrClosed)
			_ = c.rw.Close()
			return err
		}
		return nil
	})
}

func (c *Client) expectStatusOK(ctx context.Context, pktType byte, body []byte) error {
	respType, respBody, err := c.roundTrip(ctx, pktType, body)
	if err != nil {
		return err
	}
	if respType != fxpStatus {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeySFTPUnexpectedPacket, domi18n.Uint64("actual", uint64(respType)), domi18n.Str("expected", "SSH_FXP_STATUS"))
	}
	return decodeStatus(respBody)
}

const (
	cleanupTimeoutNormal   = 500 * time.Millisecond
	cleanupTimeoutCanceled = 50 * time.Millisecond
)

func cleanupContext(parentCtx context.Context) (context.Context, context.CancelFunc) {
	timeout := cleanupTimeoutNormal
	if parentCtx != nil && parentCtx.Err() != nil {
		timeout = cleanupTimeoutCanceled
	}
	return context.WithTimeout(context.Background(), timeout)
}

func (c *Client) closeHandle(parentCtx context.Context, handle []byte) {
	if len(handle) == 0 || c.closed.Load() {
		return
	}
	cCtx, cancel := cleanupContext(parentCtx)
	defer cancel()
	body := appendWireBytes(nil, handle)
	_, _, _ = c.roundTrip(cCtx, fxpClose, body)
}
