package detachrt

import (
	"context"
	"encoding/binary"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	MaxDetachedHandshakeBytes    = 256 * 1024
	defaultDetachedHandshakeFlag = "--detached-handshake"
)

//xops:opaque
//xops:failclosed
type HandshakeConn struct {
	conn      *net.UnixConn
	peerCred  osfs.PeerCred
	closeOnce sync.Once
	closeErr  error
	closed    atomic.Bool
	valid     bool
}

func ConnectHandshake(ctx context.Context, socketPath string) (*HandshakeConn, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctrlPath, err := osfs.ValidateControlSocketPath(socketPath)
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	conn, cred, err := osfs.DialUnixVerified(ctx, ctrlPath)
	if err != nil {
		return nil, err
	}
	return &HandshakeConn{
		conn:     conn,
		peerCred: cred,
		valid:    true,
	}, nil
}

func (c *HandshakeConn) PeerCred() osfs.PeerCred {
	if c == nil || !c.valid {
		return algebraic.Zero[osfs.PeerCred]()
	}
	return c.peerCred
}

func (c *HandshakeConn) ReadPayload(ctx context.Context) ([]byte, error) {
	if err := c.checkReady(ctx); err != nil {
		return nil, err
	}
	return readHandshakeJSONFrame(ctx, c.conn)
}

func (c *HandshakeConn) WriteReceipt(ctx context.Context, receipt []byte) error {
	if err := c.checkReady(ctx); err != nil {
		return err
	}
	return writeHandshakeJSONFrame(ctx, c.conn, receipt)
}

func (c *HandshakeConn) Close() error {
	if c == nil || !c.valid {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.conn != nil {
			c.closeErr = ignoreAlreadyClosed(c.conn.Close())
		}
	})
	return c.closeErr
}

func (c *HandshakeConn) checkReady(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if c == nil || !c.valid || c.conn == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "DetachedHandshakeConn"))
	}
	if c.closed.Load() {
		return ports.ErrClosed
	}
	return ctx.Err()
}

//xops:opaque
//xops:failclosed
type DetachController struct {
	mu       sync.Mutex
	detached bool
	platform detachPlatformState
	valid    bool
}

func NewDetachController() *DetachController {
	return &DetachController{
		platform: initDetachPlatformState(),
		valid:    true,
	}
}

func DetachSelf() error {
	return NewDetachController().CompleteDetach()
}

// PrepareInteractiveDetach 在交互认证前调用：Unix 忽略 SIGHUP 防止终端关闭误杀守护进程，Windows 保留控制台至 CompleteDetach 再释放。
func (d *DetachController) PrepareInteractiveDetach() error {
	if d == nil || !d.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "DetachController"))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.detached {
		return nil
	}
	return prepareInteractiveDetachOS()
}

func (d *DetachController) CompleteDetach() error {
	if d == nil || !d.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "DetachController"))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.detached {
		return nil
	}
	if err := completeDetachOS(&d.platform); err != nil {
		return err
	}
	d.detached = true
	return nil
}

func validateHandshakeJSONPayload(payload []byte, field string) error {
	if len(payload) == 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", field))
	}
	if len(payload) > MaxDetachedHandshakeBytes {
		return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", MaxDetachedHandshakeBytes))
	}
	if !jsontext.Value(payload).IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", field))
	}
	return nil
}

func applyConnCtxDeadline(ctx context.Context, conn *net.UnixConn) func() {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Unix(1, 0))
	})
	return func() {
		stop()
		_ = conn.SetDeadline(time.Time{})
	}
}

func writeHandshakeJSONFrame(ctx context.Context, conn *net.UnixConn, payload []byte) error {
	if err := validateHandshakeJSONPayload(payload, "payload"); err != nil {
		return err
	}
	cleanup := applyConnCtxDeadline(ctx, conn)
	defer cleanup()

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := writeAllConn(conn, hdr[:]); err != nil {
		return mapHandshakeIOErr(ctx, err)
	}
	if err := writeAllConn(conn, payload); err != nil {
		return mapHandshakeIOErr(ctx, err)
	}
	return nil
}

func readHandshakeJSONFrame(ctx context.Context, conn *net.UnixConn) ([]byte, error) {
	cleanup := applyConnCtxDeadline(ctx, conn)
	defer cleanup()

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, mapHandshakeIOErr(ctx, err)
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "handshake_frame"))
	}
	if size > MaxDetachedHandshakeBytes {
		return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", MaxDetachedHandshakeBytes))
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, mapHandshakeIOErr(ctx, err)
	}
	if err := validateHandshakeJSONPayload(buf, "handshake_frame"); err != nil {
		return nil, err
	}
	return slices.Clone(buf), nil
}

func writeAllConn(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func mapHandshakeIOErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return domi18n.WrapSentinel(ports.ErrClosed, err)
	}
	return err
}
