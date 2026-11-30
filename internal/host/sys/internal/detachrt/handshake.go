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

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	// maxDetachedHandshakeFrameBytes 限制一次性握手套接字单帧 JSON 载荷/回执字节上限（256 KiB）。
	maxDetachedHandshakeFrameBytes = 256 * 1024
	defaultDetachedHandshakeFlag   = "--detached-handshake"
)

// HandshakeConn 封装子进程经 core/osfs.DialUnixVerified 回连父进程后的一对一受验 AF_UNIX 握手通道；
// 零值恒无效并严格失败关闭。
//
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

// ConnectHandshake 校验一次性握手套接字路径并经 core/osfs.DialUnixVerified（强制同 UID/同 SID 内核核验）回连父进程。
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

// PeerCred 返回经内核查询并核验通过的父进程对端凭据快照；零值返回无效 PeerCred。
func (c *HandshakeConn) PeerCred() osfs.PeerCred {
	if c == nil || !c.valid {
		return zeroVal[osfs.PeerCred]()
	}
	return c.peerCred
}

// ReadPayload 读取父进程经握手套接字发送的非机密 JSON 启动规格载荷（受 ctx 取消与 256 KiB 上限约束）。
func (c *HandshakeConn) ReadPayload(ctx context.Context) ([]byte, error) {
	if err := c.checkReady(ctx); err != nil {
		return nil, err
	}
	return readHandshakeJSONFrame(ctx, c.conn)
}

// WriteReceipt 向父进程回传单帧 JSON 就绪或失败回执（受 ctx 取消与 256 KiB 上限约束）。
func (c *HandshakeConn) WriteReceipt(ctx context.Context, receipt []byte) error {
	if err := c.checkReady(ctx); err != nil {
		return err
	}
	return writeHandshakeJSONFrame(ctx, c.conn, receipt)
}

// Close 幂等关闭底层受验握手连接。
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

// DetachController 封装跨进程后台守护子进程侧的两阶段脱离控制原语（ADR-019 D1）；
// 所有平台句柄（含 Windows FreeConsole LazyProc）均保存在实例字段中，零包级可变 var，零值恒无效。
//
//xops:opaque
//xops:failclosed
type DetachController struct {
	mu       sync.Mutex
	detached bool
	platform detachPlatformState
	valid    bool
}

// NewDetachController 构造可用的子进程脱离控制器。
func NewDetachController() *DetachController {
	return &DetachController{
		platform: initDetachPlatformState(),
		valid:    true,
	}
}

// DetachSelf 执行一次性子进程终态脱离（将 stdio 重定向至 core/osfs.OpenNullDevice 并在 Unix 调用 Setsid / Windows 调用 FreeConsole）。
func DetachSelf() error {
	return NewDetachController().CompleteDetach()
}

// PrepareInteractiveDetach 在交互脱离模式子进程启动认证前调用：
// Unix 忽略 SIGHUP 防止控制终端关闭误杀守护进程；Windows 保持当前控制台供交互认证并在 CompleteDetach 中释放。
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

// CompleteDetach 幂等执行子进程终态脱离：将 stdin/stdout/stderr 重定向至 core/osfs.OpenNullDevice()，
// Unix 创建新会话脱离控制终端（unix.Setsid），Windows 经结构体字段 LazyProc 调用 FreeConsole。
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
	if len(payload) > maxDetachedHandshakeFrameBytes {
		return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", maxDetachedHandshakeFrameBytes))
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
	if size > maxDetachedHandshakeFrameBytes {
		return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", maxDetachedHandshakeFrameBytes))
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
