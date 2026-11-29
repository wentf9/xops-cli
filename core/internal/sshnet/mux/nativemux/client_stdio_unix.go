//go:build unix

package nativemux

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	"github.com/wentf9/xops-cli/core/ports"
)

type pipeAddr string

func (a pipeAddr) Network() string { return "unix-mux" }
func (a pipeAddr) String() string  { return string(a) }

// stdioConn 将经 SCM_RIGHTS 传递至原生 OpenSSH Master 的管道对封装为支持 CloseWrite 的 net.Conn。
type stdioConn struct {
	ctrl       *net.UnixConn
	inW, outR  *os.File
	remoteAddr pipeAddr
	closeExtra func()
	cwOnce     sync.Once
	closeOnce  sync.Once
	closeErr   error
}

func (n *stdioConn) Read(p []byte) (int, error)         { return n.outR.Read(p) }
func (n *stdioConn) Write(p []byte) (int, error)        { return n.inW.Write(p) }
func (n *stdioConn) LocalAddr() net.Addr                { return pipeAddr("local") }
func (n *stdioConn) RemoteAddr() net.Addr               { return n.remoteAddr }
func (n *stdioConn) SetReadDeadline(t time.Time) error  { return n.outR.SetReadDeadline(t) }
func (n *stdioConn) SetWriteDeadline(t time.Time) error { return n.inW.SetWriteDeadline(t) }
func (n *stdioConn) SetDeadline(t time.Time) error {
	return muxstream.FirstErr(n.outR.SetReadDeadline(t), n.inW.SetWriteDeadline(t))
}
func (n *stdioConn) CloseWrite() error {
	var err error
	n.cwOnce.Do(func() { err = n.inW.Close() })
	return err
}
func (n *stdioConn) Close() error {
	n.closeOnce.Do(func() {
		n.closeErr = muxstream.FirstErr(n.CloseWrite(), n.outR.Close(), n.ctrl.Close())
		if n.closeExtra != nil {
			n.closeExtra()
		}
	})
	return n.closeErr
}

func openSessionPipeTriplet() (inR, inW, outR, outW, errR, errW *os.File, err error) {
	if inR, inW, err = os.Pipe(); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if outR, outW, err = os.Pipe(); err != nil {
		closeFiles(inR, inW)
		return nil, nil, nil, nil, nil, nil, err
	}
	if errR, errW, err = os.Pipe(); err != nil {
		closeFiles(inR, inW, outR, outW)
		return nil, nil, nil, nil, nil, nil, err
	}
	return inR, inW, outR, outW, errR, errW, nil
}

// OpenStdioForward 经原生 OpenSSH PROTOCOL.mux v4 MUX_C_NEW_STDIO_FWD + 2 枚独立 SCM_RIGHTS 管道 FD 打开 -W 双向流。
func OpenStdioForward(ctx context.Context, deps ClientDeps, target netaddr.HostPort) (net.Conn, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		closeFiles(inR, inW)
		return nil, err
	}
	conn, err := deps.DialUnix(ctx)
	if err != nil {
		closeFiles(inR, inW, outR, outW)
		return nil, err
	}
	err = chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		if _, hErr := muxstream.ExchangeClientHello(conn); hErr != nil {
			return domi18n.WrapSentinel(ports.ErrMuxUnavailable, hErr)
		}
		if wErr := muxstream.WritePacket(conn, CNewStdioFwd, EncodeStdioFwd(1, target)); wErr != nil {
			return wErr
		}
		if fErr := SendFDs(conn, inR, outW); fErr != nil {
			return fErr
		}
		applyNativeReadDeadline(ctx, conn)
		_, rErr := readSessionOpened(conn, 1)
		return rErr
	})
	closeFiles(inR, outW)
	if err != nil {
		closeFiles(inW, outR)
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &stdioConn{ctrl: conn, inW: inW, outR: outR, remoteAddr: pipeAddr(target.String())}, nil
}

// OpenRemoteFS 经原生 OpenSSH MUX_C_NEW_SESSION(subsystem=true, cmd="sftp") + 3 枚管道 FD 打开 SFTP v3 客户端。
func OpenRemoteFS(ctx context.Context, deps ClientDeps) (ports.RemoteFSPort, error) {
	inR, inW, outR, outW, errR, errW, err := openSessionPipeTriplet()
	if err != nil {
		return nil, err
	}
	conn, err := deps.DialUnix(ctx)
	if err != nil {
		closeFiles(inR, inW, outR, outW, errR, errW)
		return nil, err
	}
	err = chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		if _, hErr := muxstream.ExchangeClientHello(conn); hErr != nil {
			return domi18n.WrapSentinel(ports.ErrMuxUnavailable, hErr)
		}
		wire := NewSessionWire{ReqID: 1, Subsystem: true, EscapeChar: EscapeCharNone, Cmd: "sftp"}
		if wErr := muxstream.WritePacket(conn, CNewSession, EncodeNewSession(wire)); wErr != nil {
			return wErr
		}
		if fErr := SendFDs(conn, inR, outW, errW); fErr != nil {
			return fErr
		}
		applyNativeReadDeadline(ctx, conn)
		_, rErr := readSessionOpened(conn, 1)
		return rErr
	})
	closeFiles(inR, outW, errW)
	if err != nil {
		closeFiles(inW, outR, errR)
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	errDone := make(chan struct{})
	if gErr := deps.LifeNursery.Go(func(context.Context) error {
		defer close(errDone)
		_, _ = io.Copy(io.Discard, errR)
		return nil
	}); gErr != nil {
		closeFiles(inW, outR, errR)
		_ = conn.Close()
		return nil, ports.ErrClosed
	}
	stream := &stdioConn{
		ctrl: conn, inW: inW, outR: outR, remoteAddr: pipeAddr("sftp"),
		closeExtra: func() { _ = errR.Close(); <-errDone },
	}
	rfs, err := sftp.OpenStream(ctx, stream, sftp.Config{})
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	return rfs, nil
}
