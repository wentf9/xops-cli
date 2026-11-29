//go:build unix

package mux_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func dialNativeClientUnix(ctx context.Context, sockPath pathalg.LocalSourcePath) (*net.UnixConn, error) {
	cp, err := osfs.ControlSocketPathFromSource(sockPath)
	if err != nil {
		return nil, err
	}
	conn, _, err := osfs.DialUnixVerified(ctx, cp)
	if err != nil {
		return nil, err
	}
	if _, err := muxstream.ExchangeClientHello(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// TestMuxNativeInbound_FailClosedPolicyX11AndAgentHardening 验证 D3 入站（原生 OpenSSH 客户端 -> xops Master）：
//   - 默认零值 AllowNativeUncheckedSessions==false -> MUX_S_PERMISSION_DENIED；
//   - OnAuthorizeNativeSession / OnAuthorizeNativeStdioFwd allow/deny；
//   - want_x11_forwarding != 0 恒返 MUX_S_PERMISSION_DENIED；
//   - want_agent_forwarding != 0 在 Master 禁用或 DisallowForwardAgent 时返 MUX_S_PERMISSION_DENIED；
//   - 不完整/失败 RecvUnixFD 零 FD 泄漏且不杀主进程。
func TestMuxNativeInbound_FailClosedPolicyX11AndAgentHardening(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("ZeroConfigFailClosedDenied", func(t *testing.T) {
		runInboundDeniedMatrix(t, ctx, mux.Config{}, nativemux.NewSessionWire{ReqID: 1, Cmd: "id"}, true)
	})
	t.Run("X11AlwaysDeniedEvenWhenAllowed", func(t *testing.T) {
		cfg := mux.Config{
			AllowNativeUncheckedSessions: true,
			OnAuthorizeNativeSession:     func(context.Context, mux.NativeSessionRequest) error { return nil },
		}
		runInboundDeniedMatrix(t, ctx, cfg, nativemux.NewSessionWire{ReqID: 2, WantX11: true, Cmd: "xclock"}, false)
	})
	t.Run("WantAgentDeniedWhenMasterDisabled", func(t *testing.T) {
		cfg := mux.Config{
			AllowNativeUncheckedSessions: true,
			ForwardAgentPolicy:           mux.ForwardAgentPolicy{Enabled: true, DisallowForwardAgent: true},
		}
		runInboundDeniedMatrix(t, ctx, cfg, nativemux.NewSessionWire{ReqID: 3, WantAgent: true, Cmd: "ssh-add -l"}, false)
	})
	t.Run("CallbackDenyBlocksSessionAndStdio", func(t *testing.T) {
		cfg := mux.Config{
			AllowNativeUncheckedSessions: true,
			OnAuthorizeNativeSession: func(_ context.Context, req mux.NativeSessionRequest) error {
				if req.Command == "rm -rf /" {
					return ports.ErrPermissionDenied
				}
				return nil
			},
			OnAuthorizeNativeStdioFwd: func(context.Context, mux.NativeStdioFwdRequest) error {
				return ports.ErrPermissionDenied
			},
		}
		runInboundDeniedMatrix(t, ctx, cfg, nativemux.NewSessionWire{ReqID: 4, Cmd: "rm -rf /"}, true)
	})
}

func runInboundDeniedMatrix(t *testing.T, ctx context.Context, cfg mux.Config, wire nativemux.NewSessionWire, alsoCheckStdio bool) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "in-deny.sock"))
	m := mux.NewMuxSocket(cfg)
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			if err := expectNativePacketDenied(c, sockPath, nativemux.CNewSession, nativemux.EncodeNewSession(wire)); err != nil {
				return err
			}
			if alsoCheckStdio {
				hp, _ := netaddr.ParseHostPort("10.0.0.5:80")
				if err := expectNativePacketDenied(c, sockPath, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(5, hp)); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("入站原生拒绝验证失败: %v", err)
	}
}

func expectNativePacketDenied(ctx context.Context, sockPath pathalg.LocalSourcePath, msgType uint32, body []byte) error {
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := muxstream.WritePacket(conn, msgType, body); err != nil {
		return err
	}
	respType, _, err := muxstream.ReadPacket(conn)
	if err != nil {
		return err
	}
	if respType != muxstream.SPermissionDenied {
		return errors.New("期望回复 MUX_S_PERMISSION_DENIED (0x80000002)")
	}
	return nil
}

// TestMuxNativeInbound_AllowSessionStdioAndPartialFDNoLeak 验证入站原生允许路径（Exec/Subsystem/Agent/StdioFwd）
// 以及客户端仅发送 1 枚 FD 即断连时的零 FD 泄漏与 Master 持续健康。
func TestMuxNativeInbound_AllowSessionStdioAndPartialFDNoLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "in-allow.sock"))

	var authSessCalls, authStdioCalls atomic.Int32
	m := mux.NewMuxSocket(mux.Config{
		ForwardAgentPolicy: mux.ForwardAgentPolicy{Enabled: true},
		OnAuthorizeNativeSession: func(_ context.Context, req mux.NativeSessionRequest) error {
			authSessCalls.Add(1)
			if req.Command == "forbidden" {
				return ports.ErrPermissionDenied
			}
			return nil
		},
		OnAuthorizeNativeStdioFwd: func(_ context.Context, req mux.NativeStdioFwdRequest) error {
			authStdioCalls.Add(1)
			if req.Port == 0 {
				return ports.ErrPermissionDenied
			}
			return nil
		},
	})

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return exerciseInboundAllowedAndPartialFD(c, m, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("入站原生允许与防 FD 泄漏验证失败: %v", err)
	}
	if authSessCalls.Load() < 2 || authStdioCalls.Load() < 1 {
		t.Fatalf("授权回调次数异常: sess=%d stdio=%d", authSessCalls.Load(), authStdioCalls.Load())
	}
}

func exerciseInboundAllowedAndPartialFD(ctx context.Context, m *mux.MuxSocket, sockPath pathalg.LocalSourcePath) error {
	// 1. 允许的原生 NEW_SESSION（含 want_agent_forwarding=true）+ 3 FD + MUX_S_SESSION_OPENED + MUX_S_EXIT_MESSAGE。
	if err := runInboundNativeSessionOK(ctx, sockPath); err != nil {
		return err
	}
	// 2. 允许的原生 NEW_STDIO_FWD + 2 FD + MUX_S_SESSION_OPENED。
	if err := runInboundNativeStdioOK(ctx, sockPath); err != nil {
		return err
	}
	// 3. 部分 FD 发送后立刻断连（仅发 1 枚 FD 而非 3 枚）：校验零 FD 泄漏且 Master 保持存活。
	fdBefore := countOpenFDs()
	for range 4 {
		if err := sendPartialNativeSessionFD(ctx, sockPath); err != nil {
			return err
		}
	}
	resp, err := m.Probe(ctx, sockPath)
	if err != nil || !resp.Alive() {
		return errors.Join(errors.New("部分 FD 异常后 Master 必须持续存活"), err)
	}
	if fdBefore > 0 {
		fdAfter := countOpenFDs()
		// 容忍运行期瞬时探测波动，确保 4 次部分 FD 发送未累积泄漏（每次若泄漏 1 FD 至少 +4）。
		if fdAfter-fdBefore >= 4 {
			return errors.New("检测到 RecvUnixFD 部分失败路径存在文件描述符泄漏")
		}
	}
	return nil
}

func runInboundNativeSessionOK(ctx context.Context, sockPath pathalg.LocalSourcePath) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return err
	}
	defer func() {
		_ = inW.Close()
		_ = outR.Close()
		_ = errR.Close()
	}()
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	wire := nativemux.NewSessionWire{ReqID: 11, WantAgent: true, EscapeChar: nativemux.EscapeCharNone, Cmd: "echo hi"}
	if err := muxstream.WritePacket(conn, nativemux.CNewSession, nativemux.EncodeNewSession(wire)); err != nil {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
		return err
	}
	sendErr := nativemux.SendFDs(conn, inR, outW, errW)
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if sendErr != nil {
		return sendErr
	}
	rType, _, err := muxstream.ReadPacket(conn)
	if err != nil || rType != nativemux.SSessionOpened {
		return errors.Join(errors.New("入站原生会话期望 MUX_S_SESSION_OPENED"), err)
	}
	_ = inW.Close()
	_, _ = io.ReadAll(outR)
	_, _ = io.ReadAll(errR)
	eType, eBody, err := muxstream.ReadPacket(conn)
	if err != nil || eType != nativemux.SExitMessage {
		return errors.Join(errors.New("入站原生会话期望 MUX_S_EXIT_MESSAGE"), err)
	}
	rd := muxstream.NewReader(eBody)
	_, e1 := rd.ReadUint32()
	code, e2 := rd.ReadUint32()
	if err := muxstream.FirstErr(e1, e2); err != nil || code != 0 {
		return errors.New("入站原生会话退出码应为 0")
	}
	return nil
}

func runInboundNativeStdioOK(ctx context.Context, sockPath pathalg.LocalSourcePath) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return err
	}
	defer func() {
		_ = inW.Close()
		_ = outR.Close()
	}()
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	hp, _ := netaddr.ParseHostPort("10.0.0.5:8080")
	if err := muxstream.WritePacket(conn, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(12, hp)); err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return err
	}
	sendErr := nativemux.SendFDs(conn, inR, outW)
	_ = inR.Close()
	_ = outW.Close()
	if sendErr != nil {
		return sendErr
	}
	rType, _, err := muxstream.ReadPacket(conn)
	if err != nil || rType != nativemux.SSessionOpened {
		return errors.Join(errors.New("入站原生 stdio 转发期望 MUX_S_SESSION_OPENED"), err)
	}
	_, _ = inW.Write([]byte("ping"))
	_ = inW.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, outR)
	return nil
}

func sendPartialNativeSessionFD(ctx context.Context, sockPath pathalg.LocalSourcePath) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = w.Close() }()
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		_ = r.Close()
		return err
	}
	wire := nativemux.NewSessionWire{ReqID: 99, EscapeChar: nativemux.EscapeCharNone, Cmd: "partial"}
	_ = muxstream.WritePacket(conn, nativemux.CNewSession, nativemux.EncodeNewSession(wire))
	_ = osfs.SendUnixFD(conn, r)
	_ = r.Close()
	// 故意只发 1 枚 FD 后立即关闭连接，验证服务端零泄漏回收该 FD。
	_ = conn.Close()
	return nil
}

func countOpenFDs() int {
	if runtime.GOOS != "linux" {
		return -1
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}
