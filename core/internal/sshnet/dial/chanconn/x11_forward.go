package chanconn

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxConcurrentX11Chans = 64
	defaultX11SetupTime   = 10 * time.Second
)

type X11Activation struct {
	AuthProtocol  string
	FakeCookieHex string
	ScreenNumber  uint32
	Revoke        func()
}

type X11ForwardRouterConfig struct {
	LifeNursery  *conc.Nursery
	X11          ports.X11ForwardPort
	Clock        ports.Clock
	Entropy      ports.Entropy
	Disallow     bool
	AllowTrusted bool
	SetupTimeout time.Duration
	OnDiag       func(ctx context.Context, level uint8, msg string)
}

type x11ActiveSession struct {
	id         uint64
	fakeCookie [X11CookieBytes]byte
	binding    ports.X11SessionBinding
	trusted    bool
	expiresAt  time.Time
	refs       int
	revoked    bool
}

// X11ForwardRouter 路由入站 "x11" 通道并执行伪 Cookie 常数时间校验与真实 Cookie 替换注入；
// 须常驻排空 HandleChannelOpen("x11")，且诊断在锁外发射。
//
//xops:opaque
//xops:failclosed
type X11ForwardRouter struct {
	lifeNursery  *conc.Nursery
	x11          ports.X11ForwardPort
	clock        ports.Clock
	entropy      ports.Entropy
	disallow     bool
	allowTrusted bool
	setupTimeout time.Duration
	onDiag       func(ctx context.Context, level uint8, msg string)

	mu             sync.Mutex
	nextID         uint64
	activeSessions map[uint64]*x11ActiveSession
	closed         bool
	activeChans    atomic.Int32
	valid          bool
}

func NewX11ForwardRouter(cfg X11ForwardRouterConfig) *X11ForwardRouter {
	setupTO := cfg.SetupTimeout
	if setupTO <= 0 {
		setupTO = defaultX11SetupTime
	}
	return &X11ForwardRouter{
		lifeNursery:    cfg.LifeNursery,
		x11:            cfg.X11,
		clock:          cfg.Clock,
		entropy:        cfg.Entropy,
		disallow:       cfg.Disallow,
		allowTrusted:   cfg.AllowTrusted,
		setupTimeout:   setupTO,
		onDiag:         cfg.OnDiag,
		activeSessions: make(map[uint64]*x11ActiveSession),
		valid:          true,
	}
}

func (r *X11ForwardRouter) now() time.Time {
	if r != nil && r.clock != nil {
		return r.clock.Now()
	}
	return time.Now()
}

func (r *X11ForwardRouter) entropyReader() io.Reader {
	if r != nil && r.entropy != nil {
		return r.entropy
	}
	return rand.Reader
}

func (r *X11ForwardRouter) emitDiag(ctx context.Context, level uint8, msg string) {
	if r != nil && r.onDiag != nil && msg != "" {
		r.onDiag(ctx, level, msg)
	}
}

func (r *X11ForwardRouter) StartDrain(incoming <-chan ssh.NewChannel) error {
	if r == nil || !r.valid || r.lifeNursery == nil || incoming == nil {
		return nil
	}
	return r.lifeNursery.Go(func(nCtx context.Context) error {
		for newCh := range incoming {
			r.handleIncomingChannel(nCtx, newCh)
		}
		return nil
	})
}

func (r *X11ForwardRouter) Close() error {
	if r == nil || !r.valid {
		return nil
	}
	var toClose []ports.X11SessionBinding
	r.mu.Lock()
	r.closed = true
	for id, sess := range r.activeSessions {
		delete(r.activeSessions, id)
		clear(sess.fakeCookie[:])
		sess.revoked = true
		if sess.refs == 0 && sess.binding != nil {
			toClose = append(toClose, sess.binding)
			sess.binding = nil
		}
	}
	r.mu.Unlock()
	for _, b := range toClose {
		_ = b.Close()
	}
	return nil
}

func (r *X11ForwardRouter) ActivateSession(ctx context.Context, spec ports.X11ForwardSpec) (X11Activation, bool, error) {
	if ctx == nil {
		return X11Activation{}, false, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return X11Activation{}, false, err
	}
	if !spec.IsValid() {
		return X11Activation{}, false, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_x11"))
	}
	if r == nil || !r.valid {
		return X11Activation{}, false, ports.ErrClosed
	}
	if r.disallow {
		r.emitDiag(ctx, 1, "rejected X11 forwarding activation: disallowed by transport policy")
		return X11Activation{}, false, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyUCSessForwardX11Disallowed)
	}
	if spec.Trusted() && !r.allowTrusted {
		r.emitDiag(ctx, 1, "rejected trusted X11 forwarding activation: transport policy restricts to untrusted")
		return X11Activation{}, false, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyMuxForwardX11Mismatch)
	}
	if r.x11 == nil {
		r.emitDiag(ctx, 1, "cannot activate X11 forwarding: local X11ForwardPort unavailable")
		return X11Activation{}, false, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "X11ForwardPort"))
	}

	binding, err := r.x11.PrepareX11(ctx, spec)
	if err != nil {
		return X11Activation{}, false, err
	}
	if binding == nil {
		return X11Activation{}, false, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "X11SessionBinding"))
	}

	var fakeCookie [X11CookieBytes]byte
	if _, err := io.ReadFull(r.entropyReader(), fakeCookie[:]); err != nil {
		clear(fakeCookie[:])
		_ = binding.Close()
		return X11Activation{}, false, domi18n.WrapSentinel(ports.ErrEntropyShortRead, err)
	}
	if fakeCookie == ([X11CookieBytes]byte{}) {
		_ = binding.Close()
		return X11Activation{}, false, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonZeroEntropy)
	}
	fakeHex := hex.EncodeToString(fakeCookie[:])

	var expiresAt time.Time
	if !spec.Trusted() && !spec.Timeout().IsZero() {
		expiresAt = r.now().Add(spec.Timeout().Std())
	}

	id, regErr := r.registerSession(ctx, fakeCookie, binding, spec.Trusted(), expiresAt)
	clear(fakeCookie[:])
	if regErr != nil {
		_ = binding.Close()
		return X11Activation{}, false, regErr
	}

	var once sync.Once
	revoke := func() {
		once.Do(func() {
			r.revokeSession(id)
		})
	}
	return X11Activation{
		AuthProtocol:  X11AuthProtoMIT,
		FakeCookieHex: fakeHex,
		ScreenNumber:  binding.ScreenNumber(),
		Revoke:        revoke,
	}, true, nil
}

func (r *X11ForwardRouter) registerSession(
	ctx context.Context,
	fakeCookie [X11CookieBytes]byte,
	binding ports.X11SessionBinding,
	trusted bool,
	expiresAt time.Time,
) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cErr := ctx.Err(); cErr != nil {
		return 0, cErr
	}
	if r.closed {
		return 0, ports.ErrClosed
	}
	r.nextID++
	id := r.nextID
	r.activeSessions[id] = &x11ActiveSession{
		id:         id,
		fakeCookie: fakeCookie,
		binding:    binding,
		trusted:    trusted,
		expiresAt:  expiresAt,
	}
	return id, nil
}

func (r *X11ForwardRouter) revokeSession(id uint64) {
	var toClose ports.X11SessionBinding
	r.mu.Lock()
	if sess, ok := r.activeSessions[id]; ok {
		delete(r.activeSessions, id)
		clear(sess.fakeCookie[:])
		sess.revoked = true
		if sess.refs == 0 && sess.binding != nil {
			toClose = sess.binding
			sess.binding = nil
		}
	}
	r.mu.Unlock()
	if toClose != nil {
		_ = toClose.Close()
	}
}

func (r *X11ForwardRouter) releaseSession(sess *x11ActiveSession) {
	if sess == nil {
		return
	}
	var toClose ports.X11SessionBinding
	r.mu.Lock()
	if sess.refs > 0 {
		sess.refs--
	}
	if sess.refs == 0 && sess.revoked && sess.binding != nil {
		toClose = sess.binding
		sess.binding = nil
	}
	r.mu.Unlock()
	if toClose != nil {
		_ = toClose.Close()
	}
}

func (r *X11ForwardRouter) authorizeIncomingChannel() (reason string, allowed bool) {
	if r == nil || !r.valid || r.disallow {
		return "X11 forwarding disallowed", false
	}
	if r.x11 == nil {
		return "local X11 display unavailable", false
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return "X11 forwarding closed", false
	}
	if len(r.activeSessions) == 0 {
		return "no active authorized X11 session", false
	}
	hasExpired := false
	for _, sess := range r.activeSessions {
		if sess.revoked {
			continue
		}
		if !sess.expiresAt.IsZero() && !now.Before(sess.expiresAt) {
			hasExpired = true
			continue
		}
		return "", true
	}
	if hasExpired {
		return "X11 forwarding authentication timeout expired", false
	}
	return "no active authorized X11 session", false
}

func (r *X11ForwardRouter) matchAndAcquireSession(authName string, authData []byte) (*x11ActiveSession, string) {
	if authName != X11AuthProtoMIT || len(authData) != X11CookieBytes {
		return nil, "X11 authentication failed"
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, "X11 forwarding closed"
	}
	var (
		matched    *x11ActiveSession
		expiredHit bool
	)
	for _, sess := range r.activeSessions {
		if sess.revoked {
			continue
		}
		eq := subtle.ConstantTimeCompare(sess.fakeCookie[:], authData) == 1
		if !eq {
			continue
		}
		if !sess.expiresAt.IsZero() && !now.Before(sess.expiresAt) {
			expiredHit = true
			continue
		}
		matched = sess
	}
	if matched != nil {
		matched.refs++
		return matched, ""
	}
	if expiredHit {
		return nil, "X11 forwarding authentication timeout expired"
	}
	return nil, "X11 authentication failed"
}

func (r *X11ForwardRouter) handleIncomingChannel(nCtx context.Context, newCh ssh.NewChannel) {
	originLabel := formatX11OriginLabel(newCh.ExtraData())
	reason, allowed := r.authorizeIncomingChannel()
	if !allowed {
		r.emitDiag(nCtx, 1, fmt.Sprintf("rejected incoming %s channel (%s): %s", X11ChannelType, originLabel, reason))
		_ = newCh.Reject(ssh.Prohibited, reason)
		return
	}
	if r.activeChans.Add(1) > maxConcurrentX11Chans {
		r.activeChans.Add(-1)
		r.emitDiag(nCtx, 1, fmt.Sprintf("rejected incoming %s channel (%s): concurrency cap %d reached", X11ChannelType, originLabel, maxConcurrentX11Chans))
		_ = newCh.Reject(ssh.Prohibited, "X11 forwarding concurrency limit reached")
		return
	}
	if err := r.lifeNursery.Go(func(cCtx context.Context) error {
		defer r.activeChans.Add(-1)
		r.serveX11Channel(cCtx, newCh, originLabel)
		return nil
	}); err != nil {
		r.activeChans.Add(-1)
		_ = newCh.Reject(ssh.Prohibited, "connection closed")
	}
}

func formatX11OriginLabel(extra []byte) string {
	addr, port, err := ParseX11ChannelExtraData(extra)
	if err != nil || addr == "" {
		return "unknown"
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

func (r *X11ForwardRouter) serveX11Channel(ctx context.Context, newCh ssh.NewChannel, originLabel string) {
	ch, reqs, err := newCh.Accept()
	if err != nil {
		return
	}
	if reqs != nil {
		if gErr := r.lifeNursery.Go(func(context.Context) error {
			ssh.DiscardRequests(reqs)
			return nil
		}); gErr != nil {
			_ = ch.Close()
			return
		}
	}
	defer func() { _ = ch.Close() }()

	pd, setupCtx, releasePD := NewPausableDeadline(ctx, r.setupTimeout, r.clock)
	defer releasePD()

	var pkt X11SetupPacket
	readErr := pd.RunWithWatchdog(setupCtx, func() { _ = ch.Close() }, func() error {
		var rErr error
		pkt, rErr = ReadX11ConnectionSetup(ch)
		return rErr
	})
	defer clear(pkt.AuthData)
	if readErr != nil || setupCtx.Err() != nil {
		if ctx.Err() == nil {
			r.emitDiag(ctx, 2, fmt.Sprintf("closing incoming x11 channel (%s): setup handshake read failed or timed out", originLabel))
		}
		return
	}

	sess, rejectReason := r.matchAndAcquireSession(pkt.AuthName, pkt.AuthData)
	if sess == nil {
		r.emitDiag(ctx, 1, fmt.Sprintf("rejected incoming x11 channel (%s): %s", originLabel, rejectReason))
		reply := BuildX11SetupFailedReply(pkt.ByteOrder, pkt.Major, pkt.Minor, rejectReason)
		_ = pd.RunWithWatchdog(setupCtx, func() { _ = ch.Close() }, func() error {
			return writeAllBytes(ch, reply)
		})
		return
	}

	localConn, err := r.dialAndWriteX11Setup(setupCtx, pd, sess, pkt)
	r.releaseSession(sess)
	if err != nil {
		if ctx.Err() == nil {
			r.emitDiag(ctx, 2, fmt.Sprintf("failed local X11 display setup (%s)", originLabel))
			reply := BuildX11SetupFailedReply(pkt.ByteOrder, pkt.Major, pkt.Minor, "X11 local display connection failed")
			_ = pd.RunWithWatchdog(setupCtx, func() { _ = ch.Close() }, func() error {
				return writeAllBytes(ch, reply)
			})
		}
		return
	}
	releasePD()

	r.emitDiag(ctx, 2, fmt.Sprintf("accepted and bridging x11 channel (%s)", originLabel))
	defer func() { _ = localConn.Close() }()
	_ = RunWithAbortWatchdog(ctx, func() {
		_ = ch.Close()
		_ = localConn.Close()
	}, func() error {
		return bridgeX11Channel(ctx, ch, localConn)
	})
}

type x11DialAbortTracker struct {
	mu      sync.Mutex
	conn    net.Conn
	aborted bool
}

func (t *x11DialAbortTracker) abort() {
	t.mu.Lock()
	t.aborted = true
	c := t.conn
	t.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (t *x11DialAbortTracker) track(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.aborted {
		return false
	}
	t.conn = c
	return true
}

func (r *X11ForwardRouter) dialAndWriteX11Setup(
	setupCtx context.Context,
	pd *PausableDeadline,
	sess *x11ActiveSession,
	pkt X11SetupPacket,
) (net.Conn, error) {
	var (
		tracker    x11DialAbortTracker
		dialedConn net.Conn
	)
	err := pd.RunWithWatchdog(setupCtx, tracker.abort, func() error {
		conn, wErr := dialAndWriteX11SetupOnce(setupCtx, sess.binding, &tracker, pkt)
		if wErr != nil {
			return wErr
		}
		dialedConn = conn
		return nil
	})
	if err != nil {
		closeConnIfNonNil(dialedConn)
		return nil, err
	}
	if setupCtx.Err() != nil {
		closeConnIfNonNil(dialedConn)
		return nil, context.Cause(setupCtx)
	}
	return dialedConn, nil
}

func dialAndWriteX11SetupOnce(
	setupCtx context.Context,
	binding ports.X11SessionBinding,
	tracker *x11DialAbortTracker,
	pkt X11SetupPacket,
) (net.Conn, error) {
	localConn, err := binding.DialDisplay(setupCtx)
	if err != nil {
		return nil, err
	}
	if !tracker.track(localConn) {
		_ = localConn.Close()
		return nil, context.DeadlineExceeded
	}
	if !binding.HasRealAuth() {
		if wErr := writeEmptyX11Setup(localConn, pkt); wErr != nil {
			_ = localConn.Close()
			return nil, wErr
		}
		return localConn, nil
	}
	realProto := binding.AuthProtocol()
	wErr := binding.WithRealAuthData(func(box *secret.SecretBox) error {
		return box.Use(func(realCookie []byte) error {
			prefix, totalLen := BuildX11ConnectionSetupPrefix(pkt, realProto, len(realCookie))
			if len(prefix) == 0 || totalLen < len(prefix)+len(realCookie) {
				return ports.ErrCorruptData
			}
			buf := make([]byte, totalLen)
			defer clear(buf)
			copy(buf, prefix)
			copy(buf[len(prefix):], realCookie)
			for off := 0; off < len(buf); {
				n, writeErr := localConn.Write(buf[off:])
				off += n
				if writeErr != nil {
					return writeErr
				}
				if n == 0 {
					return io.ErrShortWrite
				}
			}
			return nil
		})
	})
	if wErr != nil {
		_ = localConn.Close()
		return nil, wErr
	}
	return localConn, nil
}

func writeEmptyX11Setup(w io.Writer, pkt X11SetupPacket) error {
	prefix, totalLen := BuildX11ConnectionSetupPrefix(pkt, "", 0)
	if len(prefix) == 0 || totalLen != len(prefix) {
		return ports.ErrCorruptData
	}
	return writeAllBytes(w, prefix)
}

func closeConnIfNonNil(c net.Conn) {
	if c != nil {
		_ = c.Close()
	}
}

func writeAllBytes(w io.Writer, data []byte) error {
	for off := 0; off < len(data); {
		n, err := w.Write(data[off:])
		off += n
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func bridgeX11Channel(ctx context.Context, ch ssh.Channel, localConn net.Conn) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, _ = io.Copy(localConn, ch)
			closeHalfWrite(localConn)
			return nil
		}); err != nil {
			return err
		}
		_, _ = io.Copy(ch, localConn)
		_ = ch.CloseWrite()
		return nil
	})
}
