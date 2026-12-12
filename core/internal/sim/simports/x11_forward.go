package simports

import (
	"context"
	"encoding/binary"
	"net"
	"slices"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultSimX11AuthProto = "MIT-MAGIC-COOKIE-1"
	defaultSimX11Seed      = uint64(0x78313173696d7365) // "x11simse"
)

func defaultSimX11Cookie() []byte {
	return []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	}
}

type simX11DialHandler func(ctx context.Context, spec ports.X11ForwardSpec) (net.Conn, error)

//xops:opaque
//xops:failclosed
type X11Forward struct {
	simBase
	entropy        ports.Entropy
	fallbackRand   *simX11SplitMix
	available      bool
	screenNumber   uint32
	authProto      string
	hasRealAuth    bool
	realCookie     []byte
	prepareErr     error
	untrustedErr   error
	dialErr        error
	dialHandler    simX11DialHandler
	prepareCalls   []ports.X11ForwardSpec
	dialCount      int
	activeBindings int
}

var _ ports.X11ForwardPort = (*X11Forward)(nil)

func NewX11Forward(entropy ports.Entropy) *X11Forward {
	return &X11Forward{
		simBase:      newSimBase(),
		entropy:      entropy,
		fallbackRand: &simX11SplitMix{state: defaultSimX11Seed},
		available:    true,
		authProto:    defaultSimX11AuthProto,
		hasRealAuth:  true,
		realCookie:   defaultSimX11Cookie(),
	}
}

func (x *X11Forward) SetAvailable(en bool) { x.withLock(func() { x.available = en }) }

func (x *X11Forward) SetScreenNumber(n uint32) { x.withLock(func() { x.screenNumber = n }) }

func (x *X11Forward) SetAuthProtocol(proto string) { x.withLock(func() { x.authProto = proto }) }

func (x *X11Forward) SetRealCookie(cookie []byte) {
	x.withLock(func() {
		clear(x.realCookie)
		if len(cookie) == 0 {
			x.hasRealAuth = false
			x.realCookie = nil
			return
		}
		x.hasRealAuth = true
		x.realCookie = slices.Clone(cookie)
	})
}

func (x *X11Forward) SetPrepareError(err error) { x.withLock(func() { x.prepareErr = err }) }

func (x *X11Forward) SetUntrustedError(err error) { x.withLock(func() { x.untrustedErr = err }) }

func (x *X11Forward) SetDialError(err error) { x.withLock(func() { x.dialErr = err }) }

func (x *X11Forward) SetDialHandler(fn func(ctx context.Context, spec ports.X11ForwardSpec) (net.Conn, error)) {
	x.withLock(func() { x.dialHandler = fn })
}

func (x *X11Forward) PrepareCalls() []ports.X11ForwardSpec {
	return withLockRet(&x.simBase, nil, func() []ports.X11ForwardSpec {
		return slices.Clone(x.prepareCalls)
	})
}

func (x *X11Forward) DialCount() int {
	return withLockRet(&x.simBase, 0, func() int { return x.dialCount })
}

func (x *X11Forward) ActiveBindings() int {
	return withLockRet(&x.simBase, 0, func() int { return x.activeBindings })
}

func (x *X11Forward) PrepareX11(ctx context.Context, spec ports.X11ForwardSpec) (ports.X11SessionBinding, error) {
	if err := x.check(ctx, "x11.prepare", spec.IsValid()); err != nil {
		return nil, err
	}
	var (
		screen    uint32
		authProto string
		hasAuth   bool
		cookie    []byte
		rng       ports.Entropy
		err       error
	)
	x.withLock(func() {
		x.prepareCalls = append(x.prepareCalls, spec)
		if !x.available {
			err = ports.ErrUnsupported
			return
		}
		if x.prepareErr != nil {
			err = x.prepareErr
			return
		}
		if !spec.Trusted() && x.untrustedErr != nil {
			err = x.untrustedErr
			return
		}
		screen = x.screenNumber
		authProto = x.authProto
		hasAuth = x.hasRealAuth && len(x.realCookie) > 0
		if hasAuth {
			cookie = slices.Clone(x.realCookie)
		}
		rng = x.entropy
		if rng == nil {
			rng = x.fallbackRand
		}
	})
	if err != nil {
		return nil, err
	}
	var authBox *secret.EphemeralBox
	if hasAuth {
		if sealErr := secret.WithBytes(cookie, func(box *secret.SecretBox) error {
			sealed, sErr := secret.SealEphemeral(rng, box)
			if sErr != nil {
				return sErr
			}
			authBox = sealed
			return nil
		}); sealErr != nil {
			return nil, sealErr
		}
	}
	x.withLock(func() { x.activeBindings++ })
	return &simX11Binding{
		owner:        x,
		spec:         spec,
		screenNumber: screen,
		authProto:    authProto,
		authBox:      authBox,
	}, nil
}

func (x *X11Forward) dialDisplay(ctx context.Context, spec ports.X11ForwardSpec) (net.Conn, error) {
	if err := x.check(ctx, "x11.dial", spec.IsValid()); err != nil {
		return nil, err
	}
	var (
		dialErr error
		handler simX11DialHandler
	)
	x.withLock(func() {
		x.dialCount++
		dialErr = x.dialErr
		handler = x.dialHandler
	})
	if dialErr != nil {
		return nil, dialErr
	}
	if handler != nil {
		return handler(ctx, spec)
	}
	return memtree.NewEchoConn("sim-x11-display"), nil
}

func (x *X11Forward) releaseBinding() {
	x.withLock(func() {
		if x.activeBindings > 0 {
			x.activeBindings--
		}
	})
}

type simX11Binding struct {
	mu           sync.RWMutex
	owner        *X11Forward
	spec         ports.X11ForwardSpec
	screenNumber uint32
	authProto    string
	authBox      *secret.EphemeralBox
	closed       bool
}

func (b *simX11Binding) ScreenNumber() uint32 {
	if b == nil {
		return 0
	}
	return b.screenNumber
}

func (b *simX11Binding) AuthProtocol() string {
	if b == nil {
		return ""
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed || b.authBox == nil {
		return ""
	}
	return b.authProto
}

func (b *simX11Binding) HasRealAuth() bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return !b.closed && b.authBox != nil && b.authBox.IsValid()
}

//xops:syncclosure
//xops:borrowed
func (b *simX11Binding) WithRealAuthData(fn func(box *secret.SecretBox) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if b == nil {
		return ports.ErrClosed
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return ports.ErrClosed
	}
	if b.authBox == nil {
		return secret.ErrSecretInvalid
	}
	return b.authBox.Open(func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func (b *simX11Binding) DialDisplay(ctx context.Context) (net.Conn, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b == nil || b.owner == nil {
		return nil, ports.ErrClosed
	}
	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return nil, ports.ErrClosed
	}
	return b.owner.dialDisplay(ctx, b.spec)
}

func (b *simX11Binding) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	if b.authBox != nil {
		b.authBox.Wipe()
		b.authBox = nil
	}
	owner := b.owner
	b.mu.Unlock()
	if owner != nil {
		owner.releaseBinding()
	}
	return nil
}

type simX11SplitMix struct {
	mu    sync.Mutex
	state uint64
}

func (r *simX11SplitMix) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var buf [8]byte
	for off := 0; off < len(p); off += 8 {
		r.state += 0x9e3779b97f4a7c15
		z := r.state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		binary.LittleEndian.PutUint64(buf[:], z)
		copy(p[off:], buf[:])
	}
	return len(p), nil
}
