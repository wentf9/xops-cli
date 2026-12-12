package x11

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

var (
	_ ports.X11ForwardPort    = (*SystemX11Forward)(nil)
	_ ports.X11SessionBinding = (*systemX11Binding)(nil)
)

// SystemX11Forward implements ports.X11ForwardPort for local X11 forwarding.
//
//xops:opaque
//xops:failclosed
type SystemX11Forward struct {
	env      ports.EnvPort
	process  ports.ProcessPort
	readFS   ports.OperatorReadFS
	scopedFS ports.ScopedRootFS
	stateDir algebraic.Option[pathalg.LocalDir]
	entropy  ports.Entropy
	lookPath func(string) (string, error)
	valid    bool
}

// NewSystemX11Forward constructs a fail-closed SystemX11Forward adapter.
func NewSystemX11Forward(spec Spec) (*SystemX11Forward, error) {
	if dir, has := spec.StateDir.Get(); has && !dir.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "StateDir"))
	}
	env := spec.Env
	if env == nil {
		env = sys.NewSystemEnv()
	}
	proc := spec.Process
	if proc == nil {
		proc = sys.NewSystemProcess()
	}
	ent := spec.Entropy
	if ent == nil {
		ent = sys.NewCryptoEntropy()
	}
	return &SystemX11Forward{
		env:      env,
		process:  proc,
		readFS:   spec.ReadFS,
		scopedFS: spec.ScopedFS,
		stateDir: spec.StateDir,
		entropy:  ent,
		lookPath: exec.LookPath,
		valid:    true,
	}, nil
}

// PrepareX11 validates $DISPLAY, obtains or generates the real X11 auth cookie
// according to trust mode, and returns an isolated X11SessionBinding.
func (f *SystemX11Forward) PrepareX11(ctx context.Context, spec ports.X11ForwardSpec) (ports.X11SessionBinding, error) {
	if err := f.checkBase(ctx, spec); err != nil {
		return nil, err
	}
	disp, err := f.resolveDisplay(spec)
	if err != nil {
		return nil, err
	}
	localHost, homeDir := lookupLocalHostAndHome(f.env)
	if !spec.Trusted() {
		box, genErr := f.generateUntrustedCookie(ctx, spec, disp, localHost)
		if genErr != nil {
			return nil, genErr
		}
		return newSystemX11Binding(disp, x11AuthProtoMIT, box), nil
	}
	box, found, err := f.resolveTrustedCookie(ctx, spec, disp, localHost, homeDir)
	if err != nil {
		return nil, err
	}
	if found && box != nil {
		return newSystemX11Binding(disp, x11AuthProtoMIT, box), nil
	}
	return newSystemX11Binding(disp, "", nil), nil
}

func (f *SystemX11Forward) checkBase(ctx context.Context, spec ports.X11ForwardSpec) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if f == nil || !f.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "SystemX11Forward"))
	}
	if !spec.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "X11ForwardSpec"))
	}
	return nil
}

func (f *SystemX11Forward) resolveDisplay(spec ports.X11ForwardSpec) (Display, error) {
	rawDisp, hasDisp := spec.Display().Get()
	if !hasDisp {
		envDisp, ok := f.env.LookupEnv(envDisplay)
		if !ok || envDisp == "" {
			return Display{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyUCSessForwardX11NoDisplay)
		}
		rawDisp = envDisp
	}
	if hasDisplayForbiddenChar(rawDisp) {
		return Display{}, invalidDisplayErr()
	}
	if strings.TrimSpace(rawDisp) == "" {
		return Display{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyUCSessForwardX11NoDisplay)
	}
	return ParseDisplay(rawDisp)
}

func (f *SystemX11Forward) resolveTrustedCookie(
	ctx context.Context,
	spec ports.X11ForwardSpec,
	disp Display,
	localHost string,
	homeDir string,
) (*secret.EphemeralBox, bool, error) {
	xauthPathOpt, explicitXAuth, err := resolveTrustedXAuthorityPath(spec, f.env, homeDir)
	if err != nil {
		return nil, false, err
	}
	if xaPath, hasPath := xauthPathOpt.Get(); hasPath && f.readFS != nil {
		box, found, rErr := readAndMatchXAuthorityFile(ctx, f.readFS, xaPath, disp, localHost, f.entropy)
		if rErr == nil && found && box != nil {
			return box, true, nil
		}
		if rErr != nil && !errors.Is(rErr, ports.ErrNotFound) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, false, ctxErr
			}
			if errors.Is(rErr, ports.ErrCorruptData) || errors.Is(rErr, ports.ErrLimitExceeded) || explicitXAuth {
				return nil, false, rErr
			}
		}
	}
	var explicitPathOpt algebraic.Option[pathalg.LocalSourcePath]
	if explicitXAuth {
		explicitPathOpt = xauthPathOpt
	}
	return f.listTrustedCookieViaXAuth(ctx, spec, disp, explicitPathOpt)
}

func resolveTrustedXAuthorityPath(
	spec ports.X11ForwardSpec,
	env ports.EnvPort,
	homeDir string,
) (path algebraic.Option[pathalg.LocalSourcePath], explicit bool, err error) {
	if xa, has := spec.XAuthority().Get(); has && xa.IsValid() {
		return algebraic.Some(xa), true, nil
	}
	if env != nil {
		if rawEnv, ok := env.LookupEnv(envXAuthority); ok && strings.TrimSpace(rawEnv) != "" {
			expanded := expandOptionalTilde(strings.TrimSpace(rawEnv), homeDir)
			parsed, pErr := pathalg.ParseLocalSourcePath(expanded)
			if pErr != nil {
				return algebraic.None[pathalg.LocalSourcePath](), false, i18n.WrapS(
					ports.ErrInvalidArgument,
					pErr,
					i18n.KeyHostInvalidField,
					i18n.Str("field", envXAuthority),
				)
			}
			return algebraic.Some(parsed), true, nil
		}
	}
	if homeDir != "" {
		candidate := strings.TrimRight(homeDir, `/\`) + "/.Xauthority"
		if parsed, pErr := pathalg.ParseLocalSourcePath(candidate); pErr == nil {
			return algebraic.Some(parsed), false, nil
		}
	}
	return algebraic.None[pathalg.LocalSourcePath](), false, nil
}

func expandOptionalTilde(raw, homeDir string) string {
	if homeDir == "" {
		return raw
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		return strings.TrimRight(homeDir, `/\`) + "/" + strings.ReplaceAll(raw[2:], `\`, "/")
	}
	return raw
}

func lookupLocalHostAndHome(env ports.EnvPort) (localHost, homeDir string) {
	if env == nil {
		return "", ""
	}
	id, err := env.LookupLocalIdentity()
	if err != nil || !id.IsValid() {
		return "", ""
	}
	return strings.TrimSpace(id.LocalHost()), strings.TrimSpace(id.HomeDir())
}

func dialNetDisplay(ctx context.Context, dialer *net.Dialer, network, address string) (net.Conn, error) {
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, domi18n.WrapSentinel(ports.ErrDialFailed, err)
	}
	return conn, nil
}

//xops:opaque
//xops:failclosed
type systemX11Binding struct {
	mu      sync.RWMutex
	display Display
	proto   string
	authBox *secret.EphemeralBox
	closed  bool
	valid   bool
}

func newSystemX11Binding(disp Display, proto string, authBox *secret.EphemeralBox) *systemX11Binding {
	return &systemX11Binding{
		display: disp,
		proto:   proto,
		authBox: authBox,
		valid:   true,
	}
}

func (b *systemX11Binding) ScreenNumber() uint32 {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.valid || b.closed {
		return 0
	}
	return b.display.ScreenNumber()
}

func (b *systemX11Binding) AuthProtocol() string {
	if b == nil {
		return ""
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.valid || b.closed || b.authBox == nil || !b.authBox.IsValid() {
		return ""
	}
	return b.proto
}

func (b *systemX11Binding) HasRealAuth() bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.valid && !b.closed && b.authBox != nil && b.authBox.IsValid()
}

//xops:syncclosure
//xops:borrowed
func (b *systemX11Binding) WithRealAuthData(fn func(box *secret.SecretBox) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if b == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "X11SessionBinding"))
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "X11SessionBinding"))
	}
	if b.closed {
		return ports.ErrHandleExpired
	}
	if b.authBox == nil {
		return ports.ErrSecretNotFound
	}
	return b.authBox.Open(func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func (b *systemX11Binding) DialDisplay(ctx context.Context) (net.Conn, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "X11SessionBinding"))
	}
	b.mu.RLock()
	valid, closed, disp := b.valid, b.closed, b.display
	b.mu.RUnlock()
	if !valid {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "X11SessionBinding"))
	}
	if closed {
		return nil, ports.ErrHandleExpired
	}
	return dialDisplayPlatform(ctx, disp)
}

func (b *systemX11Binding) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.authBox != nil {
		b.authBox.Wipe()
		b.authBox = nil
	}
	b.proto = ""
	return nil
}
