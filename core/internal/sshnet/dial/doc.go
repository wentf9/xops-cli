// Package dial 实现基于 golang.org/x/crypto/ssh 的多跳拨号、主机密钥核验与认证适配器。
package dial

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/internal/dialconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultClientVersion          = "SSH-2.0-XOps-2.0"
	defaultTOTPDigits             = 6
	defaultTOTPPeriodSecond int64 = 30
	maxKIChallengeRounds          = 16
	maxKIQuestionsPerRound        = 32
	maxKIBannerBytes              = 4096
)

type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type (
	TransportConn   = dialconn.TransportConn
	RemoteFSFactory = dialconn.RemoteFSFactory
)

type (
	KeySignerConfig    = keysigner.Config
	KeySigner          = keysigner.KeySigner
	ScopedKeyFileKind  = keysigner.ScopedKeyFileKind
	ScopedKeyFileSpec  = keysigner.ScopedKeyFileSpec
	ScopedKeyAllowlist = keysigner.ScopedKeyAllowlist
)

const (
	ScopedKeyFileInvalid      = keysigner.ScopedKeyFileInvalid
	ScopedKeyFilePrivateKey   = keysigner.ScopedKeyFilePrivateKey
	ScopedKeyFilePublicOrCert = keysigner.ScopedKeyFilePublicOrCert
)

func NewScopedKeyAllowlist(baseDir algebraic.Option[pathalg.LocalDir], specs []ScopedKeyFileSpec) (ScopedKeyAllowlist, error) {
	return keysigner.NewScopedKeyAllowlist(baseDir, specs)
}

func NewKeySigner(cfg KeySignerConfig) (*KeySigner, error) {
	return keysigner.NewKeySigner(cfg)
}

type Config struct {
	HostTrust            ports.HostTrustPort
	DNSResolver          ports.DNSResolverPort
	Vault                ports.SecretVault
	KeySigner            ports.KeySignerPort
	Agent                ports.SSHAgentPort
	X11                  ports.X11ForwardPort
	ReadFS               ports.OperatorReadFS
	Process              ports.ProcessPort
	Interaction          ports.InteractionPort
	Clock                ports.Clock
	Entropy              ports.Entropy
	Env                  ports.EnvPort
	VerifiedHook         ports.VerifiedConnectionHook
	DialContext          DialContextFunc
	OpenRemoteFS         RemoteFSFactory
	ClientVersion        string
	DisallowForwardAgent bool
	DisallowForwardX11   bool
	DiagnosticSink       ports.DiagnosticSink
}

//xops:opaque
//xops:failclosed
type Dialer struct {
	hostTrust            ports.HostTrustPort
	dnsResolver          ports.DNSResolverPort
	vault                ports.SecretVault
	keySigner            ports.KeySignerPort
	agent                ports.SSHAgentPort
	x11                  ports.X11ForwardPort
	readFS               ports.OperatorReadFS
	process              ports.ProcessPort
	interaction          ports.InteractionPort
	clock                ports.Clock
	entropy              ports.Entropy
	env                  ports.EnvPort
	verifiedHook         ports.VerifiedConnectionHook
	dialContext          DialContextFunc
	hasCustomDialer      bool
	openRemoteFS         RemoteFSFactory
	clientVersion        string
	disallowForwardAgent bool
	disallowForwardX11   bool
	diagSink             ports.DiagnosticSink
	valid                bool
}

func NewDialer(cfg Config) (*Dialer, error) {
	if cfg.HostTrust == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "HostTrust"))
	}
	clientVer := cfg.ClientVersion
	if clientVer == "" {
		clientVer = defaultClientVersion
	}
	if !strings.HasPrefix(clientVer, "SSH-2.0-") || strings.ContainsAny(clientVer, "\r\n") {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "ClientVersion"), domi18n.BoundStr("value", clientVer))
	}
	return &Dialer{
		hostTrust:            cfg.HostTrust,
		dnsResolver:          cfg.DNSResolver,
		vault:                cfg.Vault,
		keySigner:            cfg.KeySigner,
		agent:                cfg.Agent,
		x11:                  cfg.X11,
		readFS:               cfg.ReadFS,
		process:              cfg.Process,
		interaction:          cfg.Interaction,
		clock:                cfg.Clock,
		entropy:              cfg.Entropy,
		env:                  cfg.Env,
		verifiedHook:         cfg.VerifiedHook,
		dialContext:          cfg.DialContext,
		hasCustomDialer:      cfg.DialContext != nil,
		openRemoteFS:         cfg.OpenRemoteFS,
		clientVersion:        clientVer,
		disallowForwardAgent: cfg.DisallowForwardAgent,
		disallowForwardX11:   cfg.DisallowForwardX11,
		diagSink:             cfg.DiagnosticSink,
		valid:                true,
	}, nil
}

func (d *Dialer) entropyReader() io.Reader {
	if d != nil && d.entropy != nil {
		return d.entropy
	}
	return rand.Reader
}

func emitDiag(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	if sink == nil || msg == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	traceOpt := algebraic.None[security.TraceID]()
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		traceOpt = algebraic.Some(tid)
	}
	rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     level,
		Scope:     scope,
		TraceID:   traceOpt,
		HostLabel: hostLabel,
		Message:   msg,
	})
	if err != nil {
		return
	}
	sink.Emit(ctx, rec)
}

func (d *Dialer) diagEmitter() dialconn.DiagEmitFunc {
	if d == nil || d.diagSink == nil {
		return nil
	}
	sink := d.diagSink
	return func(ctx context.Context, level uint8, scope, hostLabel, msg string) {
		emitDiag(ctx, sink, level, scope, hostLabel, msg)
	}
}
