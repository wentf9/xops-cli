// Package hostkey 实现基于 known_hosts、@cert-authority 与 DNSSEC SSHFP 的主机密钥信任库。
package hostkey

import (
	"context"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultKnownHostsFileName             = "known_hosts"
	defaultMaxKnownHostsBytes int64       = 16 << 20
	knownHostsDirPerm         fs.FileMode = 0o700
	externalParentDirPerm     fs.FileMode = 0o755
	knownHostsFilePerm        fs.FileMode = 0o600
	sshHashSaltBytes                      = 20
)

type Config struct {
	RootFS           ports.ScopedRootFS
	DefaultDir       pathalg.LocalDir
	DefaultFileName  string
	HomeDir          algebraic.Option[pathalg.LocalDir]
	MaxFileBytes     int64
	DNSResolver      ports.DNSResolverPort
	HashHostnames    bool
	Entropy          ports.Entropy
	Clock            ports.Clock
	GlobalKnownHosts option.KnownHostsList
	DiagnosticSink   ports.DiagnosticSink
}

//xops:opaque
//xops:failclosed
type KnownHostsDB struct {
	rootFS           ports.ScopedRootFS
	defaultDir       pathalg.LocalDir
	defaultDest      pathalg.LocalRootedDest
	homeDir          algebraic.Option[pathalg.LocalDir]
	readLimits       ports.ReadLimits
	dnsResolver      ports.DNSResolverPort
	hashHostnames    bool
	entropy          ports.Entropy
	clock            ports.Clock
	globalKnownHosts option.KnownHostsList
	diagSink         ports.DiagnosticSink
	valid            bool
}

func NewKnownHostsDB(cfg Config) (*KnownHostsDB, error) {
	if cfg.RootFS == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "RootFS"))
	}
	if !cfg.DefaultDir.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultDir"))
	}
	if home, ok := cfg.HomeDir.Get(); ok && !home.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "HomeDir"))
	}
	fileName := cfg.DefaultFileName
	if fileName == "" {
		fileName = defaultKnownHostsFileName
	}
	defaultDest, err := pathalg.ParseLocalRootedDest(fileName)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DefaultFileName"), domi18n.BoundStr("value", fileName))
	}
	maxBytes := cfg.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxKnownHostsBytes
	}
	limits, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	if cfg.HashHostnames && cfg.Entropy == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Entropy"))
	}
	return &KnownHostsDB{
		rootFS:           cfg.RootFS,
		defaultDir:       cfg.DefaultDir,
		defaultDest:      defaultDest,
		homeDir:          cfg.HomeDir,
		readLimits:       limits,
		dnsResolver:      cfg.DNSResolver,
		hashHostnames:    cfg.HashHostnames,
		entropy:          cfg.Entropy,
		clock:            cfg.Clock,
		globalKnownHosts: cfg.GlobalKnownHosts,
		diagSink:         cfg.DiagnosticSink,
		valid:            true,
	}, nil
}

func (db *KnownHostsDB) emitDiag(ctx context.Context, level uint8, hostLabel, msg string) {
	if db == nil || db.diagSink == nil || msg == "" {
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
		Scope:     "sshnet.hostkey",
		TraceID:   traceOpt,
		HostLabel: hostLabel,
		Message:   msg,
	})
	if err != nil {
		return
	}
	db.diagSink.Emit(ctx, rec)
}
