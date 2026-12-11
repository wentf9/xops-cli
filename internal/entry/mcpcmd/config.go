package mcpcmd

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:opaque
//xops:failclosed
type TransportKind uint8

const (
	TransportInvalid TransportKind = iota
	TransportStdio
	TransportHTTP
)

func ParseTransportKind(raw string) (TransportKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "stdio":
		return TransportStdio, nil
	case "http", "streamable-http", "streamable_http":
		return TransportHTTP, nil
	default:
		return TransportInvalid, i18n.EF(ErrInvalidTransport, i18n.KeyMCPInvalidTransportValue, i18n.BoundStr("value", raw))
	}
}

func (k TransportKind) IsValid() bool { return k == TransportStdio || k == TransportHTTP }

func (k TransportKind) IsZero() bool { return k == TransportInvalid }

func (k TransportKind) String() string {
	switch k {
	case TransportStdio:
		return "stdio"
	case TransportHTTP:
		return "http"
	default:
		return "invalid"
	}
}

func (k TransportKind) AppendText(b []byte) ([]byte, error) {
	if !k.IsValid() {
		return nil, i18n.EF(ErrInvalidTransport, i18n.KeyMCPInvalidTransportValue, i18n.Str("value", strconv.FormatUint(uint64(k), 10)))
	}
	return append(b, k.String()...), nil
}

func (k TransportKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }

func (k *TransportKind) UnmarshalText(text []byte) error {
	if k == nil {
		return ErrInvalidTransport
	}
	parsed, err := ParseTransportKind(string(text))
	if err != nil {
		*k = TransportInvalid
		return err
	}
	*k = parsed
	return nil
}

type MCPServerContract interface {
	Prepare(ctx context.Context) (engine.MCPStartupReport, error)
	ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error
	ListenAndServeHTTP(ctx context.Context, addr string) error
	ServeHTTPListener(ctx context.Context, ln net.Listener) error
	Close(ctx context.Context) error
}

var _ MCPServerContract = (*engine.MCPServer)(nil)

type ServerFactory func(cfg engine.MCPConfig) (MCPServerContract, error)

type Config struct {
	Engine        *engine.Engine
	ServerFactory ServerFactory
	ServerConfig  engine.MCPConfig

	Transport  TransportKind
	ListenAddr string
	Listener   net.Listener

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	ShutdownTimeout algebraic.Option[algebraic.Duration]
	OnPrepared      func(report engine.MCPStartupReport)
}
