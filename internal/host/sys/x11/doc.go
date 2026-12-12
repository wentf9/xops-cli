// Package x11 implements cross-platform local X11 forwarding preparation,
// $DISPLAY parsing, pure-Go .Xauthority reading, untrusted xauth cookie
// generation, and local X11 display dialing (ports.X11ForwardPort).
//
// All filesystem reads and temporary file operations are routed exclusively
// through ports.OperatorReadFS and ports.ScopedRootFS to honor osboundary.
package x11

import (
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	x11AuthProtoMIT = "MIT-MAGIC-COOKIE-1"

	envDisplay    = "DISPLAY"
	envXAuthority = "XAUTHORITY"

	x11TCPBasePort      = 6000
	x11MaxPort          = 65535
	x11MaxDisplayNumber = x11MaxPort - x11TCPBasePort
	x11MaxScreenNumber  = 65535

	maxDisplayBytes     = 512
	maxXAuthorityBytes  = 1 << 20
	xauthExecTimeout    = 10 * time.Second
	xauthMaxOutputBytes = 64 * 1024
	xauthTimeoutSlack   = 60 * time.Second
	x11DialTimeout      = 10 * time.Second
)

// Spec configures SystemX11Forward dependencies.
// StateDir (if Some) must be a valid LocalDir; zero-value SystemX11Forward fails closed.
type Spec struct {
	Env      ports.EnvPort
	Process  ports.ProcessPort
	ReadFS   ports.OperatorReadFS
	ScopedFS ports.ScopedRootFS
	StateDir algebraic.Option[pathalg.LocalDir]
	Entropy  ports.Entropy
}
