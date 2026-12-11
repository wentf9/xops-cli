// Package openssh 提供离线只读 OpenSSH ssh_config(5) 解析与递归 Include 折叠内核。
package openssh

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultMaxFileBytes     int64 = 4 << 20
	maxAllowedFileBytes     int64 = 32 << 20
	defaultMaxTotalBytes    int64 = 16 << 20
	maxAllowedTotalBytes    int64 = 64 << 20
	defaultMaxIncludeDepth        = 16
	maxAllowedIncludeDepth        = 32
	defaultMaxIncludedFiles       = 256
	maxAllowedIncludedFiles       = 1024
)

var (
	ErrIncludeCycle         = i18n.Sentinel(i18n.KeyHostOpenSSHIncludeCycle)
	ErrIncludeDepthExceeded = i18n.Sentinel(i18n.KeyHostOpenSSHIncludeDepthExceeded)
	ErrInvalidConfig        = i18n.Sentinel(i18n.KeyHostOpenSSHInvalidConfig)
)

type FileParseSpec struct {
	Path             pathalg.LocalSourcePath
	IncludeBaseDir   algebraic.Option[pathalg.LocalDir]
	HomeDir          string
	LocalIdentity    algebraic.Option[ports.LocalIdentityInfo]
	ReadFS           ports.OperatorReadFS
	ScopedFS         ports.ScopedRootFS
	SymlinkPolicy    pathalg.SymlinkPolicy
	FollowIncludes   bool
	MaxFileBytes     int64
	MaxTotalBytes    int64
	MaxIncludeDepth  int
	MaxIncludedFiles int
}

type StreamDiagnostic struct {
	Code      string
	File      string
	Line      int
	Subject   string
	Message   string
	Localized algebraic.Option[domi18n.Message]
}

//xops:opaque
//xops:failclosed
type ParsedHost struct {
	alias        string
	hostPatterns []string
	originFile   string
	line         int
	endpoint     algebraic.Option[netaddr.Endpoint]
	layer        option.OptionLayer
	valid        bool
}

func (h ParsedHost) IsValid() bool {
	return h.valid && h.alias != "" && h.originFile != "" && h.line > 0
}

func (h ParsedHost) IsZero() bool { return !h.IsValid() }

func (h ParsedHost) Alias() string {
	if !h.IsValid() {
		return ""
	}
	return h.alias
}

func (h ParsedHost) HostPatterns() []string {
	if !h.IsValid() {
		return nil
	}
	return slices.Clone(h.hostPatterns)
}

func (h ParsedHost) OriginFile() string {
	if !h.IsValid() {
		return ""
	}
	return h.originFile
}

func (h ParsedHost) Line() int {
	if !h.IsValid() {
		return 0
	}
	return h.line
}

func (h ParsedHost) Endpoint() algebraic.Option[netaddr.Endpoint] {
	if !h.IsValid() {
		return algebraic.None[netaddr.Endpoint]()
	}
	return h.endpoint
}

func (h ParsedHost) User() algebraic.Option[option.Username] {
	if !h.IsValid() {
		return algebraic.None[option.Username]()
	}
	return h.layer.User()
}

func (h ParsedHost) Proxy() option.ProxyRoute {
	if !h.IsValid() {
		return option.NewProxyUnset()
	}
	return h.layer.Proxy()
}

func (h ParsedHost) Layer() option.OptionLayer {
	if !h.IsValid() {
		return option.UnsetOptionLayer()
	}
	return h.layer
}

func (h ParsedHost) Equal(other ParsedHost) bool {
	if !h.IsValid() || !other.IsValid() {
		return false
	}
	epA, okA := h.endpoint.Get()
	epB, okB := other.endpoint.Get()
	return h.alias == other.alias &&
		h.originFile == other.originFile &&
		h.line == other.line &&
		slices.Equal(h.hostPatterns, other.hostPatterns) &&
		okA == okB && (!okA || epA.Equal(epB)) &&
		h.layer.Equal(other.layer)
}

type ParsedStreamResult struct {
	Hosts       []ParsedHost
	Diagnostics []StreamDiagnostic
}
