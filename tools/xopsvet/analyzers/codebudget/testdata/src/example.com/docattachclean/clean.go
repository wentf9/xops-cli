// Package docattachclean 测试合规指令附着与文档注释零误报。
package docattachclean

import "sync"

const A = 1

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type CleanOpaque struct {
	id int
	//xops:hash-exclude:derived digest
	cache string
	raw   int //xops:hash-exclude:ephemeral
}

// CleanMixed explains an external constraint before directives.
//
//xops:opaque
//xops:failclosed
type CleanMixed struct {
	x int
}

//xops:dto
type CleanDTO struct {
	Name string
}

//xops:opaque
type (
	SingleGrouped struct{}
)

type (
	//xops:opaque
	GroupedOne struct{}
	//xops:opaque
	GroupedTwo struct{}
)

type CleanIface interface {
	//xops:syncclosure
	//xops:borrowed
	WithHandle(fn func(x int))
}

//xops:syncclosure
//xops:borrowed
//xops:secretuse
func CleanParams(
	//xops:borrowed
	a int,
	b int, //xops:borrowed
	/* //xops:borrowed */ c int,
	d int, /* //xops:borrowed */
) {
	_, _, _, _ = a, b, c, d
}

//xops:buildvar
var buildVersion = "dev"

var (
	//xops:buildvar
	buildCommit = "none"
)

// CleanMethod matches its own method name.
func (c *CleanOpaque) CleanMethod() {}

// CleanOpaque.QualifiedMethod matches Receiver.Method format.
func (c *CleanOpaque) QualifiedMethod() {}

type GenericBox[T any] struct{}

// GenericBox.Open matches generic receiver method format.
func (b *GenericBox[T]) Open() {}

// BlockSize must be strictly positive.
type StatSpec struct {
	BlockSize uint64
}

// WaitGroup coordinates worker completion before returning.
func RunWithImportedType() {
	var wg sync.WaitGroup
	wg.Wait()
}

// HTTP and SSH over TCP/TLS with IPv4/IPv6 URLs and JSON/YAML payloads.
func AcronymDoc1() {}

// OpenSSH ControlMaster sockets on POSIX Unix/Linux/Darwin and Windows named pipes.
func AcronymDoc2() {}

// FreeDesktop Secret Service uses AES/SHA/RSA/HMAC with UTF/SFTP/DNS/CLI/EOF/PTY/TTY.
func AcronymDoc3() {}

// ANSI/CSI/OSC/SGR escapes and FD/PID/UID/GID/ACL/WAL/DST/CAS/FIFO/LIFO/LRU/TOCTOU.
func AcronymDoc4() {}

// ABI/FFI/IPC/MCP/TUI/GC/OS/IO/ID/OK and IDs/FDs/URLs are all valid prose starters.
func AcronymDoc5() {}

// Pre-slice and Windows-safe and OS-agnostic hyphenated starters are valid.
func HyphenatedDoc() {}

// A helper function that deliberately omits //xops:syncclosure in prose.
func CommonWordDoc() {
	_, _ = buildVersion, buildCommit
}
