// Package remotecanon 提供远端 SFTP 命名空间探测与规范路径锚定辅助。
package remotecanon

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type Sentinels struct {
	Invalid error
	Symlink error
}

//xops:opaque
//xops:failclosed
type RemoteNamespace struct {
	cwd       pathalg.RemotePath
	isWinSFTP bool
	valid     bool
}

func (ns RemoteNamespace) IsValid() bool {
	return ns.valid && ns.cwd.IsValid() && ns.cwd.IsAbs()
}

func (ns RemoteNamespace) IsZero() bool { return !ns.IsValid() }

func (ns RemoteNamespace) IsWinSFTP() bool { return ns.IsValid() && ns.isWinSFTP }

func (ns RemoteNamespace) CWD() pathalg.RemotePath {
	if !ns.IsValid() {
		return algebraic.Zero[pathalg.RemotePath]()
	}
	return ns.cwd
}

func ProbeNamespace(ctx context.Context, rfs ports.RemoteFSPort, invalidErr error) (RemoteNamespace, error) {
	dot, _ := pathalg.ParseRemotePath(".")
	cwd, err := rfs.RealPath(ctx, dot)
	if err != nil || !cwd.IsAbs() {
		if err != nil {
			return RemoteNamespace{}, err
		}
		return RemoteNamespace{}, domi18n.EF(invalidErr, domi18n.KeyUCTransferRemoteAbs)
	}
	if winCwd, isWin := cwd.AsSFTPWindowsAbs(); isWin {
		return RemoteNamespace{cwd: winCwd, isWinSFTP: true, valid: true}, nil
	}
	return RemoteNamespace{cwd: cwd, isWinSFTP: false, valid: true}, nil
}

// POSIX keeps literal '\' and ':' without Windows drive parsing; Win32-OpenSSH rejects NT/UNC/GUID/ADS syntax and clamps relative paths in drive root.
func AnchorPath(ns RemoteNamespace, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if !ns.IsValid() || !p.IsValid() {
		return algebraic.Zero[pathalg.RemotePath](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	if !ns.IsWinSFTP() {
		if p.IsAbs() {
			return p, nil
		}
		return ns.cwd.Resolve(p)
	}
	if err := pathalg.ValidateWinSFTPCallerPathWithSentinel(p, ports.ErrInvalidArgument); err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if winAbs, ok := p.AsSFTPWindowsAbs(); ok {
		return winAbs, nil
	}
	if p.IsWindowsDrive() {
		return algebraic.Zero[pathalg.RemotePath](), domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "remote_path"),
			domi18n.Int("size", len(p.String())+1),
			domi18n.Int("limit", pathalg.MaxRemotePathBytes),
		)
	}
	if p.IsRoot() {
		return p, nil
	}
	if p.IsAbs() {
		// Win32-OpenSSH resolves drive-less leading '/' (e.g. /Windows/System32) against CWD's drive root.
		return pathalg.ParseRemotePath(ns.cwd.String()[:3] + p.String())
	}
	return resolveUnderWinAbs(ns.cwd, p)
}

// Clamp excess ".." inside "/C:" so POSIX path.Join cannot pop the drive segment and bypass C:/Windows/** guards.
func resolveUnderWinAbs(baseWinAbs, rel pathalg.RemotePath) (pathalg.RemotePath, error) {
	baseStr := baseWinAbs.String()
	drivePrefix := baseStr[:3]
	tail := baseStr[3:]
	if tail == "" {
		tail = "/"
	}
	cleanTail := path.Clean(path.Join(tail, rel.String()))
	if cleanTail == "/" {
		return pathalg.ParseRemotePath(drivePrefix)
	}
	return pathalg.ParseRemotePath(drivePrefix + cleanTail)
}

func ParseSymlinkTarget(ns RemoteNamespace, curDir pathalg.RemotePath, raw string, s Sentinels) (target pathalg.RemotePath, isAbs bool, err error) {
	if !ns.IsValid() {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(s.Invalid, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_namespace"))
	}
	if !ns.IsWinSFTP() {
		tp, pErr := pathalg.ParseRemotePath(raw)
		return tp, pErr == nil && tp.IsAbs(), pErr
	}
	return parseWinSymlinkTarget(curDir, raw, s)
}

func parseWinSymlinkTarget(curDir pathalg.RemotePath, raw string, s Sentinels) (pathalg.RemotePath, bool, error) {
	if raw == "" {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(
			s.Symlink,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonNonRelOrChar)),
		)
	}
	if pathalg.HasDisallowedWinSFTPSymlinkPrefix(raw) {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(
			s.Symlink,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonDisallowedPfx)),
		)
	}
	slashed := strings.ReplaceAll(raw, "\\", "/")
	if _, err := pathalg.ParseRemotePath(slashed); err != nil {
		return algebraic.Zero[pathalg.RemotePath](), false, err
	}
	cand := strings.TrimPrefix(slashed, "/")
	if len(cand) >= 2 && isASCIIAlphaByte(cand[0]) && cand[1] == ':' {
		return parseWinDriveSymlink(raw, cand, s)
	}
	if strings.HasPrefix(slashed, "/") {
		return parseWinRootedSymlink(curDir, raw, slashed, s)
	}
	if strings.ContainsRune(slashed, ':') {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(
			s.Symlink,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonNonRelOrChar)),
		)
	}
	tp, err := pathalg.ParseRemotePath(slashed)
	return tp, false, err
}

func parseWinDriveSymlink(raw, cand string, s Sentinels) (pathalg.RemotePath, bool, error) {
	if len(cand) > 2 && cand[2] != '/' {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(
			s.Symlink,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonDriveRelative)),
		)
	}
	if strings.ContainsRune(cand[2:], ':') {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(
			s.Symlink,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonNonRelOrChar)),
		)
	}
	drivePrefix := "/" + string(toUpperASCIIByte(cand[0])) + ":"
	cleanTail := path.Clean("/" + cand[2:])
	full := drivePrefix
	if cleanTail != "/" {
		full += cleanTail
	}
	tp, err := pathalg.ParseRemotePath(full)
	return tp, err == nil, err
}

func parseWinRootedSymlink(curDir pathalg.RemotePath, raw, slashed string, s Sentinels) (pathalg.RemotePath, bool, error) {
	if strings.ContainsRune(slashed, ':') {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(
			s.Symlink,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonNonRelOrChar)),
		)
	}
	winCur, ok := curDir.AsSFTPWindowsAbs()
	if !ok {
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(s.Invalid, domi18n.KeyUCTransferRemoteAbs)
	}
	drivePrefix := winCur.String()[:3]
	cleanTail := path.Clean(slashed)
	full := drivePrefix
	if cleanTail != "/" {
		full += cleanTail
	}
	tp, err := pathalg.ParseRemotePath(full)
	return tp, err == nil, err
}

func BaselineMatches(ns RemoteNamespace, reqPath, canon pathalg.RemotePath) bool {
	if !ns.IsValid() || !reqPath.IsValid() || !canon.IsValid() {
		return false
	}
	if !ns.IsWinSFTP() {
		return canon.Equal(reqPath)
	}
	winAbs, ok := reqPath.AsSFTPWindowsAbs()
	if !ok {
		return canon.Equal(reqPath)
	}
	return equalFoldASCII(canon.String(), winAbs.String())
}

func MatchesAuthorizedBinding(ns RemoteNamespace, canon pathalg.RemotePath, binding security.OperationBinding) bool {
	if !ns.IsValid() || !canon.IsValid() || !binding.IsValid() {
		return false
	}
	cs := canon.String()
	if slices.ContainsFunc(binding.CanonicalPaths(), func(entry string) bool {
		return matchesSingleAuthorized(ns, cs, entry)
	}) {
		return true
	}
	return slices.ContainsFunc(binding.RecursivePaths(), func(root string) bool {
		return matchesRecursiveAuthorized(ns, cs, root)
	})
}

func matchesSingleAuthorized(ns RemoteNamespace, cs, entry string) bool {
	if entry == cs {
		return true
	}
	if !ns.IsWinSFTP() {
		return false
	}
	winEntry := cleanWinSFTPBindingEntry(entry)
	return winEntry != "" && equalFoldASCII(cs, winEntry)
}

func matchesRecursiveAuthorized(ns RemoteNamespace, cs, root string) bool {
	if root == "/" || cs == root || strings.HasPrefix(cs, root+"/") {
		return true
	}
	if !ns.IsWinSFTP() {
		return false
	}
	winRoot := cleanWinSFTPBindingEntry(root)
	if winRoot == "" {
		return false
	}
	return equalFoldASCII(cs, winRoot) || (len(cs) > len(winRoot) && cs[len(winRoot)] == '/' && equalFoldASCII(cs[:len(winRoot)], winRoot))
}

func cleanWinSFTPBindingEntry(entry string) string {
	p, err := pathalg.ParseRemotePath(entry)
	if err != nil || p.String() != entry {
		return ""
	}
	winAbs, ok := p.AsSFTPWindowsAbs()
	if !ok {
		return ""
	}
	return winAbs.String()
}

// Strict ASCII case-fold only; avoids Unicode Kelvin '\u212A' folds that NTFS does not perform.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if a[i] != b[i] && toUpperASCIIByte(a[i]) != toUpperASCIIByte(b[i]) {
			return false
		}
	}
	return true
}

func isASCIIAlphaByte(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
func toUpperASCIIByte(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}
