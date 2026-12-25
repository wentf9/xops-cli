package pathalg

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func ValidateWinSFTPCallerPath(p RemotePath) error {
	return ValidateWinSFTPCallerPathWithSentinel(p, ErrInvalidRemotePath)
}

func ValidateWinSFTPCallerPathWithSentinel(p RemotePath, sentinel error) error {
	if sentinel == nil {
		sentinel = ErrInvalidRemotePath
	}
	if !p.IsValid() {
		return sentinel
	}
	return validateWinSFTPCallerPathRaw(p.String(), sentinel)
}

func validateWinSFTPCallerPathRaw(raw string, baseErr error) error {
	if strings.ContainsRune(raw, '\\') {
		return forbiddenWinSFTPPathErr(baseErr, raw, domi18n.KeyPathalgReasonWinBackslash)
	}
	if HasDisallowedWinSFTPLeadingSeg(raw) {
		return forbiddenWinSFTPPathErr(baseErr, raw, domi18n.KeyPathalgReasonDisallowedPfx)
	}
	cand := strings.TrimPrefix(raw, "/")
	if HasCleanWinDrivePrefix(cand) {
		if strings.ContainsRune(cand[2:], ':') {
			return forbiddenWinSFTPPathErr(baseErr, raw, domi18n.KeyPathalgReasonWinADSColon)
		}
		return nil
	}
	if len(cand) >= 2 && isASCIIAlpha(cand[0]) && cand[1] == ':' {
		return forbiddenWinSFTPPathErr(baseErr, raw, domi18n.KeyPathalgReasonDriveRelative)
	}
	if strings.ContainsRune(raw, ':') {
		return forbiddenWinSFTPPathErr(baseErr, raw, domi18n.KeyPathalgReasonWinADSColon)
	}
	return nil
}

func forbiddenWinSFTPPathErr(baseErr error, raw string, reasonKey domi18n.MessageID) error {
	return domi18n.EF(
		baseErr,
		domi18n.KeyCommonPathForbidden,
		domi18n.BoundStr("path", raw),
		domi18n.Msg("reason", domi18n.NewMessage(reasonKey)),
	)
}

func HasCleanWinDrivePrefix(s string) bool {
	return len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == ':' && (len(s) == 2 || s[2] == '/')
}

func HasDisallowedWinSFTPLeadingSeg(raw string) bool {
	s := raw
	for {
		s = strings.TrimLeft(s, "/")
		if s == "" {
			return false
		}
		seg, rest, _ := strings.Cut(s, "/")
		if seg == "." || seg == ".." {
			s = rest
			continue
		}
		return isDisallowedWinNamespaceSeg(seg)
	}
}

func HasDisallowedWinSFTPSymlinkPrefix(raw string) bool {
	if len(raw) >= 2 && isWinSep(raw[0]) && isWinSep(raw[1]) {
		return true
	}
	if hasASCIIPrefixFold(raw, "Volume{") {
		return true
	}
	if len(raw) == 0 || !isWinSep(raw[0]) {
		return false
	}
	seg, _, _ := cutWin32FirstSegment(raw[1:])
	return isDisallowedWinNamespaceSeg(seg)
}

func isWinSep(b byte) bool { return b == '/' || b == '\\' }

func IsUnmappableWin32LinkTarget(cleaned string) bool {
	if cleaned == "" || hasWin32DevicePrefix(cleaned) {
		return true
	}
	n := countLeadingSeps(cleaned)
	if n >= 2 {
		seg, _, _ := cutWin32FirstSegment(cleaned[n:])
		return seg == "" || seg == "?" || seg == "." || seg == "??"
	}
	seg, _, _ := cutWin32FirstSegment(cleaned[n:])
	return isDisallowedWinNamespaceSeg(seg)
}

func IsLinuxSysFSPath(p RemotePath) bool {
	return p.IsValid() && strings.HasPrefix(p.String(), "/sys/")
}

func IsLinuxProcFSPath(p RemotePath) bool {
	return p.IsValid() && strings.HasPrefix(p.String(), "/proc/")
}

func IsSysFSPageSize(size int64) bool { return size == 4096 || size == 16384 || size == 65536 }

func HasWindowsDrivePrefix(raw string) bool { return hasWindowsDrivePrefix(raw) }

func IsWindowsReservedDeviceStem(name string) bool { return isWindowsReservedDeviceStem(name) }

// SplitParent splits non-root LocalDir into (parent, child); preserves trailing '/' on Windows drive roots ('C:/vault' -> 'C:/', 'vault').
func (d LocalDir) SplitParent() (LocalDir, LocalRootedDest, bool) {
	if !d.IsValid() {
		return LocalDir{}, LocalRootedDest{}, false
	}
	parent, child, ok := splitLocalDirCanon(d.kind, d.canon)
	if !ok {
		return LocalDir{}, LocalRootedDest{}, false
	}
	return LocalDir{canon: parent, kind: d.kind, drive: d.drive}, LocalRootedDest{rel: child}, true
}

func isDisallowedNTNamespaceSeg(seg string) bool {
	return isPeelableNTNamespaceSeg(seg) || equalFoldASCII(seg, "Device")
}

func isDisallowedWinNamespaceSeg(seg string) bool {
	return seg == "?" || isDisallowedNTNamespaceSeg(seg) || hasASCIIPrefixFold(seg, "Volume{")
}

// EqualFoldASCII compares two strings case-insensitively on ASCII letters only.
func EqualFoldASCII(a, b string) bool {
	return equalFoldASCII(a, b)
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if a[i] != b[i] && toUpperASCII(a[i]) != toUpperASCII(b[i]) {
			return false
		}
	}
	return true
}

func hasASCIIPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && equalFoldASCII(s[:len(prefix)], prefix)
}

func splitLocalDirCanon(kind LocalPathKind, canon string) (parent, child string, ok bool) {
	switch kind {
	case LocalPathPOSIXAbs:
		if canon == "/" {
			return "", "", false
		}
		if idx := strings.LastIndexByte(canon, '/'); idx > 0 {
			return canon[:idx], canon[idx+1:], true
		}
		return "/", canon[1:], true
	case LocalPathWindowsDrive:
		if len(canon) <= 3 {
			return "", "", false
		}
		if idx := strings.LastIndexByte(canon, '/'); idx > 2 {
			return canon[:idx], canon[idx+1:], true
		}
		return canon[:3], canon[3:], true
	case LocalPathRelative:
		if canon == "." {
			return "", "", false
		}
		if idx := strings.LastIndexByte(canon, '/'); idx >= 0 {
			return canon[:idx], canon[idx+1:], true
		}
		return ".", canon, true
	default:
		return "", "", false
	}
}
