package osfsutil

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	percentCHexLen = 40
	winPipePrefix  = `\\.\pipe\`
)

func IsLowerHex40(s string) bool {
	return len(s) == percentCHexLen && !strings.ContainsFunc(s, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

func HasForbiddenControlPathRune(s string) bool { return security.HasForbiddenStrictText(s) }

func HasInvalidSocketTail(p string) bool {
	return p == "" || p == "." || p == ".." || strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")
}

func JoinManagedMuxPath(nativeDir, percentC string) string {
	sep := "/"
	if strings.ContainsRune(nativeDir, '\\') {
		sep = `\`
	}
	return strings.TrimRight(nativeDir, `/\`) + sep + "cm-" + percentC + ".sock"
}

func ParseUnixControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (dir, name, native string, err error) {
	if maxBytes <= 0 || HasInvalidSocketTail(raw) || HasForbiddenControlPathRune(raw) {
		return "", "", "", fmt.Errorf("%w: invalid unix_socket_path: %s", errInvalid, raw)
	}
	prefix := ""
	if strings.HasPrefix(raw, "/") {
		prefix = "/"
	}
	segs, err := splitCheckedSegments(strings.TrimPrefix(raw, "/"), false, errInvalid)
	if err != nil {
		return "", "", "", err
	}
	return buildSocketPathParts(prefix, "/", segs, maxBytes, errTooLong)
}

func ParseWindowsControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (dir, name, native string, err error) {
	if maxBytes <= 0 || raw == "" || HasForbiddenControlPathRune(raw) || strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "/") {
		return "", "", "", fmt.Errorf("%w: invalid windows_socket_path: %s", errInvalid, raw)
	}
	prefix, rest, err := splitWindowsSocketPrefix(raw, errInvalid)
	if err != nil {
		return "", "", "", err
	}
	if strings.ContainsRune(rest, ':') {
		return "", "", "", fmt.Errorf("%w: invalid windows_socket_path: %s", errInvalid, raw)
	}
	slashRest := strings.ReplaceAll(rest, `\`, "/")
	if HasInvalidSocketTail(slashRest) {
		return "", "", "", fmt.Errorf("%w: invalid windows_socket_path: %s", errInvalid, raw)
	}
	segs, err := splitCheckedSegments(slashRest, true, errInvalid)
	if err != nil {
		return "", "", "", err
	}
	return buildSocketPathParts(prefix, `\`, segs, maxBytes, errTooLong)
}

func splitWindowsSocketPrefix(raw string, errInvalid error) (string, string, error) {
	if len(raw) >= 2 && IsASCIIAlphaByte(raw[0]) && raw[1] == ':' {
		if len(raw) < 3 || !IsWin32Sep(raw[2]) {
			return "", "", fmt.Errorf("%w: invalid windows_socket_path: %s", errInvalid, raw)
		}
		return strings.ToUpper(raw[:1]) + `:\`, raw[3:], nil
	}
	return "", raw, nil
}

func splitCheckedSegments(slashRest string, strictWin bool, errInvalid error) ([]string, error) {
	var segs []string
	for seg := range strings.SplitSeq(slashRest, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if strictWin {
			if err := pathalg.ValidateLocalComponent(seg); err != nil {
				return nil, fmt.Errorf("%w: invalid socket_segment: %s: %w", errInvalid, seg, err)
			}
		} else if seg == ".." || len(seg) > pathalg.MaxComponentBytes {
			return nil, fmt.Errorf("%w: invalid socket_segment: %s", errInvalid, seg)
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return nil, fmt.Errorf("%w: socket_name must not be empty", errInvalid)
	}
	return segs, nil
}

func buildSocketPathParts(prefix, sep string, segs []string, maxBytes int, errTooLong error) (dir, name, native string, err error) {
	native = prefix + strings.Join(segs, sep)
	if len(native) > maxBytes {
		return "", "", "", fmt.Errorf("%w: socket_path size %d exceeds limit %d", errTooLong, len(native), maxBytes)
	}
	dir = cmp.Or(prefix, ".")
	if len(segs) > 1 {
		dir = prefix + strings.Join(segs[:len(segs)-1], sep)
	}
	return dir, segs[len(segs)-1], native, nil
}

func NormalizeWindowsNamedPipePath(raw string) (string, error) {
	slashed := strings.ReplaceAll(raw, "/", `\`)
	if raw == "" || HasForbiddenControlPathRune(raw) || len(slashed) <= len(winPipePrefix) ||
		!pathalg.EqualFoldASCII(slashed[:len(winPipePrefix)], winPipePrefix) || strings.ContainsRune(slashed[len(winPipePrefix):], ':') {
		return "", fmt.Errorf("%w: invalid Windows named pipe path %s", ports.ErrInvalidArgument, raw)
	}
	rest := slashed[len(winPipePrefix):]
	for seg := range strings.SplitSeq(rest, `\`) {
		if seg == "" || seg == "." || seg == ".." || strings.TrimRight(seg, ". ") == "" || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", fmt.Errorf("%w: invalid Windows named pipe path %s", ports.ErrInvalidArgument, seg)
		}
	}
	return winPipePrefix + rest, nil
}

const (
	SocketProbeUnknownCode uint8 = iota
	SocketProbeMissingCode
	SocketProbeNotSocketCode
	SocketProbeLiveCode
	SocketProbeStaleCode

	SocketProbeMinValidCode = SocketProbeMissingCode
	SocketProbeMaxValidCode = SocketProbeStaleCode
)

func SocketProbeStatusString(status uint8) string {
	names := [SocketProbeMaxValidCode + 1]string{
		SocketProbeUnknownCode:   "unknown",
		SocketProbeMissingCode:   "missing",
		SocketProbeNotSocketCode: "not_socket",
		SocketProbeLiveCode:      "live",
		SocketProbeStaleCode:     "stale",
	}
	if int(status) < len(names) {
		return names[status]
	}
	return names[SocketProbeUnknownCode]
}

const (
	SocketPeerPolicyUnsetCode uint8 = iota
	SocketPeerOwnerOnlyCode
	SocketPeerFilesystemPermCode

	SocketPeerPolicyMaxKnownCode = SocketPeerFilesystemPermCode
)

func SocketPeerPolicyString(policy uint8) string {
	names := [SocketPeerPolicyMaxKnownCode + 1]string{
		SocketPeerPolicyUnsetCode:    "unset",
		SocketPeerOwnerOnlyCode:      "owner_only",
		SocketPeerFilesystemPermCode: "filesystem_perm",
	}
	if int(policy) < len(names) {
		return names[policy]
	}
	return "invalid"
}

func ResolveSocketSlotOptions(perm fs.FileMode, policy uint8, errInsecure error) (fs.FileMode, uint8, error) {
	filePerm := perm
	if filePerm == 0 {
		filePerm = DefaultFilePerm
	}
	if filePerm&^fs.ModePerm != 0 {
		return 0, SocketPeerPolicyUnsetCode, fmt.Errorf("%w: invalid file permission mode 0%o", ports.ErrInvalidArgument, uint64(filePerm))
	}
	if policy > SocketPeerPolicyMaxKnownCode {
		return 0, SocketPeerPolicyUnsetCode, ErrField(ports.ErrInvalidArgument, "socket_peer_policy")
	}
	eff := policy
	if eff == SocketPeerPolicyUnsetCode {
		eff = SocketPeerOwnerOnlyCode
	}
	if eff == SocketPeerOwnerOnlyCode && filePerm&0o077 != 0 {
		return 0, SocketPeerPolicyUnsetCode, fmt.Errorf("%w: invalid file permission mode 0%o: %w", ports.ErrInvalidArgument, uint64(filePerm), errInsecure)
	}
	return filePerm, eff, nil
}

func ValidateSocketCtxPath(ctx context.Context, pathValid bool, errInvalid error) error {
	switch {
	case ctx == nil:
		return ports.ErrNilContext
	case !pathValid:
		return ErrField(errInvalid, "control_socket_path")
	default:
		return ctx.Err()
	}
}

//xops:syncclosure
func ReleaseSocketSlot(
	withDirLock func(context.Context, string, bool, func() error) error,
	dir string,
	unlinkFn func() error,
	closeFn func() error,
	isRetryable func(error) bool,
) error {
	var unlinkErr, closeErr error
	closed := false
	lockErr := withDirLock(context.Background(), dir, false, func() error {
		unlinkErr = unlinkFn()
		closeErr, closed = closeFn(), true
		if unlinkErr != nil && isRetryable(unlinkErr) {
			unlinkErr = unlinkFn()
		}
		return nil
	})
	if !closed {
		closeErr = closeFn()
	}
	if errors.Is(lockErr, fs.ErrNotExist) || errors.Is(lockErr, ports.ErrNotFound) {
		lockErr = nil
	}
	return errors.Join(lockErr, unlinkErr, closeErr)
}

func CheckPrepareSocketStatus(nativePath string, status uint8, replaceStale bool, errNotSocket, errSlotOccupied error) error {
	if status == SocketProbeNotSocketCode {
		return fmt.Errorf("%w: %s is not a local AF_UNIX socket", errNotSocket, nativePath)
	}
	if !replaceStale {
		return fmt.Errorf("%w: control socket slot %s is already occupied", errSlotOccupied, nativePath)
	}
	return nil
}

func CheckStaleProbeOutcome(nativePath string, probed uint8, pErr, errSlotOccupied error) error {
	if errors.Is(pErr, context.Canceled) || errors.Is(pErr, context.DeadlineExceeded) {
		return pErr
	}
	if pErr != nil || probed != SocketProbeStaleCode {
		if pErr != nil {
			return fmt.Errorf("%w: cannot confirm stale socket %s (status=%s): %w", errSlotOccupied, nativePath, SocketProbeStatusString(probed), pErr)
		}
		return fmt.Errorf("%w: cannot confirm stale socket %s (status=%s)", errSlotOccupied, nativePath, SocketProbeStatusString(probed))
	}
	return nil
}

func ValidateSocketPeerUID(valid, hasUID bool, actual, expected uint32, errUnauthorized error) error {
	if !valid || !hasUID {
		return fmt.Errorf("%w: peer_uid is required", errUnauthorized)
	}
	if actual != expected {
		return fmt.Errorf("%w: peer UID %d does not match current EUID %d", errUnauthorized, uint64(actual), uint64(expected))
	}
	return nil
}

func CheckWin32DirAttrs(path string, attrs uint32, errInsecure error) error {
	if attrs&WinAttrReparsePoint != 0 {
		return WrapS(errInsecure, fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, path))
	}
	if attrs&WinAttrDirectory == 0 {
		return WrapS(errInsecure, fmt.Errorf("%w: %s is not a directory", ports.ErrNotRegularFile, path))
	}
	return nil
}

func CheckAFUnixReparseAttrs(path string, attrs, reparseTag, expectedTag uint32, errNotSocket error) error {
	if attrs&WinAttrDirectory != 0 || attrs&WinAttrReparsePoint == 0 || reparseTag != expectedTag {
		return fmt.Errorf("%w: %s is not a local AF_UNIX socket", errNotSocket, path)
	}
	return nil
}

//xops:syncclosure
func ProbeSocketState[ID any](
	ctx context.Context,
	defaultTimeout time.Duration,
	inspect func() (ID, uint8, error),
	dial func(context.Context) error,
	isConnRefused func(error) bool,
	sameID func(ID, ID) bool,
) (uint8, error) {
	origID, status, err := inspect()
	if err != nil || status != SocketProbeUnknownCode {
		return status, err
	}
	probeCtx, cancel := ctx, func() {}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		probeCtx, cancel = context.WithTimeout(ctx, defaultTimeout)
	}
	defer cancel()
	dialErr := dial(probeCtx)
	switch {
	case dialErr == nil:
		return SocketProbeLiveCode, nil
	case errors.Is(dialErr, fs.ErrNotExist):
		return SocketProbeMissingCode, nil
	case !isConnRefused(dialErr):
		return SocketProbeUnknownCode, dialErr
	}
	currID, status, err := inspect()
	if err != nil || status != SocketProbeUnknownCode {
		return status, err
	}
	if sameID(origID, currID) {
		return SocketProbeStaleCode, nil
	}
	return SocketProbeUnknownCode, nil
}

//xops:syncclosure
func PruneStaleSocketState[ID any](
	ctx context.Context,
	dir string,
	inspect func() (ID, uint8, error),
	withDirLock func(context.Context, string, bool, func() error) error,
	probe func() (uint8, error),
	unlink func(ID) error,
) (uint8, error) {
	if _, preStatus, preErr := inspect(); preErr == nil && preStatus == SocketProbeMissingCode {
		return SocketProbeMissingCode, nil
	}
	status := SocketProbeUnknownCode
	err := withDirLock(ctx, dir, false, func() error {
		origID, st, iErr := inspect()
		if iErr != nil || st != SocketProbeUnknownCode {
			status = st
			return iErr
		}
		probed, pErr := probe()
		if pErr != nil || probed != SocketProbeStaleCode {
			status = probed
			return pErr
		}
		if uErr := unlink(origID); uErr != nil {
			status = SocketProbeUnknownCode
			return uErr
		}
		status = SocketProbeStaleCode
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ports.ErrNotFound) {
		return SocketProbeMissingCode, nil
	}
	return status, err
}

func ValidateConfineRootDir(dir pathalg.LocalDir, errInvalid error) error {
	if !dir.IsValid() || !dir.IsAbs() {
		return ErrField(errInvalid, "confine_root")
	}
	s := dir.String()
	isFSRoot := (dir.Kind() == pathalg.LocalPathPOSIXAbs && s == "/") ||
		(dir.Kind() == pathalg.LocalPathWindowsDrive && len(s) == 3 && strings.HasSuffix(s, ":/"))
	if isFSRoot {
		return ErrField(errInvalid, "confine_root")
	}
	return nil
}

func RelSegmentsUnderRoot(rootDir, targetDir string, isWindows bool, escapeErr error) ([]string, error) {
	rPref, rSegs, okR := splitAbsConfineDir(rootDir, isWindows)
	tPref, tSegs, okT := splitAbsConfineDir(targetDir, isWindows)
	if !okR || !okT || len(rSegs) == 0 || len(tSegs) < len(rSegs) || !equalConfineSeg(rPref, tPref, isWindows) {
		return nil, fmt.Errorf("%w: insecure permissions or access denied on root directory %s", escapeErr, targetDir)
	}
	for i := range rSegs {
		if !equalConfineSeg(rSegs[i], tSegs[i], isWindows) {
			return nil, fmt.Errorf("%w: insecure permissions or access denied on root directory %s", escapeErr, targetDir)
		}
	}
	if len(tSegs) == len(rSegs) {
		return nil, nil
	}
	return tSegs[len(rSegs):], nil
}

func splitAbsConfineDir(raw string, isWindows bool) (string, []string, bool) {
	if raw == "" || HasForbiddenControlPathRune(raw) {
		return "", nil, false
	}
	if isWindows {
		clean := StripWin32LongPathPrefix(raw)
		if len(clean) < 3 || !IsASCIIAlphaByte(clean[0]) || clean[1] != ':' || !IsWin32Sep(clean[2]) {
			return "", nil, false
		}
		rest := strings.ReplaceAll(clean[3:], `\`, "/")
		segs, ok := splitCleanConfineSegs(rest)
		return strings.ToUpper(clean[:1]) + `:\`, segs, ok
	}
	if !strings.HasPrefix(raw, "/") {
		return "", nil, false
	}
	segs, ok := splitCleanConfineSegs(raw[1:])
	return "/", segs, ok
}

func splitCleanConfineSegs(rest string) ([]string, bool) {
	var segs []string
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." || len(seg) > pathalg.MaxComponentBytes {
			return nil, false
		}
		segs = append(segs, seg)
	}
	return segs, true
}

func equalConfineSeg(a, b string, isWindows bool) bool {
	if isWindows {
		return pathalg.EqualFoldASCII(a, b)
	}
	return a == b
}
