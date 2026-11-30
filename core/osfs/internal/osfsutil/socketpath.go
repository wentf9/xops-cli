package osfsutil

import (
	"context"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	percentCHexLen = 40
	winPipePrefix  = `\\.\pipe\`
)

// IsLowerHex40 报告 s 是否为 40 位小写十六进制字符串（OpenSSH %C 摘要格式）。
func IsLowerHex40(s string) bool {
	return len(s) == percentCHexLen && !strings.ContainsFunc(s, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

// HasForbiddenControlPathRune 检测路径中是否含非法 UTF-8、控制字符、行/段分隔符或 Bidi/Cf 格式字符。
func HasForbiddenControlPathRune(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r)
	})
}

// HasInvalidSocketTail 报告套接字路径末尾是否为空、'.'、'..' 或尾随斜杠。
func HasInvalidSocketTail(p string) bool {
	return p == "" || p == "." || p == ".." || strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")
}

// JoinManagedMuxPath 在目录 nativeDir 下按平台分隔符拼接自管控制套接字路径 cm-<percentC>.sock。
func JoinManagedMuxPath(nativeDir, percentC string) string {
	sep := PickIf(strings.ContainsRune(nativeDir, '\\'), `\`, "/")
	return strings.TrimRight(nativeDir, `/\`) + sep + "cm-" + percentC + ".sock"
}

// ParseUnixControlSocketPath 按 Unix 规则解析并校验套接字路径：允许文件名含 ':'，拒绝 '..' 与超长 sun_path。
func ParseUnixControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (dir, name, native string, err error) {
	if maxBytes <= 0 || HasInvalidSocketTail(raw) || HasForbiddenControlPathRune(raw) {
		return "", "", "", domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "unix_socket_path"), domi18n.BoundStr("value", raw))
	}
	prefix := PickIf(strings.HasPrefix(raw, "/"), "/", "")
	segs, err := splitCheckedSegments(strings.TrimPrefix(raw, "/"), false, errInvalid)
	if err != nil {
		return "", "", "", err
	}
	return buildSocketPathParts(prefix, "/", segs, maxBytes, errTooLong)
}

// ParseWindowsControlSocketPath 按 Windows/NTFS 规则解析并校验套接字路径：除盘符前缀外严禁 ':' 与非法分量。
func ParseWindowsControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (dir, name, native string, err error) {
	if maxBytes <= 0 || raw == "" || HasForbiddenControlPathRune(raw) || strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "/") {
		return "", "", "", domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "windows_socket_path"), domi18n.BoundStr("value", raw))
	}
	prefix, rest, err := splitWindowsSocketPrefix(raw, errInvalid)
	if err != nil {
		return "", "", "", err
	}
	if strings.ContainsRune(rest, ':') {
		return "", "", "", domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "windows_socket_path"), domi18n.BoundStr("value", raw))
	}
	slashRest := strings.ReplaceAll(rest, `\`, "/")
	if HasInvalidSocketTail(slashRest) {
		return "", "", "", domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "windows_socket_path"), domi18n.BoundStr("value", raw))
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
			return "", "", domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "windows_socket_path"), domi18n.BoundStr("value", raw))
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
				return nil, domi18n.WrapS(errInvalid, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "socket_segment"), domi18n.BoundStr("value", seg))
			}
		} else if seg == ".." || len(seg) > pathalg.MaxComponentBytes {
			return nil, domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "socket_segment"), domi18n.BoundStr("value", seg))
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return nil, domi18n.EF(errInvalid, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "socket_name"))
	}
	return segs, nil
}

func buildSocketPathParts(prefix, sep string, segs []string, maxBytes int, errTooLong error) (dir, name, native string, err error) {
	native = prefix + strings.Join(segs, sep)
	if len(native) > maxBytes {
		return "", "", "", domi18n.EF(errTooLong, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "socket_path"), domi18n.Int("size", len(native)), domi18n.Int("limit", maxBytes))
	}
	dir = PickIf(prefix != "", prefix, ".")
	if len(segs) > 1 {
		dir = prefix + strings.Join(segs[:len(segs)-1], sep)
	}
	return dir, segs[len(segs)-1], native, nil
}

// NormalizeWindowsNamedPipePath 校验并归一化 Windows 本地命名管道路径（\\.\pipe\<name>）。
func NormalizeWindowsNamedPipePath(raw string) (string, error) {
	slashed := strings.ReplaceAll(raw, "/", `\`)
	if raw == "" || HasForbiddenControlPathRune(raw) || len(slashed) <= len(winPipePrefix) ||
		!strings.EqualFold(slashed[:len(winPipePrefix)], winPipePrefix) || strings.ContainsRune(slashed[len(winPipePrefix):], ':') {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyOSFSNamedPipeInvalid, domi18n.BoundStr("path", raw))
	}
	rest := slashed[len(winPipePrefix):]
	for seg := range strings.SplitSeq(rest, `\`) {
		if seg == "" || seg == "." || seg == ".." || strings.TrimRight(seg, ". ") == "" || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyOSFSNamedPipeInvalid, domi18n.BoundStr("path", seg))
		}
	}
	return winPipePrefix + rest, nil
}

// SocketProbeStatus 底层连续编码与有效边界常量，由 SocketProbeStatus（socketvalue.go）单源派生。
const (
	SocketProbeUnknownCode uint8 = iota
	SocketProbeMissingCode
	SocketProbeNotSocketCode
	SocketProbeLiveCode
	SocketProbeStaleCode

	SocketProbeMinValidCode = SocketProbeMissingCode
	SocketProbeMaxValidCode = SocketProbeStaleCode
)

// SocketProbeStatusString 将套接字探活状态枚举底层码转换为规范小写名称。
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

// SocketPeerPolicy 底层连续编码与有效边界常量，由 SocketPeerPolicy（socketvalue.go）单源派生。
const (
	SocketPeerPolicyUnsetCode    uint8 = iota // 零值默认，强制归一为最严 SocketPeerOwnerOnly
	SocketPeerOwnerOnlyCode                   // 强制内核级同 UID（Unix）/ 同 SID（Windows）对端校验
	SocketPeerFilesystemPermCode              // 显式放权：委托内核 VFS 文件权限（仅 Unix 非属主掩码 StreamLocal）

	SocketPeerPolicyMaxKnownCode = SocketPeerFilesystemPermCode
)

// SocketPeerPolicyString 将本地套接字对端策略底层码转换为规范小写名称。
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

// ResolveSocketSlotOptions 校验并归一化本地 AF_UNIX 套接字权限位与对端接入策略：
//   - 零值 perm 归一为 DefaultFilePerm（0o600）；含高位特殊权限位一律拒绝；
//   - 零值 policy 归一为 SocketPeerOwnerOnlyCode；未知枚举值一律拒绝；
//   - 当有效策略为 SocketPeerOwnerOnlyCode 且 filePerm&0o077 != 0 时，fail-closed 返回以
//     ports.ErrInvalidArgument 包装 errInsecure 的结构化错误，消除权限开放却按同 UID 拦截的矛盾。
func ResolveSocketSlotOptions(perm fs.FileMode, policy uint8, errInsecure error) (fs.FileMode, uint8, error) {
	filePerm := perm
	if filePerm == 0 {
		filePerm = DefaultFilePerm
	}
	if filePerm&^fs.ModePerm != 0 {
		return 0, SocketPeerPolicyUnsetCode, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonPermInvalid,
			domi18n.Str("perm", "0"+strconv.FormatUint(uint64(filePerm), 8)))
	}
	if policy > SocketPeerPolicyMaxKnownCode {
		return 0, SocketPeerPolicyUnsetCode, ErrField(ports.ErrInvalidArgument, "socket_peer_policy")
	}
	eff := policy
	if eff == SocketPeerPolicyUnsetCode {
		eff = SocketPeerOwnerOnlyCode
	}
	if eff == SocketPeerOwnerOnlyCode && filePerm&0o077 != 0 {
		return 0, SocketPeerPolicyUnsetCode, domi18n.WrapS(ports.ErrInvalidArgument, errInsecure,
			domi18n.KeyCommonPermInvalid, domi18n.Str("perm", "0"+strconv.FormatUint(uint64(filePerm), 8)))
	}
	return filePerm, eff, nil
}

// ValidateSocketCtxPath 校验套接字操作的上下文与路径有效性。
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

// ReleaseSocketSlot 按 INV-A3 固定顺序编排「加目录锁 -> unlink -> close -> 可重试 unlink -> 忽略已消失目录锁」。
//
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

// CheckPrepareSocketStatus 判定已存在路径在绑定套接字槽位前的冲突处置状态。
func CheckPrepareSocketStatus(nativePath string, status uint8, replaceStale bool, errNotSocket, errSlotOccupied error) error {
	if status == SocketProbeNotSocketCode {
		return domi18n.EF(errNotSocket, domi18n.KeyOSFSNotUnixSocket, domi18n.BoundStr("path", nativePath))
	}
	if !replaceStale {
		return domi18n.EF(errSlotOccupied, domi18n.KeyOSFSSlotOccupiedAt, domi18n.BoundStr("path", nativePath))
	}
	return nil
}

// CheckStaleProbeOutcome 核验陈旧套接字探活结论；上下文取消原样返回，非 Stale 失败关闭返回 ErrSlotOccupied。
func CheckStaleProbeOutcome(nativePath string, probed uint8, pErr, errSlotOccupied error) error {
	if errors.Is(pErr, context.Canceled) || errors.Is(pErr, context.DeadlineExceeded) {
		return pErr
	}
	if pErr != nil || probed != SocketProbeStaleCode {
		return domi18n.WrapS(errSlotOccupied, pErr, domi18n.KeyOSFSStaleProbeFailed, domi18n.BoundStr("path", nativePath), domi18n.Str("status", SocketProbeStatusString(probed)))
	}
	return nil
}

// ValidateSocketPeerUID 核验 Unix 本地套接字对端 UID 存在且等于当前进程有效 UID。
func ValidateSocketPeerUID(valid, hasUID bool, actual, expected uint32, errUnauthorized error) error {
	if !valid || !hasUID {
		return domi18n.EF(errUnauthorized, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "peer_uid"))
	}
	if actual != expected {
		return domi18n.EF(errUnauthorized, domi18n.KeyOSFSPeerUIDMismatch, domi18n.Uint64("actual", uint64(actual)), domi18n.Uint64("expected", uint64(expected)))
	}
	return nil
}

// CheckWin32DirAttrs 校验 Windows 目录句柄属性非重解析点且为目录。
func CheckWin32DirAttrs(path string, attrs uint32, errInsecure error) error {
	if attrs&WinAttrReparsePoint != 0 {
		return WrapS(errInsecure, domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", path)))
	}
	if attrs&WinAttrDirectory == 0 {
		return WrapS(errInsecure, domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotDirectory, domi18n.BoundStr("path", path)))
	}
	return nil
}

// CheckAFUnixReparseAttrs 校验 Windows 对象句柄为非目录的 AF_UNIX 重解析点。
func CheckAFUnixReparseAttrs(path string, attrs, reparseTag, expectedTag uint32, errNotSocket error) error {
	if attrs&WinAttrDirectory != 0 || attrs&WinAttrReparsePoint == 0 || reparseTag != expectedTag {
		return domi18n.EF(errNotSocket, domi18n.KeyOSFSNotUnixSocket, domi18n.BoundStr("path", path))
	}
	return nil
}

// ProbeSocketState 编排本地 AF_UNIX 套接字 fail-closed 存活/陈旧探活状态机（前后身份复核防 TOCTOU）。
//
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
	return PickIf(sameID(origID, currID), SocketProbeStaleCode, SocketProbeUnknownCode), nil
}

// PruneStaleSocketState 在目录锁内复核并安全清理陈旧本地 AF_UNIX 套接字，父目录缺失时零副作用返回 Missing。
//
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

// ValidateConfineRootDir 校验可选 Unix 套接字沙箱根目录：必须为有效、绝对且非文件系统根级目录（拒绝 "/"、"C:/"、"." 与相对路径）。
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

// RelSegmentsUnderRoot 计算 targetDir 相对于非根绝对沙箱目录 rootDir 的逐段相对路径分量（无 OS/filepath 依赖）：
//   - 当 targetDir 等于 rootDir 时返回 (nil, nil)；
//   - 当任一方非绝对、为文件系统根、含 "."/".." 分量或 targetDir 逃逸出 rootDir 时，返回包装 escapeErr 的错误；
//   - Windows 模式按大小写不敏感比对盘符与各段，自动剥离 \\?\ 长路径前缀。
func RelSegmentsUnderRoot(rootDir, targetDir string, isWindows bool, escapeErr error) ([]string, error) {
	rPref, rSegs, okR := splitAbsConfineDir(rootDir, isWindows)
	tPref, tSegs, okT := splitAbsConfineDir(targetDir, isWindows)
	if !okR || !okT || len(rSegs) == 0 || len(tSegs) < len(rSegs) || !equalConfineSeg(rPref, tPref, isWindows) {
		return nil, domi18n.EF(escapeErr, domi18n.KeyOSFSRootAccessDenied, domi18n.BoundStr("path", targetDir))
	}
	for i := range rSegs {
		if !equalConfineSeg(rSegs[i], tSegs[i], isWindows) {
			return nil, domi18n.EF(escapeErr, domi18n.KeyOSFSRootAccessDenied, domi18n.BoundStr("path", targetDir))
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
	return PickIf(isWindows, strings.EqualFold(a, b), a == b)
}
