package osfs

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

// ControlSocketPath 表示经平台安全规则与 sun_path 上限校验的本地 AF_UNIX 套接字路径。
// Unix 允许 OpenSSH ControlPath 含 ':'（如 cm-alice@host:22），Windows 除盘符前缀外严禁 ':'。
//
//xops:opaque
//xops:failclosed
type ControlSocketPath struct {
	dir, name, native string
	valid             bool
}

// MaxUnixSocketPathBytes 返回当前平台 sockaddr_un.sun_path 最大路径字节数（不含结尾 NUL）。
func MaxUnixSocketPathBytes() int { return maxUnixSocketPathBytesOS() }

// ValidateControlSocketPath 按当前运行平台规则校验并构造不可变 ControlSocketPath。
func ValidateControlSocketPath(raw string) (ControlSocketPath, error) {
	return validateControlSocketPathOS(raw)
}
func nativeControlBase(kind pathalg.LocalPathKind, raw string) (string, error) {
	native, err := localPathToNativeOS(kind, raw)
	if err != nil {
		return "", osfsutil.WrapS(ErrInvalidControlPath, err)
	}
	return osfsutil.StripWin32LongPathPrefix(native), nil
}

// ControlSocketPathFromSource 将经 pathalg 校验的本地源路径转换为当前平台安全控制套接字路径；
// 兼容 Unix 下 OpenSSH %r@%h:%p 含 ':' 文件名，并在 Windows 上剥离 \\?\ 前缀后执行 sun_path 校验。
func ControlSocketPathFromSource(src pathalg.LocalSourcePath) (ControlSocketPath, error) {
	if !src.IsValid() {
		return ControlSocketPath{}, osfsutil.ErrField(ErrInvalidControlPath, "socket_source")
	}
	native, err := nativeControlBase(src.Kind(), src.String())
	if err != nil {
		return ControlSocketPath{}, err
	}
	return ValidateControlSocketPath(native)
}

// BuildManagedMuxSocketPath 基于经校验的沙箱目录与 OpenSSH %C 40 位小写十六进制摘要构造自管套接字路径。
func BuildManagedMuxSocketPath(dir pathalg.LocalDir, percentC string) (ControlSocketPath, error) {
	if !dir.IsValid() || !osfsutil.IsLowerHex40(percentC) {
		return ControlSocketPath{}, domi18n.EF(ErrInvalidControlPath, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "percent_c"), domi18n.BoundStr("value", percentC))
	}
	nativeDir, err := nativeControlBase(dir.Kind(), dir.String())
	if err != nil {
		return ControlSocketPath{}, err
	}
	return ValidateControlSocketPath(osfsutil.JoinManagedMuxPath(nativeDir, percentC))
}
func (p ControlSocketPath) IsValid() bool {
	return p.valid && p.native != "" && p.dir != "" && p.name != ""
}
func (p ControlSocketPath) IsZero() bool       { return !p.IsValid() }
func (p ControlSocketPath) Dir() string        { return osfsutil.OrZero(p.IsValid(), p.dir) }
func (p ControlSocketPath) Name() string       { return osfsutil.OrZero(p.IsValid(), p.name) }
func (p ControlSocketPath) NativePath() string { return osfsutil.OrZero(p.IsValid(), p.native) }
func (p ControlSocketPath) String() string     { return osfsutil.OrZero(p.IsValid(), p.native) }
func (p ControlSocketPath) Equal(o ControlSocketPath) bool {
	return p.IsValid() && o.IsValid() && p.native == o.native
}

// ValidateUnixControlSocketPath 按 Unix 规则校验套接字路径：允许文件名含 ':'，拒绝 '..'、尾随分隔符/'.' 与超长 sun_path。
func ValidateUnixControlSocketPath(raw string, maxBytes int) (ControlSocketPath, error) {
	dir, name, native, err := osfsutil.ParseUnixControlSocketPath(raw, maxBytes, ErrInvalidControlPath, ErrControlPathTooLong)
	if err != nil {
		return ControlSocketPath{}, err
	}
	return ControlSocketPath{dir: dir, name: name, native: native, valid: true}, nil
}

// ValidateWindowsControlSocketPath 按 Windows/NTFS 规则严格校验套接字路径：除盘符前缀外严禁 ':'、前导分隔符与尾随分隔符/'.'。
func ValidateWindowsControlSocketPath(raw string, maxBytes int) (ControlSocketPath, error) {
	dir, name, native, err := osfsutil.ParseWindowsControlSocketPath(raw, maxBytes, ErrInvalidControlPath, ErrControlPathTooLong)
	if err != nil {
		return ControlSocketPath{}, err
	}
	return ControlSocketPath{dir: dir, name: name, native: native, valid: true}, nil
}
