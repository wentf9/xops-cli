package osfsutil

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

// ControlSocketPath 表示经平台安全规则与 sun_path 上限校验的本地 AF_UNIX 套接字路径。
// Unix 允许 OpenSSH ControlPath 含 ':'（如 cm-alice@host:22），Windows 除盘符前缀外严禁 ':'。
// 父包 osfs 经类型别名 osfs.ControlSocketPath 原样对外导出。
//
//xops:opaque
//xops:failclosed
type ControlSocketPath struct {
	dir, name, native string
	valid             bool
}

// AssembleControlSocketPath 以已通过平台规则校验的 (dir, name, native) 三元组组装有效 ControlSocketPath；
// 仅供本包 Validate*ControlSocketPath 与父包 osfs 白盒测试使用，生产路径一律经校验入口构造。
func AssembleControlSocketPath(dir, name, native string) ControlSocketPath {
	return ControlSocketPath{dir: dir, name: name, native: native, valid: true}
}

// ControlSocketPath 只读访问器：无效路径（含零值）一律返回空串，Equal 仅在双方均有效时按原生路径判等。
func (p ControlSocketPath) IsValid() bool {
	return p.valid && p.native != "" && p.dir != "" && p.name != ""
}
func (p ControlSocketPath) IsZero() bool       { return !p.IsValid() }
func (p ControlSocketPath) Dir() string        { return OrZero(p.IsValid(), p.dir) }
func (p ControlSocketPath) Name() string       { return OrZero(p.IsValid(), p.name) }
func (p ControlSocketPath) NativePath() string { return OrZero(p.IsValid(), p.native) }
func (p ControlSocketPath) String() string     { return OrZero(p.IsValid(), p.native) }
func (p ControlSocketPath) Equal(o ControlSocketPath) bool {
	return p.IsValid() && o.IsValid() && p.native == o.native
}

// ControlSocketPathFromSource 将经 pathalg 校验的本地源路径转换为当前平台安全控制套接字路径；
// 平台原生路径转换与最终平台规则校验分别由 toNativeBase 与 validate 注入。
func ControlSocketPathFromSource(
	src pathalg.LocalSourcePath,
	toNativeBase func(pathalg.LocalPathKind, string) (string, error),
	validate func(string) (ControlSocketPath, error),
	errInvalid error,
) (ControlSocketPath, error) {
	if !src.IsValid() {
		return ControlSocketPath{}, ErrField(errInvalid, "socket_source")
	}
	native, err := toNativeBase(src.Kind(), src.String())
	if err != nil {
		return ControlSocketPath{}, err
	}
	return validate(native)
}

// BuildManagedMuxSocketPath 基于经校验的沙箱目录与 OpenSSH %C 40 位小写十六进制摘要构造自管套接字路径。
func BuildManagedMuxSocketPath(
	dir pathalg.LocalDir,
	percentC string,
	toNativeBase func(pathalg.LocalPathKind, string) (string, error),
	validate func(string) (ControlSocketPath, error),
	errInvalid error,
) (ControlSocketPath, error) {
	if !dir.IsValid() || !IsLowerHex40(percentC) {
		return ControlSocketPath{}, domi18n.EF(errInvalid, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "percent_c"), domi18n.BoundStr("value", percentC))
	}
	nativeDir, err := toNativeBase(dir.Kind(), dir.String())
	if err != nil {
		return ControlSocketPath{}, err
	}
	return validate(JoinManagedMuxPath(nativeDir, percentC))
}

// ValidateUnixControlSocketPath 按 Unix 规则校验套接字路径：允许文件名含 ':'，拒绝 '..'、尾随分隔符/'.' 与超长 sun_path。
func ValidateUnixControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (ControlSocketPath, error) {
	dir, name, native, err := ParseUnixControlSocketPath(raw, maxBytes, errInvalid, errTooLong)
	if err != nil {
		return ControlSocketPath{}, err
	}
	return AssembleControlSocketPath(dir, name, native), nil
}

// ValidateWindowsControlSocketPath 按 Windows/NTFS 规则严格校验套接字路径：除盘符前缀外严禁 ':'、前导分隔符与尾随分隔符/'.'。
func ValidateWindowsControlSocketPath(raw string, maxBytes int, errInvalid, errTooLong error) (ControlSocketPath, error) {
	dir, name, native, err := ParseWindowsControlSocketPath(raw, maxBytes, errInvalid, errTooLong)
	if err != nil {
		return ControlSocketPath{}, err
	}
	return AssembleControlSocketPath(dir, name, native), nil
}
