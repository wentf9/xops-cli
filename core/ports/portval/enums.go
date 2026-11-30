package portval

import pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"

func ep[T pc.PortEnum](s string) (T, error) { return pc.ParseEnum[T](s, ErrInvalidArgument) }
func ea[T pc.PortEnum](b []byte, v T) ([]byte, error) {
	return pc.AppendEnumText(b, v, ErrInvalidArgument)
}
func eu[T pc.PortEnum](dst *T, t []byte) error {
	return pc.UnmarshalEnumText(dst, t, ErrNilReceiver, ErrInvalidArgument)
}

// VaultUnlockMode 表示凭据库的解锁方式枚举；零值 VaultUnlockModeInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type VaultUnlockMode uint8

const (
	VaultUnlockModeInvalid    VaultUnlockMode = VaultUnlockMode(pc.VaultUnlockModeInvalidCode)    // 无效解锁模式（零值失败关闭）
	VaultUnlockModePassphrase VaultUnlockMode = VaultUnlockMode(pc.VaultUnlockModePassphraseCode) // 主口令解锁模式
	VaultUnlockModeKeyFile    VaultUnlockMode = VaultUnlockMode(pc.VaultUnlockModeKeyFileCode)    // 密钥文件无头解锁模式
)

// ParseVaultUnlockMode 按规范小写名解析凭据库解锁模式（passphrase / key_file）。
func ParseVaultUnlockMode(s string) (VaultUnlockMode, error) { return ep[VaultUnlockMode](s) }
func (m VaultUnlockMode) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.VaultUnlockModeMinValidCode, pc.VaultUnlockModeMaxValidCode)
}
func (m VaultUnlockMode) IsZero() bool                        { return m == VaultUnlockModeInvalid }
func (m VaultUnlockMode) String() string                      { return pc.VaultUnlockModeName(uint8(m)) }
func (m VaultUnlockMode) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m VaultUnlockMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *VaultUnlockMode) UnmarshalText(t []byte) error       { return eu(m, t) }

// PrivilegeMethod 标识远端提权执行协议类别（sudo/su/doas）；零值 PrivilegeMethodInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type PrivilegeMethod uint8

const (
	PrivilegeMethodInvalid PrivilegeMethod = PrivilegeMethod(pc.PrivilegeMethodInvalidCode) // 无效提权方式（零值失败关闭）
	PrivilegeMethodSudo    PrivilegeMethod = PrivilegeMethod(pc.PrivilegeMethodSudoCode)    // POSIX sudo 提权
	PrivilegeMethodSu      PrivilegeMethod = PrivilegeMethod(pc.PrivilegeMethodSuCode)      // POSIX su 提权
	PrivilegeMethodDoas    PrivilegeMethod = PrivilegeMethod(pc.PrivilegeMethodDoasCode)    // OpenBSD/Linux doas 提权
)

// ParsePrivilegeMethod 按规范小写名解析远端提权方式（sudo / su / doas）。
func ParsePrivilegeMethod(s string) (PrivilegeMethod, error) { return ep[PrivilegeMethod](s) }
func (m PrivilegeMethod) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.PrivilegeMethodMinValidCode, pc.PrivilegeMethodMaxValidCode)
}
func (m PrivilegeMethod) IsZero() bool                        { return m == PrivilegeMethodInvalid }
func (m PrivilegeMethod) String() string                      { return pc.PrivilegeMethodName(uint8(m)) }
func (m PrivilegeMethod) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m PrivilegeMethod) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *PrivilegeMethod) UnmarshalText(t []byte) error       { return eu(m, t) }

// PrivilegeStreamMode 标识提权流会话的工作模式（交互式登录 Shell 或非 PTY 提权 sftp-server）；
// 零值 PrivilegeStreamModeInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type PrivilegeStreamMode uint8

const (
	PrivilegeStreamModeInvalid          PrivilegeStreamMode = PrivilegeStreamMode(pc.PrivilegeStreamModeInvalidCode)          // 无效流模式（零值失败关闭）
	PrivilegeStreamModeInteractiveShell PrivilegeStreamMode = PrivilegeStreamMode(pc.PrivilegeStreamModeInteractiveShellCode) // 交互式 PTY 提权登录 Shell
	PrivilegeStreamModeSFTPServer       PrivilegeStreamMode = PrivilegeStreamMode(pc.PrivilegeStreamModeSFTPServerCode)       // 非 PTY 提权 sftp-server 二进制帧流
)

// ParsePrivilegeStreamMode 按规范小写名解析提权流工作模式（interactive_shell / sftp_server）。
func ParsePrivilegeStreamMode(s string) (PrivilegeStreamMode, error) {
	return ep[PrivilegeStreamMode](s)
}
func (m PrivilegeStreamMode) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.PrivilegeStreamModeMinValidCode, pc.PrivilegeStreamModeMaxValidCode)
}
func (m PrivilegeStreamMode) IsZero() bool   { return m == PrivilegeStreamModeInvalid }
func (m PrivilegeStreamMode) String() string { return pc.PrivilegeStreamModeName(uint8(m)) }
func (m PrivilegeStreamMode) AppendText(b []byte) ([]byte, error) {
	return ea(b, m)
}
func (m PrivilegeStreamMode) MarshalText() ([]byte, error)  { return m.AppendText(nil) }
func (m *PrivilegeStreamMode) UnmarshalText(t []byte) error { return eu(m, t) }
