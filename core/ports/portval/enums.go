package portval

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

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

// PrivilegeStreamMode 标识提权流会话的工作模式（交互式登录 Shell、非 PTY 提权 sftp-server 或 Raw-TTY 提权单命令）；
// 零值 PrivilegeStreamModeInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type PrivilegeStreamMode uint8

const (
	PrivilegeStreamModeInvalid          PrivilegeStreamMode = PrivilegeStreamMode(pc.PrivilegeStreamModeInvalidCode)          // 无效流模式（零值失败关闭）
	PrivilegeStreamModeInteractiveShell PrivilegeStreamMode = PrivilegeStreamMode(pc.PrivilegeStreamModeInteractiveShellCode) // 交互式 PTY 提权登录 Shell
	PrivilegeStreamModeSFTPServer       PrivilegeStreamMode = PrivilegeStreamMode(pc.PrivilegeStreamModeSFTPServerCode)       // 非 PTY 提权 sftp-server 二进制帧流
	PrivilegeStreamModeCommand          PrivilegeStreamMode = PrivilegeStreamMode(pc.PrivilegeStreamModeCommandCode)          // 交互式 Raw-TTY 提权单命令流
)

// ParsePrivilegeStreamMode 按规范小写名解析提权流工作模式（interactive_shell / sftp_server / command）。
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

// PrivilegePromptMode 标识提权口令的交互提示策略枚举，取代分散布尔组合并物理消灭非法态；
// 零值 PrivilegePromptUnset 在编解码边界严格失败关闭，运行期经 Effective() 规范化为 PrivilegePromptOnDemand。
//
//xops:opaque
//xops:failclosed
type PrivilegePromptMode uint8

const (
	PrivilegePromptUnset    PrivilegePromptMode = PrivilegePromptMode(pc.PrivilegePromptUnsetCode)    // 未显式指定（运行期默认按需交互，编解码失败关闭）
	PrivilegePromptOnDemand PrivilegePromptMode = PrivilegePromptMode(pc.PrivilegePromptOnDemandCode) // 显式按需交互（"auto"）
	PrivilegePromptForce    PrivilegePromptMode = PrivilegePromptMode(pc.PrivilegePromptForceCode)    // 强制交互提示，优先于节点 privilege_password_ref（"force"）
	PrivilegePromptDeny     PrivilegePromptMode = PrivilegePromptMode(pc.PrivilegePromptDenyCode)     // 严禁弹窗，仍允许静态/登录密码复用与免密（"deny"）
)

// ParsePrivilegePromptMode 按规范小写名解析提权口令交互提示策略（auto / force / deny）。
func ParsePrivilegePromptMode(s string) (PrivilegePromptMode, error) {
	return ep[PrivilegePromptMode](s)
}
func (m PrivilegePromptMode) IsValid() bool {
	return pc.InEnumRange(uint8(m), pc.PrivilegePromptMinValidCode, pc.PrivilegePromptMaxValidCode)
}
func (m PrivilegePromptMode) IsZero() bool { return m == PrivilegePromptUnset }

// Effective 将零值 PrivilegePromptUnset 规范化为默认按需交互模式 PrivilegePromptOnDemand，
// 保留合法显式值；对越界非法值严格失败关闭返回 PrivilegePromptDeny。
func (m PrivilegePromptMode) Effective() PrivilegePromptMode {
	switch m {
	case PrivilegePromptUnset, PrivilegePromptOnDemand:
		return PrivilegePromptOnDemand
	case PrivilegePromptForce:
		return PrivilegePromptForce
	case PrivilegePromptDeny:
		return PrivilegePromptDeny
	default:
		return PrivilegePromptDeny
	}
}

// BindingString 返回用于 OperationBinding.Parameters["privilege_prompt_mode"] 的规范绑定值（"auto" / "force" / "deny"）。
func (m PrivilegePromptMode) BindingString() string               { return m.Effective().String() }
func (m PrivilegePromptMode) String() string                      { return pc.PrivilegePromptModeName(uint8(m)) }
func (m PrivilegePromptMode) AppendText(b []byte) ([]byte, error) { return ea(b, m) }
func (m PrivilegePromptMode) MarshalText() ([]byte, error)        { return m.AppendText(nil) }
func (m *PrivilegePromptMode) UnmarshalText(t []byte) error       { return eu(m, t) }

// ResolveEffectivePrivilegePasswordRef 按全仓唯一优先序（RequestRef > PromptMode==Force > NodeRef）
// 求解生效的显式提权凭据引用（隐式登录密码回退由下游 privpass 在 sudo/doas 下惰性求解）。
func ResolveEffectivePrivilegePasswordRef(
	reqRef algebraic.Option[secret.Ref],
	promptMode PrivilegePromptMode,
	nodeRef algebraic.Option[secret.Ref],
) algebraic.Option[secret.Ref] {
	if reqRef.IsSome() {
		return reqRef
	}
	if promptMode == PrivilegePromptForce {
		return algebraic.None[secret.Ref]()
	}
	return nodeRef
}
