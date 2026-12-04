package optkit

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// PrivilegeFlags 聚合 ssh / exec / scp / sftp 共享的统一提权命令行选项及定型后的强类型结果（ADR-020）。
type PrivilegeFlags struct {
	Shortcut          engine.PrivilegeMethod
	ShortcutFlag      string
	ShortcutConflictA string
	ShortcutConflictB string
	MethodRaw         string
	NonInteractive    bool
	PromptPattern     string
	TargetUserRaw     string
	PasswordRef       algebraic.Option[secret.Ref]
	PromptPassword    bool
	Timeout           algebraic.Option[algebraic.Duration]
	SFTPServerRaw     string
	HasExternalMethod bool // 为 true 表示由外部标志（如 scp --src-privilege/--dst-privilege）提供提权方法

	// 以下字段由 FinalizePrivilegeFlags 校验并填充。
	Policy     algebraic.Option[inventory.PrivilegePolicy]
	TargetUser algebraic.Option[option.Username]
	SFTPServer algebraic.Option[pathalg.RemotePath]
}

// SessionPrivilegeFields 封装面向 InteractiveSSH / ExplicitSSHSession / BatchExec 的统一提权字段投影。
type SessionPrivilegeFields struct {
	Policy      algebraic.Option[inventory.PrivilegePolicy]
	TargetUser  algebraic.Option[option.Username]
	PasswordRef algebraic.Option[secret.Ref]
	PromptMode  engine.PrivilegePromptMode
	Timeout     algebraic.Option[algebraic.Duration]
}

// PromptModeFromBool 将命令行显式询问提权密码开关投影为 engine.PrivilegePromptMode（启用时为 Force，否则为 Unset）。
func PromptModeFromBool(force bool) engine.PrivilegePromptMode {
	if force {
		return engine.PrivilegePromptForce
	}
	return engine.PrivilegePromptUnset
}

// PromptMode 将 --prompt-password 命令行选项投影为 engine.PrivilegePromptMode。
func (f PrivilegeFlags) PromptMode() engine.PrivilegePromptMode {
	return PromptModeFromBool(f.PromptPassword)
}

// IsActive 报告当前提权标志是否启用了有效且非 none 的提权策略。
func (f PrivilegeFlags) IsActive() bool {
	if f.Shortcut.IsValid() {
		return true
	}
	pol, ok := f.Policy.Get()
	return ok && pol.IsValid() && pol.Method() != inventory.PrivilegePolicyNone
}

// IsPlainShortcut 报告是否仅通过 --sudo/--su/--doas 简写指定提权且未叠加策略修饰符（用于兼容单机 exec 既有契约）。
func (f PrivilegeFlags) IsPlainShortcut() bool {
	return f.Shortcut.IsValid() && strings.TrimSpace(f.MethodRaw) == "" && !f.NonInteractive && f.PromptPattern == ""
}

// HasAnyInput 报告命令行是否传入了任意提权或 sftp-server 相关标志。
func (f PrivilegeFlags) HasAnyInput() bool {
	return f.Shortcut.IsValid() ||
		strings.TrimSpace(f.MethodRaw) != "" ||
		f.NonInteractive ||
		f.PromptPattern != "" ||
		strings.TrimSpace(f.TargetUserRaw) != "" ||
		f.PasswordRef.IsSome() ||
		f.PromptPassword ||
		f.Timeout.IsSome() ||
		strings.TrimSpace(f.SFTPServerRaw) != ""
}

// ApplyPrivilegeOccurrence 按单个 cliflag.Occurrence 单趟回放统一提权标志族及可选 --sftp-server；
// 未命中（或 allowSFTPServer=false 遇 sftp-server）时返回 handled=false, err=nil。
func ApplyPrivilegeOccurrence(occ cliflag.Occurrence, dst *PrivilegeFlags, allowSFTPServer bool) (bool, error) {
	if dst == nil {
		return false, nil
	}
	switch occ.ID {
	case "sudo":
		applyPrivilegeShortcut(engine.PrivilegeMethodSudo, "--sudo", occ.BoolVal, dst)
		return true, nil
	case "su":
		applyPrivilegeShortcut(engine.PrivilegeMethodSu, "--su", occ.BoolVal, dst)
		return true, nil
	case "doas":
		applyPrivilegeShortcut(engine.PrivilegeMethodDoas, "--doas", occ.BoolVal, dst)
		return true, nil
	case "privilege-non-interactive":
		dst.NonInteractive = occ.BoolVal
		return true, nil
	case "prompt-password":
		dst.PromptPassword = occ.BoolVal
		return true, nil
	case "privilege", "privilege-prompt-pattern", "privilege-user", "privilege-password-ref", "privilege-timeout":
		return true, applyPrivilegeValueWithLabel(occ.ID, OccFlagLabel(occ), occ.Value, dst)
	case "sftp-server":
		if !allowSFTPServer {
			return false, nil
		}
		dst.SFTPServerRaw = occ.Value
		return true, nil
	default:
		return false, nil
	}
}

// ParsePrivilegeLongFlag 解析统一提权长选项族（--sudo/--su/--doas/--privilege/--privilege-user/--sudo-user/
// --privilege-password-ref/--password-ref/--prompt-password/--privilege-non-interactive/--non-interactive/
// --privilege-prompt-pattern/--privilege-timeout 以及可选 --sftp-server）。
func ParsePrivilegeLongFlag(
	cur *FlagCursor,
	name, inlineVal string,
	hasEq bool,
	dst *PrivilegeFlags,
	allowSFTPServer bool,
) (bool, error) {
	if handled, err := parsePrivilegeShortcutFlag(name, inlineVal, hasEq, dst); handled || err != nil {
		return handled, err
	}
	if handled, err := parsePrivilegeBoolFlag(name, inlineVal, hasEq, dst); handled || err != nil {
		return handled, err
	}
	return parsePrivilegeValueFlag(cur, name, inlineVal, hasEq, dst, allowSFTPServer)
}

func parsePrivilegeShortcutFlag(name, inlineVal string, hasEq bool, dst *PrivilegeFlags) (bool, error) {
	var method engine.PrivilegeMethod
	switch name {
	case "sudo":
		method = engine.PrivilegeMethodSudo
	case "su":
		method = engine.PrivilegeMethodSu
	case "doas":
		method = engine.PrivilegeMethodDoas
	default:
		return false, nil
	}
	v, err := ParseOptionalBool(name, inlineVal, hasEq)
	if err != nil {
		return true, err
	}
	applyPrivilegeShortcut(method, "--"+name, v, dst)
	return true, nil
}

func applyPrivilegeShortcut(method engine.PrivilegeMethod, flagName string, enabled bool, dst *PrivilegeFlags) {
	if !enabled {
		if dst.Shortcut == method && dst.ShortcutConflictA == "" {
			dst.Shortcut = engine.PrivilegeMethodInvalid
			dst.ShortcutFlag = ""
		}
		return
	}
	if dst.Shortcut.IsValid() && dst.Shortcut != method && dst.ShortcutConflictA == "" {
		dst.ShortcutConflictA = dst.ShortcutFlag
		dst.ShortcutConflictB = flagName
	}
	dst.Shortcut = method
	dst.ShortcutFlag = flagName
}

func parsePrivilegeBoolFlag(name, inlineVal string, hasEq bool, dst *PrivilegeFlags) (bool, error) {
	switch name {
	case "privilege-non-interactive", "non-interactive":
		v, err := ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil {
			dst.NonInteractive = v
		}
		return true, err
	case "prompt-password":
		v, err := ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil {
			dst.PromptPassword = v
		}
		return true, err
	default:
		return false, nil
	}
}

func parsePrivilegeValueFlag(
	cur *FlagCursor,
	name, inlineVal string,
	hasEq bool,
	dst *PrivilegeFlags,
	allowSFTPServer bool,
) (bool, error) {
	switch name {
	case "privilege", "privilege-prompt-pattern", "privilege-user", "sudo-user",
		"privilege-password-ref", "password-ref", "privilege-timeout":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		return true, applyPrivilegeValueWithLabel(name, "--"+name, raw, dst)
	case "sftp-server":
		if !allowSFTPServer {
			return false, nil
		}
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return true, err
		}
		dst.SFTPServerRaw = raw
		return true, nil
	default:
		return false, nil
	}
}

func applyPrivilegeValueWithLabel(name, flagLabel, raw string, dst *PrivilegeFlags) error {
	switch name {
	case "privilege":
		dst.MethodRaw = raw
	case "privilege-prompt-pattern":
		dst.PromptPattern = raw
	case "privilege-user", "sudo-user":
		dst.TargetUserRaw = raw
	case "privilege-password-ref", "password-ref":
		ref, err := secret.ParseRef(raw)
		if err != nil {
			return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", raw))
		}
		dst.PasswordRef = algebraic.Some(ref)
	case "privilege-timeout":
		d, err := ParsePositiveDuration(flagLabel, raw)
		if err != nil {
			return err
		}
		dst.Timeout = algebraic.Some(d)
	}
	return nil
}

// FinalizePrivilegeFlags 对解析完成的 PrivilegeFlags 执行全量互斥、用户名、口令源与 --sftp-server 路径校验，
// 并将合法输入折叠为不可变 inventory.PrivilegePolicy / option.Username / pathalg.RemotePath。
func FinalizePrivilegeFlags(in PrivilegeFlags) (PrivilegeFlags, error) {
	if in.ShortcutConflictA != "" {
		return PrivilegeFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", in.ShortcutConflictA), i18n.Str("flag_b", in.ShortcutConflictB))
	}
	if in.Shortcut.IsValid() && strings.TrimSpace(in.MethodRaw) != "" {
		return PrivilegeFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIExecPrivilegeConflict)
	}
	pol, err := resolvePrivilegePolicy(in)
	if err != nil {
		return PrivilegeFlags{}, err
	}
	in.Policy = pol
	if err := validatePrivilegeModifiers(&in); err != nil {
		return PrivilegeFlags{}, err
	}
	return in, nil
}

func resolvePrivilegePolicy(in PrivilegeFlags) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if in.Shortcut.IsValid() {
		return BuildOptionalPrivilegePolicy(in.Shortcut.String(), in.NonInteractive, in.PromptPattern)
	}
	if strings.TrimSpace(in.MethodRaw) == "" && in.HasExternalMethod {
		return algebraic.None[inventory.PrivilegePolicy](), nil
	}
	return BuildOptionalPrivilegePolicy(in.MethodRaw, in.NonInteractive, in.PromptPattern)
}

func validatePrivilegeModifiers(in *PrivilegeFlags) error {
	if in.PasswordRef.IsSome() && in.PromptPassword {
		return i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--password-ref"), i18n.Str("flag_b", "--prompt-password"))
	}
	if in.PromptPassword && in.NonInteractive {
		return i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--prompt-password"), i18n.Str("flag_b", "--non-interactive"))
	}
	if strings.TrimSpace(in.TargetUserRaw) != "" {
		u, err := option.ParseUsername(in.TargetUserRaw)
		if err != nil {
			return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege-user"), i18n.BoundStr("value", in.TargetUserRaw))
		}
		in.TargetUser = algebraic.Some(u)
	}
	if err := validatePrivilegeSFTPServer(in); err != nil {
		return err
	}
	if pol, ok := in.Policy.Get(); ok && pol.Method() == inventory.PrivilegePolicyNone {
		if in.PasswordRef.IsSome() || in.PromptPassword || in.TargetUser.IsSome() || in.Timeout.IsSome() || in.SFTPServer.IsSome() {
			return i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege"), i18n.Str("value", "none"))
		}
	}
	return nil
}

func validatePrivilegeSFTPServer(in *PrivilegeFlags) error {
	if strings.TrimSpace(in.SFTPServerRaw) == "" {
		return nil
	}
	rp, err := pathalg.ParseRemotePath(in.SFTPServerRaw)
	if err != nil || !rp.IsAbs() || hasSFTPServerUnsafeChars(rp.String()) {
		if err != nil {
			return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--sftp-server"), i18n.BoundStr("value", in.SFTPServerRaw))
		}
		return i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--sftp-server"), i18n.BoundStr("value", in.SFTPServerRaw))
	}
	if !in.IsActive() && !in.HasExternalMethod {
		return i18n.EF(ErrUsage, i18n.KeyCLISCPPrivilegeRequiredForServer)
	}
	in.SFTPServer = algebraic.Some(rp)
	return nil
}

func hasSFTPServerUnsafeChars(raw string) bool {
	const meta = ";|&$`><\"'\\(){}[]*?~!#"
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || strings.IndexByte(meta, c) >= 0 {
			return true
		}
	}
	return false
}

// ToTransferPrivilegeOptions 将定型后的 PrivilegeFlags 投影为 engine.TransferPrivilegeOptions（零值表示不提权）。
func ToTransferPrivilegeOptions(f PrivilegeFlags) engine.TransferPrivilegeOptions {
	if !f.IsActive() {
		return engine.TransferPrivilegeOptions{}
	}
	return engine.TransferPrivilegeOptions{
		Policy:         f.Policy,
		TargetUser:     f.TargetUser,
		PasswordRef:    f.PasswordRef,
		PromptMode:     f.PromptMode(),
		Timeout:        f.Timeout,
		SFTPServerPath: f.SFTPServer,
	}
}

// ToSessionPrivilegeFields 将定型后的 PrivilegeFlags 投影为 SSH 会话与批量执行共享的提权字段组。
func ToSessionPrivilegeFields(f PrivilegeFlags) SessionPrivilegeFields {
	return SessionPrivilegeFields{
		Policy:      f.Policy,
		TargetUser:  f.TargetUser,
		PasswordRef: f.PasswordRef,
		PromptMode:  f.PromptMode(),
		Timeout:     f.Timeout,
	}
}
