package clikit

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type RawPrivilegeFlags struct {
	SawAnyInput       bool
	UseNodeDefault    bool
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
	HasExternalMethod bool
}

type PrivilegeFlags struct {
	SawAnyInput    bool
	UseNodeDefault bool
	Shortcut       engine.PrivilegeMethod
	PlainShortcut  bool
	NonInteractive bool
	PromptPattern  string
	PasswordRef    algebraic.Option[secret.Ref]
	PromptPassword bool
	Timeout        algebraic.Option[algebraic.Duration]
	Policy         algebraic.Option[inventory.PrivilegePolicy]
	TargetUser     algebraic.Option[option.Username]
	SFTPServer     algebraic.Option[pathalg.RemotePath]
}

type SessionPrivilegeFields struct {
	Policy         algebraic.Option[inventory.PrivilegePolicy]
	UseNodeDefault bool
	TargetUser     algebraic.Option[option.Username]
	PasswordRef    algebraic.Option[secret.Ref]
	PromptMode     engine.PrivilegePromptMode
	Timeout        algebraic.Option[algebraic.Duration]
}

func PromptModeFromBool(force bool) engine.PrivilegePromptMode {
	if force {
		return engine.PrivilegePromptForce
	}
	return engine.PrivilegePromptUnset
}

func (f PrivilegeFlags) PromptMode() engine.PrivilegePromptMode {
	return PromptModeFromBool(f.PromptPassword)
}

func (f PrivilegeFlags) IsActive() bool {
	if f.UseNodeDefault || f.Shortcut.IsValid() {
		return true
	}
	pol, ok := f.Policy.Get()
	return ok && pol.IsValid() && pol.Method() != inventory.PrivilegePolicyNone
}

func (f RawPrivilegeFlags) IsActive() bool {
	if f.UseNodeDefault || f.Shortcut.IsValid() {
		return true
	}
	trimmed := strings.TrimSpace(f.MethodRaw)
	return trimmed != "" && !strings.EqualFold(trimmed, inventory.PrivilegePolicyNone.String())
}

func (f RawPrivilegeFlags) HasAnyInput() bool {
	return f.SawAnyInput ||
		f.UseNodeDefault ||
		f.Shortcut.IsValid() ||
		strings.TrimSpace(f.MethodRaw) != "" ||
		f.NonInteractive ||
		f.PromptPattern != "" ||
		strings.TrimSpace(f.TargetUserRaw) != "" ||
		f.PasswordRef.IsSome() ||
		f.PromptPassword ||
		f.Timeout.IsSome() ||
		strings.TrimSpace(f.SFTPServerRaw) != ""
}

func (f PrivilegeFlags) IsPlainShortcut() bool {
	return f.PlainShortcut
}

func (f PrivilegeFlags) HasAnyInput() bool {
	return f.SawAnyInput ||
		f.UseNodeDefault ||
		f.Shortcut.IsValid() ||
		f.Policy.IsSome() ||
		f.NonInteractive ||
		f.PromptPattern != "" ||
		f.TargetUser.IsSome() ||
		f.PasswordRef.IsSome() ||
		f.PromptPassword ||
		f.Timeout.IsSome() ||
		f.SFTPServer.IsSome()
}

func ApplyPrivilegeOccurrence(occ cliflag.Occurrence, dst *RawPrivilegeFlags, allowSFTPServer bool) (bool, error) {
	if dst == nil {
		return false, nil
	}
	switch occ.ID {
	case "priv":
		dst.SawAnyInput = true
		dst.UseNodeDefault = occ.BoolVal
		return true, nil
	case "sudo":
		dst.SawAnyInput = true
		applyPrivilegeShortcut(engine.PrivilegeMethodSudo, "--sudo", occ.BoolVal, dst)
		return true, nil
	case "su":
		dst.SawAnyInput = true
		applyPrivilegeShortcut(engine.PrivilegeMethodSu, "--su", occ.BoolVal, dst)
		return true, nil
	case "doas":
		dst.SawAnyInput = true
		applyPrivilegeShortcut(engine.PrivilegeMethodDoas, "--doas", occ.BoolVal, dst)
		return true, nil
	case "privilege-non-interactive":
		dst.SawAnyInput = true
		dst.NonInteractive = occ.BoolVal
		return true, nil
	case "prompt-password":
		dst.SawAnyInput = true
		dst.PromptPassword = occ.BoolVal
		return true, nil
	case "privilege", "privilege-prompt-pattern", "privilege-user", "privilege-password-ref", "privilege-timeout":
		dst.SawAnyInput = true
		return true, applyPrivilegeValueWithLabel(occ.ID, OccFlagLabel(occ), occ.Value, dst)
	case "sftp-server":
		if !allowSFTPServer {
			return false, nil
		}
		dst.SawAnyInput = true
		return true, applyPrivilegeSFTPServerValue(OccFlagLabel(occ), occ.Value, dst)
	default:
		return false, nil
	}
}

func applyPrivilegeShortcut(method engine.PrivilegeMethod, flagName string, enabled bool, dst *RawPrivilegeFlags) {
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

func rejectBlankPrivilegeFlag(flagLabel, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", raw))
	}
	return nil
}

func applyPrivilegeSFTPServerValue(flagLabel, raw string, dst *RawPrivilegeFlags) error {
	if err := rejectBlankPrivilegeFlag(flagLabel, raw); err != nil {
		return err
	}
	dst.SFTPServerRaw = raw
	return nil
}

func applyPrivilegeValueWithLabel(name, flagLabel, raw string, dst *RawPrivilegeFlags) error {
	switch name {
	case "privilege":
		if err := rejectBlankPrivilegeFlag(flagLabel, raw); err != nil {
			return err
		}
		dst.MethodRaw = raw
	case "privilege-prompt-pattern":
		if err := rejectBlankPrivilegeFlag(flagLabel, raw); err != nil {
			return err
		}
		dst.PromptPattern = raw
	case "privilege-user", "sudo-user":
		if err := rejectBlankPrivilegeFlag(flagLabel, raw); err != nil {
			return err
		}
		dst.TargetUserRaw = raw
	case "privilege-password-ref", "password-ref":
		if err := rejectBlankPrivilegeFlag(flagLabel, raw); err != nil {
			return err
		}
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

func FinalizePrivilegeFlags(in RawPrivilegeFlags) (PrivilegeFlags, error) {
	if in.ShortcutConflictA != "" {
		return PrivilegeFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", in.ShortcutConflictA), i18n.Str("flag_b", in.ShortcutConflictB))
	}
	if in.UseNodeDefault && in.Shortcut.IsValid() {
		return PrivilegeFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--priv"), i18n.Str("flag_b", in.ShortcutFlag))
	}
	if in.UseNodeDefault && strings.TrimSpace(in.MethodRaw) != "" {
		return PrivilegeFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--priv"), i18n.Str("flag_b", "--privilege"))
	}
	if in.Shortcut.IsValid() && strings.TrimSpace(in.MethodRaw) != "" {
		return PrivilegeFlags{}, i18n.EF(ErrUsage, i18n.KeyCLIExecPrivilegeConflict)
	}
	pol, err := resolvePrivilegePolicy(in)
	if err != nil {
		return PrivilegeFlags{}, err
	}
	out := PrivilegeFlags{
		SawAnyInput:    in.SawAnyInput,
		UseNodeDefault: in.UseNodeDefault,
		Shortcut:       in.Shortcut,
		PlainShortcut:  !in.UseNodeDefault && in.Shortcut.IsValid() && strings.TrimSpace(in.MethodRaw) == "" && !in.NonInteractive && in.PromptPattern == "",
		NonInteractive: in.NonInteractive,
		PromptPattern:  in.PromptPattern,
		PasswordRef:    in.PasswordRef,
		PromptPassword: in.PromptPassword,
		Timeout:        in.Timeout,
		Policy:         pol,
	}
	if err := validatePrivilegeModifiers(in, &out); err != nil {
		return PrivilegeFlags{}, err
	}
	return out, nil
}

func resolvePrivilegePolicy(in RawPrivilegeFlags) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if in.UseNodeDefault {
		return BuildOptionalPrivilegePolicy(inventory.PrivilegePolicyAuto.String(), in.NonInteractive, in.PromptPattern)
	}
	if in.Shortcut.IsValid() {
		return BuildOptionalPrivilegePolicy(in.Shortcut.String(), in.NonInteractive, in.PromptPattern)
	}
	if strings.TrimSpace(in.MethodRaw) == "" && in.HasExternalMethod {
		return algebraic.None[inventory.PrivilegePolicy](), nil
	}
	return BuildOptionalPrivilegePolicy(in.MethodRaw, in.NonInteractive, in.PromptPattern)
}

func validatePrivilegeModifiers(raw RawPrivilegeFlags, out *PrivilegeFlags) error {
	if out.PasswordRef.IsSome() && out.PromptPassword {
		return i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--password-ref"), i18n.Str("flag_b", "--prompt-password"))
	}
	if out.PromptPassword && out.NonInteractive {
		return i18n.EF(ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--prompt-password"), i18n.Str("flag_b", "--non-interactive"))
	}
	if strings.TrimSpace(raw.TargetUserRaw) != "" {
		u, err := option.ParseUsername(raw.TargetUserRaw)
		if err != nil {
			return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege-user"), i18n.BoundStr("value", raw.TargetUserRaw))
		}
		out.TargetUser = algebraic.Some(u)
	}
	if err := validatePrivilegeSFTPServer(raw, out); err != nil {
		return err
	}
	return validatePrivilegeModifierActivation(raw.HasExternalMethod, out)
}

func validatePrivilegeModifierActivation(hasExternalMethod bool, out *PrivilegeFlags) error {
	hasMod := out.TargetUser.IsSome() || out.PasswordRef.IsSome() || out.PromptPassword || out.Timeout.IsSome()
	if pol, ok := out.Policy.Get(); ok && pol.Method() == inventory.PrivilegePolicyNone {
		if hasMod || out.SFTPServer.IsSome() {
			return i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--privilege"), i18n.Str("value", "none"))
		}
		return nil
	}
	if !out.IsActive() && !hasExternalMethod && hasMod {
		return i18n.EF(ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "privilege"), i18n.Str("flag", "--privilege"))
	}
	return nil
}

func validatePrivilegeSFTPServer(raw RawPrivilegeFlags, out *PrivilegeFlags) error {
	if strings.TrimSpace(raw.SFTPServerRaw) == "" {
		return nil
	}
	rp, err := pathalg.ParseRemotePath(raw.SFTPServerRaw)
	if err != nil || !rp.IsAbs() || hasSFTPServerUnsafeChars(rp.String()) {
		if err != nil {
			return i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--sftp-server"), i18n.BoundStr("value", raw.SFTPServerRaw))
		}
		return i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--sftp-server"), i18n.BoundStr("value", raw.SFTPServerRaw))
	}
	if !out.IsActive() && !raw.HasExternalMethod {
		return i18n.EF(ErrUsage, i18n.KeyCLISCPPrivilegeRequiredForServer)
	}
	out.SFTPServer = algebraic.Some(rp)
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

func ToTransferPrivilegeOptions(f PrivilegeFlags) engine.TransferPrivilegeOptions {
	if !f.IsActive() {
		if pol, ok := f.Policy.Get(); ok && pol.Method() == inventory.PrivilegePolicyNone {
			return engine.TransferPrivilegeOptions{Policy: f.Policy}
		}
		return engine.TransferPrivilegeOptions{}
	}
	return engine.TransferPrivilegeOptions{
		Policy:         f.Policy,
		UseNodeDefault: f.UseNodeDefault,
		TargetUser:     f.TargetUser,
		PasswordRef:    f.PasswordRef,
		PromptMode:     f.PromptMode(),
		Timeout:        f.Timeout,
		SFTPServerPath: f.SFTPServer,
	}
}

func ToSessionPrivilegeFields(f PrivilegeFlags) SessionPrivilegeFields {
	return SessionPrivilegeFields{
		Policy:         f.Policy,
		UseNodeDefault: f.UseNodeDefault,
		TargetUser:     f.TargetUser,
		PasswordRef:    f.PasswordRef,
		PromptMode:     f.PromptMode(),
		Timeout:        f.Timeout,
	}
}
