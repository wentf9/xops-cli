package ports

import (
	"regexp"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func validatePrivilegeStreamRequestFields(
	method PrivilegeMethod,
	mode PrivilegeStreamMode,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	promptPattern algebraic.Option[string],
	sftpServerPath algebraic.Option[pathalg.RemotePath],
	command algebraic.Option[execution.CommandPlan],
	outerDialect execution.LaunchDialect,
) error {
	if err := validatePrivStreamBase(method.IsValid(), mode.IsValid(), targetUser, timeout, outerDialect); err != nil {
		return err
	}
	if err := validatePrivPromptPattern(method, promptPattern); err != nil {
		return err
	}
	if err := validateSFTPServerPath(mode, sftpServerPath); err != nil {
		return err
	}
	return validatePrivStreamCommand(mode, command)
}

func validatePrivStreamBase(
	methodValid, modeValid bool,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	outerDialect execution.LaunchDialect,
) error {
	u, hasU := targetUser.Get()
	d, hasD := timeout.Get()
	dialectOK := outerDialect == execution.DialectUnknown || outerDialect.IsValid()
	if !methodValid || !modeValid || !dialectOK || (hasU && !u.IsValid()) || (hasD && !d.IsPositive()) {
		return fieldErr(ErrInvalidArgument, "privilege_stream_request")
	}
	return nil
}

func validatePrivPromptPattern(method PrivilegeMethod, promptPattern algebraic.Option[string]) error {
	pat, hasP := promptPattern.Get()
	if !hasP {
		return nil
	}
	if method == PrivilegeMethodSudo {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
	}
	if len(pat) == 0 || len(pat) > maxPromptPatternBytes || hasForbiddenControl(pat) {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "prompt_pattern"))
	}
	if _, err := regexp.Compile(pat); err != nil {
		return domi18n.WrapS(ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
	}
	return nil
}

func validateSFTPServerPath(mode PrivilegeStreamMode, sftpPath algebraic.Option[pathalg.RemotePath]) error {
	p, hasP := sftpPath.Get()
	if !hasP {
		return nil
	}
	if mode != PrivilegeStreamModeSFTPServer {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sftp_server_path"))
	}
	if !p.IsValid() || !p.IsAbs() {
		return fieldErr(ErrInvalidArgument, "sftp_server_path")
	}
	if hasSFTPPathUnsafeChars(p.String()) {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyPortsSFTPPathUnsafeChars)
	}
	return nil
}

func hasSFTPPathUnsafeChars(raw string) bool {
	const meta = ";|&$`><\"'\\(){}[]*?~!#"
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || strings.IndexByte(meta, c) >= 0 {
			return true
		}
	}
	return false
}

func validatePrivStreamCommand(mode PrivilegeStreamMode, command algebraic.Option[execution.CommandPlan]) error {
	cmd, hasCmd := command.Get()
	if mode != PrivilegeStreamModeCommand {
		if hasCmd {
			return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_stream_command"))
		}
		return nil
	}
	if !hasCmd {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "command"))
	}
	if !cmd.IsValid() || cmd.Kind() == execution.PlanKindScript {
		return fieldErr(ErrInvalidArgument, "command")
	}
	return nil
}

func isValidPrivStreamCommand(mode PrivilegeStreamMode, command algebraic.Option[execution.CommandPlan]) bool {
	cmd, hasCmd := command.Get()
	if mode == PrivilegeStreamModeCommand {
		return hasCmd && cmd.IsValid() && cmd.Kind() != execution.PlanKindScript
	}
	return !hasCmd
}

func isValidPrivilegeStreamFields(
	valid bool,
	method PrivilegeMethod,
	mode PrivilegeStreamMode,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	promptPattern algebraic.Option[string],
	sftpServerPath algebraic.Option[pathalg.RemotePath],
	command algebraic.Option[execution.CommandPlan],
	outerDialect execution.LaunchDialect,
) bool {
	if !valid || !method.IsValid() || !mode.IsValid() {
		return false
	}
	if outerDialect != execution.DialectUnknown && !outerDialect.IsValid() {
		return false
	}
	if u, ok := targetUser.Get(); ok && !u.IsValid() {
		return false
	}
	if d, ok := timeout.Get(); ok && !d.IsPositive() {
		return false
	}
	if promptPattern.IsSome() && method == PrivilegeMethodSudo {
		return false
	}
	if p, ok := sftpServerPath.Get(); ok {
		if mode != PrivilegeStreamModeSFTPServer || !p.IsValid() || !p.IsAbs() || hasSFTPPathUnsafeChars(p.String()) {
			return false
		}
	}
	return isValidPrivStreamCommand(mode, command)
}

func validateVaultKDFParams(timeCost, memoryKiB uint32, threads uint8) error {
	if timeCost == 0 || memoryKiB == 0 || threads == 0 {
		return fieldErr(ErrInvalidArgument, "vault_kdf_params")
	}
	return nil
}

func validateOptionalASCIIToken(raw, field string) error {
	if raw == "" {
		return nil
	}
	if !isValidASCIIToken(raw, maxPortTokenLen) {
		return fieldErr(ErrInvalidArgument, field)
	}
	return nil
}

func validateVaultLocalDir(dir pathalg.LocalDir, field string) error {
	if !dir.IsValid() || isFilesystemRootLocalDir(dir) {
		return fieldErr(ErrInvalidArgument, field)
	}
	return nil
}
