package portscheck

import (
	"regexp"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

// ValidatePrivilegeStreamRequestFields 校验提权流请求参数（ADR-020）：
//   - method/mode 必须有效；可选 targetUser 有效；可选 timeout 严格为正；
//   - outerDialect 允许零值（默认继承 POSIX）或有效 LaunchDialect；
//   - PromptPattern 仅限 su/doas 且为 1..256B 合法 RE2；
//   - SFTPServerPath 仅限 SFTPServer 模式，须为有效绝对 RemotePath 且禁止空白与 Shell 元字符；
//   - Command 仅限 Command 模式，须为有效非脚本 CommandPlan；InteractiveShell 与 SFTPServer 禁止携带 Command。
func ValidatePrivilegeStreamRequestFields(
	methodCode uint8,
	methodValid bool,
	modeCode uint8,
	modeValid bool,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	promptPattern algebraic.Option[string],
	sftpServerPath algebraic.Option[pathalg.RemotePath],
	command algebraic.Option[execution.CommandPlan],
	outerDialect execution.LaunchDialect,
	baseErr error,
) error {
	if err := validatePrivStreamBase(methodValid, modeValid, targetUser, timeout, outerDialect, baseErr); err != nil {
		return err
	}
	if err := validatePrivPromptPattern(methodCode, promptPattern, baseErr); err != nil {
		return err
	}
	if err := validateSFTPServerPath(modeCode, sftpServerPath, baseErr); err != nil {
		return err
	}
	return validatePrivStreamCommand(modeCode, command, baseErr)
}

func validatePrivStreamBase(
	methodValid, modeValid bool,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	outerDialect execution.LaunchDialect,
	baseErr error,
) error {
	u, hasU := targetUser.Get()
	d, hasD := timeout.Get()
	dialectOK := outerDialect == execution.DialectUnknown || outerDialect.IsValid()
	if !methodValid || !modeValid || !dialectOK || (hasU && !u.IsValid()) || (hasD && !d.IsPositive()) {
		return FieldErr(baseErr, "privilege_stream_request")
	}
	return nil
}

func validatePrivPromptPattern(methodCode uint8, promptPattern algebraic.Option[string], baseErr error) error {
	pat, hasP := promptPattern.Get()
	if !hasP {
		return nil
	}
	if methodCode == PrivilegeMethodSudoCode {
		return domi18n.EF(baseErr, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
	}
	if len(pat) == 0 || len(pat) > MaxPromptPatternBytes || HasForbiddenControl(pat) {
		return domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "prompt_pattern"))
	}
	if _, err := regexp.Compile(pat); err != nil {
		return domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
	}
	return nil
}

func validateSFTPServerPath(modeCode uint8, sftpPath algebraic.Option[pathalg.RemotePath], baseErr error) error {
	p, hasP := sftpPath.Get()
	if !hasP {
		return nil
	}
	if modeCode != PrivilegeStreamModeSFTPServerCode {
		return domi18n.EF(baseErr, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sftp_server_path"))
	}
	if !p.IsValid() || !p.IsAbs() {
		return FieldErr(baseErr, "sftp_server_path")
	}
	if HasSFTPPathUnsafeChars(p.String()) {
		return domi18n.EF(baseErr, domi18n.KeyPortsSFTPPathUnsafeChars)
	}
	return nil
}

// HasSFTPPathUnsafeChars 检查 sftp-server 远端路径是否包含空白、控制字符或 Shell 元字符。
func HasSFTPPathUnsafeChars(raw string) bool {
	const meta = ";|&$`><\"'\\(){}[]*?~!#"
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || strings.IndexByte(meta, c) >= 0 {
			return true
		}
	}
	return false
}

func validatePrivStreamCommand(modeCode uint8, command algebraic.Option[execution.CommandPlan], baseErr error) error {
	cmd, hasCmd := command.Get()
	if modeCode != PrivilegeStreamModeCommandCode {
		if hasCmd {
			return domi18n.EF(baseErr, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_stream_command"))
		}
		return nil
	}
	if !hasCmd {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "command"))
	}
	if !cmd.IsValid() || cmd.Kind() == execution.PlanKindScript {
		return FieldErr(baseErr, "command")
	}
	return nil
}

func isValidPrivStreamCommand(modeCode uint8, command algebraic.Option[execution.CommandPlan]) bool {
	cmd, hasCmd := command.Get()
	if modeCode == PrivilegeStreamModeCommandCode {
		return hasCmd && cmd.IsValid() && cmd.Kind() != execution.PlanKindScript
	}
	return !hasCmd
}

// IsValidPrivilegeStreamFields 核验 PrivilegeStreamRequest 结构体不变量。
func IsValidPrivilegeStreamFields(
	valid bool,
	methodCode uint8,
	methodValid bool,
	modeCode uint8,
	modeValid bool,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	promptPattern algebraic.Option[string],
	sftpServerPath algebraic.Option[pathalg.RemotePath],
	command algebraic.Option[execution.CommandPlan],
	outerDialect execution.LaunchDialect,
) bool {
	if !valid || !methodValid || !modeValid {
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
	if promptPattern.IsSome() && methodCode == PrivilegeMethodSudoCode {
		return false
	}
	if p, ok := sftpServerPath.Get(); ok {
		if modeCode != PrivilegeStreamModeSFTPServerCode || !p.IsValid() || !p.IsAbs() || HasSFTPPathUnsafeChars(p.String()) {
			return false
		}
	}
	return isValidPrivStreamCommand(modeCode, command)
}

// ValidateVaultKDFParams 校验 Argon2id KDF 三元组参数必须全部严格为正整数。
func ValidateVaultKDFParams(timeCost, memoryKiB uint32, threads uint8, baseErr error) error {
	if timeCost == 0 || memoryKiB == 0 || threads == 0 {
		return FieldErr(baseErr, "vault_kdf_params")
	}
	return nil
}

// ValidateOptionalASCIIToken 校验可选 ASCII 标识符（空串放行，非空须满足长度与令牌字符边界）。
func ValidateOptionalASCIIToken(raw, field string, baseErr error) error {
	if raw == "" {
		return nil
	}
	if !IsValidASCIIToken(raw, MaxTokenLen) {
		return FieldErr(baseErr, field)
	}
	return nil
}

// ValidateVaultLocalDir 校验 Vault Clone/Restore 使用的本地目录路径（有效且非文件系统根）。
func ValidateVaultLocalDir(dir pathalg.LocalDir, field string, baseErr error) error {
	if !dir.IsValid() || IsFilesystemRootLocalDir(dir) {
		return FieldErr(baseErr, field)
	}
	return nil
}
