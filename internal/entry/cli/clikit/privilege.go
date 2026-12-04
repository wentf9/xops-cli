package clikit

import (
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
)

// PrivilegeFlags 聚合 ssh / exec / scp / sftp 共享的统一提权命令行选项及定型结果（ADR-020）。
type PrivilegeFlags = optkit.PrivilegeFlags

// SessionPrivilegeFields 封装面向 InteractiveSSH / ExplicitSSHSession / BatchExec 的统一提权字段投影。
type SessionPrivilegeFields = optkit.SessionPrivilegeFields

// ApplyPrivilegeOccurrence 按单个 cliflag.Occurrence 单趟回放统一提权标志族及可选 --sftp-server。
func ApplyPrivilegeOccurrence(occ cliflag.Occurrence, dst *PrivilegeFlags, allowSFTPServer bool) (bool, error) {
	return optkit.ApplyPrivilegeOccurrence(occ, dst, allowSFTPServer)
}

// ParsePrivilegeLongFlag 解析统一提权长选项族及可选 --sftp-server。
func ParsePrivilegeLongFlag(
	cur *FlagCursor,
	name, inlineVal string,
	hasEq bool,
	dst *PrivilegeFlags,
	allowSFTPServer bool,
) (bool, error) {
	return optkit.ParsePrivilegeLongFlag(cur, name, inlineVal, hasEq, dst, allowSFTPServer)
}

// FinalizePrivilegeFlags 对解析完成的 PrivilegeFlags 执行互斥、用户名、口令源与 --sftp-server 校验并定型。
func FinalizePrivilegeFlags(in PrivilegeFlags) (PrivilegeFlags, error) {
	return optkit.FinalizePrivilegeFlags(in)
}

// ToTransferPrivilegeOptions 将定型后的 PrivilegeFlags 投影为 engine.TransferPrivilegeOptions。
func ToTransferPrivilegeOptions(f PrivilegeFlags) engine.TransferPrivilegeOptions {
	return optkit.ToTransferPrivilegeOptions(f)
}

// ToSessionPrivilegeFields 将定型后的 PrivilegeFlags 投影为 SSH 会话与批量执行共享的提权字段组。
func ToSessionPrivilegeFields(f PrivilegeFlags) SessionPrivilegeFields {
	return optkit.ToSessionPrivilegeFields(f)
}

// PromptModeFromBool 将命令行显式询问提权密码开关投影为 engine.PrivilegePromptMode（启用时为 Force，否则为 Unset）。
func PromptModeFromBool(force bool) engine.PrivilegePromptMode {
	return optkit.PromptModeFromBool(force)
}
