package portscheck

// LockMode 底层连续编码与有效边界常量，由父包 ports.LockMode 单源派生。
const (
	LockModeInvalidCode uint8 = iota
	LockSharedCode
	LockExclusiveCode

	LockModeMinValidCode = LockSharedCode
	LockModeMaxValidCode = LockExclusiveCode
)

// HostTrustStatus 底层连续编码与有效边界常量，由父包 ports.HostTrustStatus 单源派生。
const (
	HostTrustInvalidCode uint8 = iota
	HostTrustTrustedCode
	HostTrustUnknownCode
	HostTrustMismatchCode
	HostTrustRevokedCode

	HostTrustMinValidCode = HostTrustTrustedCode
	HostTrustMaxValidCode = HostTrustRevokedCode
)

// ForwardDirection 底层连续编码与有效边界常量，由父包 ports.ForwardDirection 单源派生。
const (
	ForwardDirInvalidCode uint8 = iota
	ForwardDirLocalCode
	ForwardDirRemoteCode
	ForwardDirDynamicCode
	ForwardDirTUNCode

	ForwardDirMinValidCode = ForwardDirLocalCode
	ForwardDirMaxValidCode = ForwardDirTUNCode
)

// ForwardEndpointKind 底层连续编码与有效边界常量，由父包 ports.ForwardEndpointKind 单源派生。
const (
	ForwardEndInvalidCode uint8 = iota
	ForwardEndTCPCode
	ForwardEndUnixCode

	ForwardEndMinValidCode = ForwardEndTCPCode
	ForwardEndMaxValidCode = ForwardEndUnixCode
)

// MuxControlAction 底层连续编码与有效边界常量，由父包 ports.MuxControlAction 单源派生。
const (
	MuxActionInvalidCode uint8 = iota
	MuxActionCheckCode
	MuxActionForwardCode
	MuxActionCancelCode
	MuxActionExitCode
	MuxActionStopCode
	MuxActionProxyCode
	MuxActionConnInfoCode
	MuxActionChannelsCode

	MuxActionMinValidCode = MuxActionCheckCode
	MuxActionMaxValidCode = MuxActionChannelsCode
)

// RemoteFileType 底层连续编码与有效边界常量，由父包 ports.RemoteFileType 单源派生。
const (
	RemoteFileInvalidCode uint8 = iota
	RemoteFileRegularCode
	RemoteFileDirCode
	RemoteFileSymlinkCode
	RemoteFileOtherCode

	RemoteFileMinValidCode = RemoteFileRegularCode
	RemoteFileMaxValidCode = RemoteFileOtherCode
)

// AuditPhase 底层连续编码与有效边界常量，由父包 ports.AuditPhase 单源派生。
const (
	AuditPhaseInvalidCode uint8 = iota
	AuditPhaseDeniedCode
	AuditPhaseAuthorizedCode
	AuditPhaseFinalizedCode

	AuditPhaseMinValidCode = AuditPhaseDeniedCode
	AuditPhaseMaxValidCode = AuditPhaseFinalizedCode
)

// AuditOutcome 底层连续编码与有效/终态边界常量，由父包 ports.AuditOutcome 单源派生。
const (
	AuditOutcomeInvalidCode uint8 = iota
	AuditOutcomePendingCode
	AuditOutcomeDeniedCode
	AuditOutcomeSucceededCode
	AuditOutcomeFailedCode
	AuditOutcomeCanceledCode
	AuditOutcomeEscalatedCode
	AuditOutcomeAbortedByCrashCode
	AuditOutcomeUnknownCode

	AuditOutcomeMinValidCode   = AuditOutcomePendingCode
	AuditOutcomeMaxValidCode   = AuditOutcomeUnknownCode
	AuditOutcomeFirstFinalCode = AuditOutcomeSucceededCode
	AuditOutcomeLastFinalCode  = AuditOutcomeUnknownCode
)

// VaultState 底层连续编码与有效边界常量，由父包 ports.VaultState 单源派生。
const (
	VaultStateInvalidCode uint8 = iota
	VaultStateUninitializedCode
	VaultStateLockedCode
	VaultStateUnlockedCode

	VaultStateMinValidCode = VaultStateUninitializedCode
	VaultStateMaxValidCode = VaultStateUnlockedCode
)

// VaultUnlockMode 底层连续编码与有效边界常量，由父包 ports.VaultUnlockMode 单源派生。
const (
	VaultUnlockModeInvalidCode uint8 = iota
	VaultUnlockModePassphraseCode
	VaultUnlockModeKeyFileCode

	VaultUnlockModeMinValidCode = VaultUnlockModePassphraseCode
	VaultUnlockModeMaxValidCode = VaultUnlockModeKeyFileCode
)

// TUNMode 底层连续编码与有效边界常量，由父包 ports.TUNMode 单源派生。
const (
	TUNModeInvalidCode uint8 = iota
	TUNModePointToPointCode
	TUNModeEthernetCode

	TUNModeMinValidCode = TUNModePointToPointCode
	TUNModeMaxValidCode = TUNModeEthernetCode
)

// PrivilegeMethod 底层连续编码与有效边界常量，由 portval.PrivilegeMethod 单源派生。
const (
	PrivilegeMethodInvalidCode uint8 = iota
	PrivilegeMethodSudoCode
	PrivilegeMethodSuCode
	PrivilegeMethodDoasCode

	PrivilegeMethodMinValidCode = PrivilegeMethodSudoCode
	PrivilegeMethodMaxValidCode = PrivilegeMethodDoasCode
)

// PrivilegeStreamMode 底层连续编码与有效边界常量，由 portval.PrivilegeStreamMode 单源派生。
const (
	PrivilegeStreamModeInvalidCode uint8 = iota
	PrivilegeStreamModeInteractiveShellCode
	PrivilegeStreamModeSFTPServerCode
	PrivilegeStreamModeCommandCode

	PrivilegeStreamModeMinValidCode = PrivilegeStreamModeInteractiveShellCode
	PrivilegeStreamModeMaxValidCode = PrivilegeStreamModeCommandCode
)

// PrivilegePromptMode 底层连续编码与有效边界常量，由 portval.PrivilegePromptMode 单源派生。
const (
	PrivilegePromptUnsetCode uint8 = iota
	PrivilegePromptOnDemandCode
	PrivilegePromptForceCode
	PrivilegePromptDenyCode

	PrivilegePromptMinValidCode = PrivilegePromptOnDemandCode
	PrivilegePromptMaxValidCode = PrivilegePromptDenyCode
)

// SSHFPType 底层连续编码（RFC 4255 / RFC 6594：1=SHA-1，2=SHA-256），供 DNS SSHFP 摘要长度校验使用。
const (
	SSHFPTypeInvalidCode uint8 = iota
	SSHFPTypeSHA1Code
	SSHFPTypeSHA256Code

	SSHFPTypeMinValidCode = SSHFPTypeSHA1Code
	SSHFPTypeMaxValidCode = SSHFPTypeSHA256Code
)

// InEnumRange 判断枚举底层码是否落在闭区间 [minValid, maxValid] 内。
func InEnumRange(code, minValid, maxValid uint8) bool {
	return code >= minValid && code <= maxValid
}

func lookupKeyedName(code uint8, names []string) string {
	if int(code) < len(names) && names[code] != "" {
		return names[code]
	}
	return names[0]
}

// LockModeName 返回 LockMode 底层编码对应的规范小写名称。
func LockModeName(code uint8) string {
	names := [LockModeMaxValidCode + 1]string{
		LockModeInvalidCode: "invalid",
		LockSharedCode:      "shared",
		LockExclusiveCode:   "exclusive",
	}
	return lookupKeyedName(code, names[:])
}

// HostTrustStatusName 返回 HostTrustStatus 底层编码对应的规范小写名称。
func HostTrustStatusName(code uint8) string {
	names := [HostTrustMaxValidCode + 1]string{
		HostTrustInvalidCode:  "invalid",
		HostTrustTrustedCode:  "trusted",
		HostTrustUnknownCode:  "unknown",
		HostTrustMismatchCode: "mismatch",
		HostTrustRevokedCode:  "revoked",
	}
	return lookupKeyedName(code, names[:])
}

// ForwardDirectionName 返回 ForwardDirection 底层编码对应的规范小写名称。
func ForwardDirectionName(code uint8) string {
	names := [ForwardDirMaxValidCode + 1]string{
		ForwardDirInvalidCode: "invalid",
		ForwardDirLocalCode:   "local",
		ForwardDirRemoteCode:  "remote",
		ForwardDirDynamicCode: "dynamic",
		ForwardDirTUNCode:     "tun",
	}
	return lookupKeyedName(code, names[:])
}

// ForwardEndpointKindName 返回 ForwardEndpointKind 底层编码对应的规范小写名称。
func ForwardEndpointKindName(code uint8) string {
	names := [ForwardEndMaxValidCode + 1]string{
		ForwardEndInvalidCode: "invalid",
		ForwardEndTCPCode:     "tcp",
		ForwardEndUnixCode:    "unix",
	}
	return lookupKeyedName(code, names[:])
}

// MuxControlActionName 返回 MuxControlAction 底层编码对应的规范小写名称。
func MuxControlActionName(code uint8) string {
	names := [MuxActionMaxValidCode + 1]string{
		MuxActionInvalidCode:  "invalid",
		MuxActionCheckCode:    "check",
		MuxActionForwardCode:  "forward",
		MuxActionCancelCode:   "cancel",
		MuxActionExitCode:     "exit",
		MuxActionStopCode:     "stop",
		MuxActionProxyCode:    "proxy",
		MuxActionConnInfoCode: "conninfo",
		MuxActionChannelsCode: "channels",
	}
	return lookupKeyedName(code, names[:])
}

// RemoteFileTypeName 返回 RemoteFileType 底层编码对应的规范小写名称。
func RemoteFileTypeName(code uint8) string {
	names := [RemoteFileMaxValidCode + 1]string{
		RemoteFileInvalidCode: "invalid",
		RemoteFileRegularCode: "regular",
		RemoteFileDirCode:     "dir",
		RemoteFileSymlinkCode: "symlink",
		RemoteFileOtherCode:   "other",
	}
	return lookupKeyedName(code, names[:])
}

// AuditPhaseName 返回 AuditPhase 底层编码对应的规范小写名称。
func AuditPhaseName(code uint8) string {
	names := [AuditPhaseMaxValidCode + 1]string{
		AuditPhaseInvalidCode:    "invalid",
		AuditPhaseDeniedCode:     "denied",
		AuditPhaseAuthorizedCode: "authorized",
		AuditPhaseFinalizedCode:  "finalized",
	}
	return lookupKeyedName(code, names[:])
}

// AuditOutcomeName 返回 AuditOutcome 底层编码对应的规范小写名称。
func AuditOutcomeName(code uint8) string {
	names := [AuditOutcomeMaxValidCode + 1]string{
		AuditOutcomeInvalidCode:        "invalid",
		AuditOutcomePendingCode:        "pending",
		AuditOutcomeDeniedCode:         "denied",
		AuditOutcomeSucceededCode:      "succeeded",
		AuditOutcomeFailedCode:         "failed",
		AuditOutcomeCanceledCode:       "canceled",
		AuditOutcomeEscalatedCode:      "escalated",
		AuditOutcomeAbortedByCrashCode: "aborted_by_crash",
		AuditOutcomeUnknownCode:        "outcome_unknown",
	}
	return lookupKeyedName(code, names[:])
}

// VaultStateName 返回 VaultState 底层编码对应的规范小写名称。
func VaultStateName(code uint8) string {
	names := [VaultStateMaxValidCode + 1]string{
		VaultStateInvalidCode:       "invalid",
		VaultStateUninitializedCode: "uninitialized",
		VaultStateLockedCode:        "locked",
		VaultStateUnlockedCode:      "unlocked",
	}
	return lookupKeyedName(code, names[:])
}

// VaultUnlockModeName 返回 VaultUnlockMode 底层编码对应的规范小写名称。
func VaultUnlockModeName(code uint8) string {
	names := [VaultUnlockModeMaxValidCode + 1]string{
		VaultUnlockModeInvalidCode:    "invalid",
		VaultUnlockModePassphraseCode: "passphrase",
		VaultUnlockModeKeyFileCode:    "key_file",
	}
	return lookupKeyedName(code, names[:])
}

// TUNModeName 返回 TUNMode 底层编码对应的规范小写名称。
func TUNModeName(code uint8) string {
	names := [TUNModeMaxValidCode + 1]string{
		TUNModeInvalidCode:      "invalid",
		TUNModePointToPointCode: "point_to_point",
		TUNModeEthernetCode:     "ethernet",
	}
	return lookupKeyedName(code, names[:])
}

// PrivilegeMethodName 返回 PrivilegeMethod 底层编码对应的规范小写名称。
func PrivilegeMethodName(code uint8) string {
	names := [PrivilegeMethodMaxValidCode + 1]string{
		PrivilegeMethodInvalidCode: "invalid",
		PrivilegeMethodSudoCode:    "sudo",
		PrivilegeMethodSuCode:      "su",
		PrivilegeMethodDoasCode:    "doas",
	}
	return lookupKeyedName(code, names[:])
}

// PrivilegeStreamModeName 返回 PrivilegeStreamMode 底层编码对应的规范小写名称。
func PrivilegeStreamModeName(code uint8) string {
	names := [PrivilegeStreamModeMaxValidCode + 1]string{
		PrivilegeStreamModeInvalidCode:          "invalid",
		PrivilegeStreamModeInteractiveShellCode: "interactive_shell",
		PrivilegeStreamModeSFTPServerCode:       "sftp_server",
		PrivilegeStreamModeCommandCode:          "command",
	}
	return lookupKeyedName(code, names[:])
}

// PrivilegePromptModeName 返回 PrivilegePromptMode 底层编码对应的规范小写名称；
// 零值返回 "unset"，越界非法值返回 "invalid"。
func PrivilegePromptModeName(code uint8) string {
	switch code {
	case PrivilegePromptUnsetCode:
		return "unset"
	case PrivilegePromptOnDemandCode:
		return "auto"
	case PrivilegePromptForceCode:
		return "force"
	case PrivilegePromptDenyCode:
		return "deny"
	default:
		return "invalid"
	}
}
