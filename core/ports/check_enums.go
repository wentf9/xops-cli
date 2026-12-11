package ports

const (
	sshfpTypeSHA1Code   uint8 = 1
	sshfpTypeSHA256Code uint8 = 2
)

func inEnumRange[T ~uint8](code, minValid, maxValid T) bool {
	return code >= minValid && code <= maxValid
}

func lookupKeyedName(code uint8, names []string) string {
	if int(code) < len(names) && names[code] != "" {
		return names[code]
	}
	return names[0]
}

func lockModeName(code LockMode) string {
	names := [LockExclusive + 1]string{
		LockModeInvalid: "invalid",
		LockShared:      "shared",
		LockExclusive:   "exclusive",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func hostTrustStatusName(code HostTrustStatus) string {
	names := [HostTrustRevoked + 1]string{
		HostTrustStatusInvalid: "invalid",
		HostTrustTrusted:       "trusted",
		HostTrustUnknown:       "unknown",
		HostTrustMismatch:      "mismatch",
		HostTrustRevoked:       "revoked",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func forwardDirectionName(code ForwardDirection) string {
	names := [ForwardTUN + 1]string{
		ForwardDirectionInvalid: "invalid",
		ForwardLocal:            "local",
		ForwardRemote:           "remote",
		ForwardDynamic:          "dynamic",
		ForwardTUN:              "tun",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func forwardEndpointKindName(code ForwardEndpointKind) string {
	names := [ForwardEndpointUnix + 1]string{
		ForwardEndpointInvalid: "invalid",
		ForwardEndpointTCP:     "tcp",
		ForwardEndpointUnix:    "unix",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func muxControlActionName(code MuxControlAction) string {
	names := [MuxActionChannels + 1]string{
		MuxActionInvalid:  "invalid",
		MuxActionCheck:    "check",
		MuxActionForward:  "forward",
		MuxActionCancel:   "cancel",
		MuxActionExit:     "exit",
		MuxActionStop:     "stop",
		MuxActionProxy:    "proxy",
		MuxActionConnInfo: "conninfo",
		MuxActionChannels: "channels",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func remoteFileTypeName(code RemoteFileType) string {
	names := [RemoteFileOther + 1]string{
		RemoteFileTypeInvalid: "invalid",
		RemoteFileRegular:     "regular",
		RemoteFileDir:         "dir",
		RemoteFileSymlink:     "symlink",
		RemoteFileOther:       "other",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func auditPhaseName(code AuditPhase) string {
	names := [AuditPhaseFinalized + 1]string{
		AuditPhaseInvalid:    "invalid",
		AuditPhaseDenied:     "denied",
		AuditPhaseAuthorized: "authorized",
		AuditPhaseFinalized:  "finalized",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func auditOutcomeName(code AuditOutcome) string {
	names := [AuditOutcomeUnknown + 1]string{
		AuditOutcomeInvalid:        "invalid",
		AuditOutcomePending:        "pending",
		AuditOutcomeDenied:         "denied",
		AuditOutcomeSucceeded:      "succeeded",
		AuditOutcomeFailed:         "failed",
		AuditOutcomeCanceled:       "canceled",
		AuditOutcomeEscalated:      "escalated",
		AuditOutcomeAbortedByCrash: "aborted_by_crash",
		AuditOutcomeUnknown:        "outcome_unknown",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func vaultStateName(code VaultState) string {
	names := [VaultStateUnlocked + 1]string{
		VaultStateInvalid:       "invalid",
		VaultStateUninitialized: "uninitialized",
		VaultStateLocked:        "locked",
		VaultStateUnlocked:      "unlocked",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func vaultUnlockModeName(code VaultUnlockMode) string {
	names := [VaultUnlockModeKeyFile + 1]string{
		VaultUnlockModeInvalid:    "invalid",
		VaultUnlockModePassphrase: "passphrase",
		VaultUnlockModeKeyFile:    "key_file",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func tunModeName(code TUNMode) string {
	names := [TUNModeEthernet + 1]string{
		TUNModeInvalid:      "invalid",
		TUNModePointToPoint: "point_to_point",
		TUNModeEthernet:     "ethernet",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func privilegeMethodName(code PrivilegeMethod) string {
	names := [PrivilegeMethodDoas + 1]string{
		PrivilegeMethodInvalid: "invalid",
		PrivilegeMethodSudo:    "sudo",
		PrivilegeMethodSu:      "su",
		PrivilegeMethodDoas:    "doas",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func privilegeStreamModeName(code PrivilegeStreamMode) string {
	names := [PrivilegeStreamModeCommand + 1]string{
		PrivilegeStreamModeInvalid:          "invalid",
		PrivilegeStreamModeInteractiveShell: "interactive_shell",
		PrivilegeStreamModeSFTPServer:       "sftp_server",
		PrivilegeStreamModeCommand:          "command",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func privilegePromptModeName(code PrivilegePromptMode) string {
	switch code {
	case PrivilegePromptUnset:
		return "unset"
	case PrivilegePromptOnDemand:
		return "auto"
	case PrivilegePromptForce:
		return "force"
	case PrivilegePromptDeny:
		return "deny"
	default:
		return "invalid"
	}
}

func approvalChannelName(code ApprovalChannel) string {
	names := [ApprovalChannelCustom + 1]string{
		ApprovalChannelInvalid:        "invalid",
		ApprovalChannelTTY:            "tty",
		ApprovalChannelMCPElicitation: "mcp_elicitation",
		ApprovalChannelMCPURL:         "mcp_url",
		ApprovalChannelCustom:         "custom",
	}
	return lookupKeyedName(uint8(code), names[:])
}

func approvalDecisionKindName(code ApprovalDecisionKind) string {
	names := [ApprovalDecisionCanceled + 1]string{
		ApprovalDecisionInvalid:  "invalid",
		ApprovalDecisionApproved: "approved",
		ApprovalDecisionDenied:   "denied",
		ApprovalDecisionCanceled: "canceled",
	}
	return lookupKeyedName(uint8(code), names[:])
}
