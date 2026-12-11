package osfsutil

import "github.com/wentf9/xops-cli/core/domain/security"

//xops:opaque
//xops:failclosed
type WindowsACLMode uint8

const (
	WindowsACLInvalid         WindowsACLMode = WindowsACLMode(ACLModeInvalid)
	WindowsACLOwnerOnly       WindowsACLMode = WindowsACLMode(ACLModeOwnerOnly)
	WindowsACLWriteRestricted WindowsACLMode = WindowsACLMode(ACLModeWriteRestricted)
	WindowsACLPipeServerSafe  WindowsACLMode = WindowsACLMode(ACLModePipeServerSafe)
)

type ParsedWindowsACE struct {
	ACEType, ACEFlags    uint8
	Mask                 uint32
	SIDValid, SIDTrusted bool
}

type WindowsACLInput struct {
	Mode                                           WindowsACLMode
	Attrs                                          uint32
	ExpectDir, AllowReparse, OwnerTrusted, HasDACL bool
	ACEs                                           []ParsedWindowsACE
}

func EvaluateWindowsObjectACL(in WindowsACLInput) security.Verdict {
	if !IsValidWindowsACLHeader(uint8(in.Mode), in.Attrs, in.ExpectDir, in.AllowReparse, in.OwnerTrusted, in.HasDACL) {
		return security.VerdictDeny
	}
	for _, ace := range in.ACEs {
		if EvaluateSingleWindowsACE(uint8(in.Mode), in.ExpectDir, ace.ACEType, ace.ACEFlags, ace.Mask, ace.SIDValid, ace.SIDTrusted) != security.VerdictAllow {
			return security.VerdictDeny
		}
	}
	return security.VerdictAllow
}
