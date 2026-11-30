package osfsutil

import "github.com/wentf9/xops-cli/core/domain/security"

// WindowsACLMode 区分 Windows DACL 安全评估策略；零值 WindowsACLInvalid 严格失败关闭。
// 父包 osfs 经类型别名 osfs.WindowsACLMode 原样对外导出。
//
//xops:opaque
//xops:failclosed
type WindowsACLMode uint8

const (
	WindowsACLInvalid         WindowsACLMode = WindowsACLMode(ACLModeInvalid)         // 无效评估模式（零值失败关闭）
	WindowsACLOwnerOnly       WindowsACLMode = WindowsACLMode(ACLModeOwnerOnly)       // 仅受信任所有者/系统主体可访问
	WindowsACLWriteRestricted WindowsACLMode = WindowsACLMode(ACLModeWriteRestricted) // 严禁非受信任主体具备写/删/改权位
	WindowsACLPipeServerSafe  WindowsACLMode = WindowsACLMode(ACLModePipeServerSafe)  // 命名管道服务端：阻断非受信任主体抢注实例/改权限，放行合法双工 FILE_WRITE_DATA
)

// ParsedWindowsACE 表示从 Windows DACL 解码出的单条 ACE 纯数学视图。
type ParsedWindowsACE struct {
	ACEType, ACEFlags    uint8
	Mask                 uint32
	SIDValid, SIDTrusted bool
}

// WindowsACLInput 封装待评估 Windows 对象的属性与解析后 DACL 信息。
type WindowsACLInput struct {
	Mode                                           WindowsACLMode
	Attrs                                          uint32
	ExpectDir, AllowReparse, OwnerTrusted, HasDACL bool
	ACEs                                           []ParsedWindowsACE
}

// EvaluateWindowsObjectACL 以失败关闭交半格语义评估 Windows 对象属性与 DACL 安全性（INV-A4 / INV-E1）。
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
