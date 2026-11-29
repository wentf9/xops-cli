//go:build unix

package mux

import "github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"

// 原生 OpenSSH PROTOCOL.mux v4 线缆常量（与 nativemux 保持单一事实来源）。
const (
	NativeCNewSession    uint32 = nativemux.CNewSession
	NativeCNewStdioFwd   uint32 = nativemux.CNewStdioFwd
	NativeSExitMessage   uint32 = nativemux.SExitMessage
	NativeSSessionOpened uint32 = nativemux.SSessionOpened
	NativeSTTYAllocFail  uint32 = nativemux.STTYAllocFail
)
