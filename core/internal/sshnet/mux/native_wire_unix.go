//go:build unix

package mux

import "github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"

const (
	NativeCNewSession    uint32 = nativemux.CNewSession
	NativeCNewStdioFwd   uint32 = nativemux.CNewStdioFwd
	NativeSExitMessage   uint32 = nativemux.SExitMessage
	NativeSSessionOpened uint32 = nativemux.SSessionOpened
	NativeSTTYAllocFail  uint32 = nativemux.STTYAllocFail
)
