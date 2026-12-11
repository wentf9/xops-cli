//go:build windows

package wincred

import (
	"bytes"
	"errors"
	"runtime"
	"unsafe"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/windows"
)

const (
	credTypeGeneric         uint32 = 1
	credPersistLocalMachine uint32 = 2
	winErrNotFound                 = windows.Errno(1168)
	winErrNoLogonSession           = windows.Errno(1312)
	winErrAccessDenied             = windows.Errno(5)
	maxWinCredBlobBytes            = 2560 // Windows Generic Credential 推荐上限
)

type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

const (
	winCredPtrSize              = unsafe.Sizeof(uintptr(0))
	winCredExpectedSize         = 24 + 7*winCredPtrSize
	winCredExpectedFlagsOff     = uintptr(0)
	winCredExpectedTypeOff      = uintptr(4)
	winCredExpectedTargetOff    = uintptr(8)
	winCredExpectedCommentOff   = 8 + winCredPtrSize
	winCredExpectedLastWriteOff = 8 + 2*winCredPtrSize
	winCredExpectedBlobSizeOff  = 16 + 2*winCredPtrSize
	winCredExpectedBlobOff      = 16 + 3*winCredPtrSize
	winCredExpectedPersistOff   = 16 + 4*winCredPtrSize
	winCredExpectedAttrCountOff = 20 + 4*winCredPtrSize
	winCredExpectedAttrsOff     = 24 + 4*winCredPtrSize
	winCredExpectedAliasOff     = 24 + 5*winCredPtrSize
	winCredExpectedUserOff      = 24 + 6*winCredPtrSize
)

const (
	_ uintptr = unsafe.Sizeof(credentialW{}) - winCredExpectedSize
	_ uintptr = winCredExpectedSize - unsafe.Sizeof(credentialW{})
	_ uintptr = unsafe.Offsetof(credentialW{}.Flags) - winCredExpectedFlagsOff
	_ uintptr = winCredExpectedFlagsOff - unsafe.Offsetof(credentialW{}.Flags)
	_ uintptr = unsafe.Offsetof(credentialW{}.Type) - winCredExpectedTypeOff
	_ uintptr = winCredExpectedTypeOff - unsafe.Offsetof(credentialW{}.Type)
	_ uintptr = unsafe.Offsetof(credentialW{}.TargetName) - winCredExpectedTargetOff
	_ uintptr = winCredExpectedTargetOff - unsafe.Offsetof(credentialW{}.TargetName)
	_ uintptr = unsafe.Offsetof(credentialW{}.Comment) - winCredExpectedCommentOff
	_ uintptr = winCredExpectedCommentOff - unsafe.Offsetof(credentialW{}.Comment)
	_ uintptr = unsafe.Offsetof(credentialW{}.LastWritten) - winCredExpectedLastWriteOff
	_ uintptr = winCredExpectedLastWriteOff - unsafe.Offsetof(credentialW{}.LastWritten)
	_ uintptr = unsafe.Offsetof(credentialW{}.CredentialBlobSize) - winCredExpectedBlobSizeOff
	_ uintptr = winCredExpectedBlobSizeOff - unsafe.Offsetof(credentialW{}.CredentialBlobSize)
	_ uintptr = unsafe.Offsetof(credentialW{}.CredentialBlob) - winCredExpectedBlobOff
	_ uintptr = winCredExpectedBlobOff - unsafe.Offsetof(credentialW{}.CredentialBlob)
	_ uintptr = unsafe.Offsetof(credentialW{}.Persist) - winCredExpectedPersistOff
	_ uintptr = winCredExpectedPersistOff - unsafe.Offsetof(credentialW{}.Persist)
	_ uintptr = unsafe.Offsetof(credentialW{}.AttributeCount) - winCredExpectedAttrCountOff
	_ uintptr = winCredExpectedAttrCountOff - unsafe.Offsetof(credentialW{}.AttributeCount)
	_ uintptr = unsafe.Offsetof(credentialW{}.Attributes) - winCredExpectedAttrsOff
	_ uintptr = winCredExpectedAttrsOff - unsafe.Offsetof(credentialW{}.Attributes)
	_ uintptr = unsafe.Offsetof(credentialW{}.TargetAlias) - winCredExpectedAliasOff
	_ uintptr = winCredExpectedAliasOff - unsafe.Offsetof(credentialW{}.TargetAlias)
	_ uintptr = unsafe.Offsetof(credentialW{}.UserName) - winCredExpectedUserOff
	_ uintptr = winCredExpectedUserOff - unsafe.Offsetof(credentialW{}.UserName)
)

type winAdvapi32Backend struct {
	dll         *windows.LazyDLL
	credReadW   *windows.LazyProc
	credWriteW  *windows.LazyProc
	credDeleteW *windows.LazyProc
	credFree    *windows.LazyProc
}

func newPlatformBackend() Backend {
	dll := windows.NewLazySystemDLL("advapi32.dll")
	return &winAdvapi32Backend{
		dll:         dll,
		credReadW:   dll.NewProc("CredReadW"),
		credWriteW:  dll.NewProc("CredWriteW"),
		credDeleteW: dll.NewProc("CredDeleteW"),
		credFree:    dll.NewProc("CredFree"),
	}
}

func (b *winAdvapi32Backend) Read(target string) ([]byte, error) {
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	var credPtr *credentialW
	r1, _, lastErr := b.credReadW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	runtime.KeepAlive(targetPtr)
	if r1 == 0 {
		return nil, mapWinCredError(lastErr)
	}
	defer func() {
		_, _, _ = b.credFree.Call(uintptr(unsafe.Pointer(credPtr)))
	}()
	if credPtr == nil || credPtr.CredentialBlobSize == 0 || credPtr.CredentialBlob == nil {
		return []byte{}, nil
	}
	src := unsafe.Slice(credPtr.CredentialBlob, credPtr.CredentialBlobSize)
	out := make([]byte, len(src))
	copy(out, src)
	clear(src)
	return out, nil
}

func (b *winAdvapi32Backend) Write(target, user string, box *secret.SecretBox) error {
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	userPtr, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return box.Use(func(plain []byte) error {
		if len(plain) > maxWinCredBlobBytes {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", maxWinCredBlobBytes))
		}
		localBlob := bytes.Clone(plain)
		defer clear(localBlob)
		var cred credentialW
		cred.Type = credTypeGeneric
		cred.TargetName = targetPtr
		cred.UserName = userPtr
		cred.Persist = credPersistLocalMachine
		cred.CredentialBlobSize = uint32(len(localBlob))
		if len(localBlob) > 0 {
			cred.CredentialBlob = &localBlob[0]
		}
		r1, _, lastErr := b.credWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
		runtime.KeepAlive(targetPtr)
		runtime.KeepAlive(userPtr)
		runtime.KeepAlive(&cred)
		runtime.KeepAlive(localBlob)
		if r1 == 0 {
			return mapWinCredError(lastErr)
		}
		return nil
	})
}

func (b *winAdvapi32Backend) Delete(target string) error {
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	r1, _, lastErr := b.credDeleteW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
	)
	runtime.KeepAlive(targetPtr)
	if r1 == 0 {
		return mapWinCredError(lastErr)
	}
	return nil
}

func mapWinCredError(err error) error {
	if errno, ok := errors.AsType[windows.Errno](err); ok {
		switch errno {
		case winErrNotFound:
			return ports.ErrSecretNotFound
		case winErrNoLogonSession:
			return ports.ErrVaultLocked
		case winErrAccessDenied:
			return ports.ErrPermissionDenied
		}
	}
	return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultWinCredCallFailed)
}
