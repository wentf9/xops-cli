//go:build darwin

package keychain

import (
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	securityFrameworkPath       = "/System/Library/Frameworks/Security.framework/Security"
	coreFoundationFrameworkPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
)

type darwinSecurityBackend struct {
	once      sync.Once
	loadErr   error
	symSetUI  uintptr
	symFind   uintptr
	symAdd    uintptr
	symModify uintptr
	symDelete uintptr
	symFree   uintptr
	symCFRel  uintptr
}

func newPlatformBackend() Backend {
	return &darwinSecurityBackend{}
}

func (b *darwinSecurityBackend) ensureLoaded() error {
	b.once.Do(func() {
		secLib, err := purego.Dlopen(securityFrameworkPath, purego.RTLD_LAZY|purego.RTLD_LOCAL)
		if err != nil {
			b.loadErr = i18n.WrapS(ports.ErrUnsupported, err, i18n.KeyHostVaultKeychainLoadFramework, i18n.Str("framework", "Security.framework"))
			return
		}
		cfLib, err := purego.Dlopen(coreFoundationFrameworkPath, purego.RTLD_LAZY|purego.RTLD_LOCAL)
		if err != nil {
			b.loadErr = i18n.WrapS(ports.ErrUnsupported, err, i18n.KeyHostVaultKeychainLoadFramework, i18n.Str("framework", "CoreFoundation.framework"))
			return
		}
		b.loadErr = b.resolveSymbols(secLib, cfLib)
	})
	return b.loadErr
}

func (b *darwinSecurityBackend) resolveSymbols(secLib, cfLib uintptr) error {
	targets := []struct {
		lib  uintptr
		name string
		dst  *uintptr
	}{
		{secLib, "SecKeychainSetUserInteractionAllowed", &b.symSetUI},
		{secLib, "SecKeychainFindGenericPassword", &b.symFind},
		{secLib, "SecKeychainAddGenericPassword", &b.symAdd},
		{secLib, "SecKeychainItemModifyAttributesAndData", &b.symModify},
		{secLib, "SecKeychainItemDelete", &b.symDelete},
		{secLib, "SecKeychainItemFreeContent", &b.symFree},
		{cfLib, "CFRelease", &b.symCFRel},
	}
	for _, t := range targets {
		sym, err := purego.Dlsym(t.lib, t.name)
		if err != nil || sym == 0 {
			return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultKeychainResolveSymbol, i18n.Str("symbol", t.name))
		}
		*t.dst = sym
	}
	// 无头环境下禁用系统钥匙串 GUI 弹窗，确保锁定态或 ACL/CDHash 变更严格失败关闭。
	_, _, _ = purego.SyscallN(b.symSetUI, 0)
	return nil
}

func (b *darwinSecurityBackend) ProbeReadOnly(service, account string) error {
	if err := b.ensureLoaded(); err != nil {
		return err
	}
	_, _, _ = purego.SyscallN(b.symSetUI, 0)
	svcBytes := []byte(service)
	acctBytes := []byte(account)
	var pwdLen uint32
	var pwdPtr unsafe.Pointer
	var itemRef uintptr
	r1, _, _ := purego.SyscallN(
		b.symFind,
		0,
		uintptr(len(svcBytes)),
		uintptr(sliceUnsafePtr(svcBytes)),
		uintptr(len(acctBytes)),
		uintptr(sliceUnsafePtr(acctBytes)),
		uintptr(unsafe.Pointer(&pwdLen)),
		uintptr(unsafe.Pointer(&pwdPtr)),
		uintptr(unsafe.Pointer(&itemRef)),
	)
	runtime.KeepAlive(svcBytes)
	runtime.KeepAlive(acctBytes)
	if itemRef != 0 {
		defer func() { _, _, _ = purego.SyscallN(b.symCFRel, itemRef) }()
	}
	if pwdPtr != nil {
		defer func() {
			if pwdLen > 0 {
				clear(unsafe.Slice((*byte)(pwdPtr), pwdLen))
			}
			_, _, _ = purego.SyscallN(b.symFree, 0, uintptr(pwdPtr))
		}()
	}
	return MapOSStatus(int32(r1))
}

func (b *darwinSecurityBackend) Read(service, account string) ([]byte, error) {
	if err := b.ensureLoaded(); err != nil {
		return nil, err
	}
	_, _, _ = purego.SyscallN(b.symSetUI, 0)
	svcBytes := []byte(service)
	acctBytes := []byte(account)
	var pwdLen uint32
	var pwdPtr unsafe.Pointer
	var itemRef uintptr
	r1, _, _ := purego.SyscallN(
		b.symFind,
		0,
		uintptr(len(svcBytes)),
		uintptr(sliceUnsafePtr(svcBytes)),
		uintptr(len(acctBytes)),
		uintptr(sliceUnsafePtr(acctBytes)),
		uintptr(unsafe.Pointer(&pwdLen)),
		uintptr(unsafe.Pointer(&pwdPtr)),
		uintptr(unsafe.Pointer(&itemRef)),
	)
	runtime.KeepAlive(svcBytes)
	runtime.KeepAlive(acctBytes)
	if itemRef != 0 {
		defer func() { _, _, _ = purego.SyscallN(b.symCFRel, itemRef) }()
	}
	if pwdPtr != nil {
		defer func() { _, _, _ = purego.SyscallN(b.symFree, 0, uintptr(pwdPtr)) }()
	}
	if status := int32(r1); status != ErrSecSuccess {
		return nil, MapOSStatus(status)
	}
	if pwdLen == 0 || pwdPtr == nil {
		return []byte{}, nil
	}
	src := unsafe.Slice((*byte)(pwdPtr), pwdLen)
	out := make([]byte, len(src))
	copy(out, src)
	clear(src)
	return out, nil
}

func (b *darwinSecurityBackend) Write(service, account string, box *secret.SecretBox) error {
	if err := b.ensureLoaded(); err != nil {
		return err
	}
	svcBytes := []byte(service)
	acctBytes := []byte(account)
	return box.Use(func(plain []byte) error {
		var emptyByte byte
		dataPtr := unsafe.Pointer(&emptyByte)
		if len(plain) > 0 {
			dataPtr = unsafe.Pointer(&plain[0])
		}
		r1, _, _ := purego.SyscallN(
			b.symAdd,
			0,
			uintptr(len(svcBytes)),
			uintptr(sliceUnsafePtr(svcBytes)),
			uintptr(len(acctBytes)),
			uintptr(sliceUnsafePtr(acctBytes)),
			uintptr(len(plain)),
			uintptr(dataPtr),
			0,
		)
		runtime.KeepAlive(svcBytes)
		runtime.KeepAlive(acctBytes)
		runtime.KeepAlive(plain)
		runtime.KeepAlive(&emptyByte)
		status := int32(r1)
		if status == ErrSecSuccess {
			return nil
		}
		if status != ErrSecDuplicateItem {
			return MapOSStatus(status)
		}
		return b.modifyExisting(svcBytes, acctBytes, plain)
	})
}

func (b *darwinSecurityBackend) modifyExisting(svcBytes, acctBytes, plain []byte) error {
	itemRef, err := b.findItemRef(svcBytes, acctBytes)
	if err != nil {
		return err
	}
	defer func() { _, _, _ = purego.SyscallN(b.symCFRel, itemRef) }()
	// Apple Security.framework 在 data==NULL 时语义为“不修改密码字节”，空密文覆盖必须传非 NULL 指针且 length=0。
	var emptyByte byte
	dataPtr := unsafe.Pointer(&emptyByte)
	if len(plain) > 0 {
		dataPtr = unsafe.Pointer(&plain[0])
	}
	r1, _, _ := purego.SyscallN(b.symModify, itemRef, 0, uintptr(len(plain)), uintptr(dataPtr))
	runtime.KeepAlive(plain)
	runtime.KeepAlive(&emptyByte)
	if status := int32(r1); status != ErrSecSuccess {
		return MapOSStatus(status)
	}
	return nil
}

func (b *darwinSecurityBackend) Delete(service, account string) error {
	if err := b.ensureLoaded(); err != nil {
		return err
	}
	itemRef, err := b.findItemRef([]byte(service), []byte(account))
	if err != nil {
		return err
	}
	defer func() { _, _, _ = purego.SyscallN(b.symCFRel, itemRef) }()
	r1, _, _ := purego.SyscallN(b.symDelete, itemRef)
	if status := int32(r1); status != ErrSecSuccess {
		return MapOSStatus(status)
	}
	return nil
}

func (b *darwinSecurityBackend) findItemRef(svcBytes, acctBytes []byte) (uintptr, error) {
	var itemRef uintptr
	r1, _, _ := purego.SyscallN(
		b.symFind,
		0,
		uintptr(len(svcBytes)),
		uintptr(sliceUnsafePtr(svcBytes)),
		uintptr(len(acctBytes)),
		uintptr(sliceUnsafePtr(acctBytes)),
		0,
		0,
		uintptr(unsafe.Pointer(&itemRef)),
	)
	runtime.KeepAlive(svcBytes)
	runtime.KeepAlive(acctBytes)
	if status := int32(r1); status != ErrSecSuccess {
		return 0, MapOSStatus(status)
	}
	if itemRef == 0 {
		return 0, ports.ErrSecretNotFound
	}
	return itemRef, nil
}

func sliceUnsafePtr(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Pointer(&b[0])
}
