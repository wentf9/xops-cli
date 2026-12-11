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
	kCFStringEncodingUTF8       = uintptr(0x08000100)
)

var _ secItemAPI = (*cfBridge)(nil)

type cfBridge struct {
	symSecItemCopyMatching     uintptr
	symSecItemAdd              uintptr
	symSecItemUpdate           uintptr
	symSecItemDelete           uintptr
	symCFStringCreateWithBytes uintptr
	symCFDataCreate            uintptr
	symCFDataGetBytePtr        uintptr
	symCFDataGetLength         uintptr
	symCFDictionaryCreate      uintptr
	symCFRelease               uintptr
	symCFDictKeyCallBacks      uintptr
	symCFDictValCallBacks      uintptr

	symSetUI     uintptr
	symCopyDef   uintptr
	symGetStatus uintptr

	refs secItemConstants
}

type darwinSecurityBackend struct {
	once    sync.Once
	loadErr error
	cf      cfBridge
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
	if err := b.resolveDirectSymbols(secLib, cfLib); err != nil {
		return err
	}
	if err := b.resolveCFRefSymbols(secLib, cfLib); err != nil {
		return err
	}
	b.resolveSoftProbeSymbols(secLib)
	// 无头环境下在软符号可用时禁用旧版钥匙串 GUI 弹窗，配合 kSecUseAuthenticationUIFail 形成双重防护。
	b.cf.disableUserInteraction()
	return nil
}

func (b *darwinSecurityBackend) resolveDirectSymbols(secLib, cfLib uintptr) error {
	targets := []struct {
		lib  uintptr
		name string
		dst  *uintptr
	}{
		{secLib, "SecItemCopyMatching", &b.cf.symSecItemCopyMatching},
		{secLib, "SecItemAdd", &b.cf.symSecItemAdd},
		{secLib, "SecItemUpdate", &b.cf.symSecItemUpdate},
		{secLib, "SecItemDelete", &b.cf.symSecItemDelete},
		{cfLib, "CFStringCreateWithBytes", &b.cf.symCFStringCreateWithBytes},
		{cfLib, "CFDataCreate", &b.cf.symCFDataCreate},
		{cfLib, "CFDataGetBytePtr", &b.cf.symCFDataGetBytePtr},
		{cfLib, "CFDataGetLength", &b.cf.symCFDataGetLength},
		{cfLib, "CFDictionaryCreate", &b.cf.symCFDictionaryCreate},
		{cfLib, "CFRelease", &b.cf.symCFRelease},
		// kCFTypeDictionary*CallBacks 是导出结构体全局符号，CFDictionaryCreate 需要直接传其符号地址本身，严禁解引用。
		{cfLib, "kCFTypeDictionaryKeyCallBacks", &b.cf.symCFDictKeyCallBacks},
		{cfLib, "kCFTypeDictionaryValueCallBacks", &b.cf.symCFDictValCallBacks},
	}
	for _, t := range targets {
		sym, err := purego.Dlsym(t.lib, t.name)
		if err != nil || sym == 0 {
			return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultKeychainResolveSymbol, i18n.Str("symbol", t.name))
		}
		*t.dst = sym
	}
	return nil
}

func (b *darwinSecurityBackend) resolveCFRefSymbols(secLib, cfLib uintptr) error {
	targets := []struct {
		lib  uintptr
		name string
		dst  *uintptr
	}{
		{secLib, "kSecClass", &b.cf.refs.secClass},
		{secLib, "kSecClassGenericPassword", &b.cf.refs.secClassGenericPassword},
		{secLib, "kSecAttrService", &b.cf.refs.secAttrService},
		{secLib, "kSecAttrAccount", &b.cf.refs.secAttrAccount},
		{secLib, "kSecValueData", &b.cf.refs.secValueData},
		{secLib, "kSecReturnData", &b.cf.refs.secReturnData},
		{secLib, "kSecMatchLimit", &b.cf.refs.secMatchLimit},
		{secLib, "kSecMatchLimitOne", &b.cf.refs.secMatchLimitOne},
		{secLib, "kSecUseAuthenticationUI", &b.cf.refs.secUseAuthUI},
		{secLib, "kSecUseAuthenticationUIFail", &b.cf.refs.secUseAuthUIFail},
		{cfLib, "kCFBooleanTrue", &b.cf.refs.cfBooleanTrue},
	}
	for _, t := range targets {
		addr, err := purego.Dlsym(t.lib, t.name)
		if err != nil || addr == 0 {
			return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultKeychainResolveSymbol, i18n.Str("symbol", t.name))
		}
		ref := readCFRefSymbol(addr)
		if ref == 0 {
			return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultKeychainResolveSymbol, i18n.Str("symbol", t.name))
		}
		*t.dst = ref
	}
	return nil
}

func (b *darwinSecurityBackend) resolveSoftProbeSymbols(secLib uintptr) {
	softTargets := []struct {
		name string
		dst  *uintptr
	}{
		{"SecKeychainSetUserInteractionAllowed", &b.cf.symSetUI},
		{"SecKeychainCopyDefault", &b.cf.symCopyDef},
		{"SecKeychainGetStatus", &b.cf.symGetStatus},
	}
	for _, t := range softTargets {
		if sym, err := purego.Dlsym(secLib, t.name); err == nil && sym != 0 {
			*t.dst = sym
		}
	}
}

func readCFRefSymbol(addr uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	// dlsym 返回 framework 中 const CFStringRef/CFBooleanRef 全局变量的地址，须解引用一次读取真实 CF 引用值。
	ptr := *(*unsafe.Pointer)(unsafe.Pointer(&addr))
	return *(*uintptr)(ptr)
}

func (b *darwinSecurityBackend) ProbeAvailable() error {
	if err := b.ensureLoaded(); err != nil {
		return err
	}
	return secItemProbeAvailable(&b.cf)
}

func (b *darwinSecurityBackend) ProbeReadOnly(service, account string) error {
	if err := b.ensureLoaded(); err != nil {
		return err
	}
	return secItemProbeReadOnly(&b.cf, service, account)
}

func (b *darwinSecurityBackend) Read(service, account string) ([]byte, error) {
	if err := b.ensureLoaded(); err != nil {
		return nil, err
	}
	return secItemRead(&b.cf, service, account)
}

func (b *darwinSecurityBackend) Write(service, account string, box *secret.SecretBox) error {
	if err := b.ensureLoaded(); err != nil {
		return err
	}
	return box.Use(func(plain []byte) error {
		cfData, err := b.cf.makeCFData(plain)
		if err != nil {
			return err
		}
		defer b.cf.releaseCF(cfData)
		return secItemWriteDataRef(&b.cf, service, account, cfData)
	})
}

func (b *darwinSecurityBackend) Delete(service, account string) error {
	if err := b.ensureLoaded(); err != nil {
		return err
	}
	return secItemDelete(&b.cf, service, account)
}

func (c *cfBridge) consts() secItemConstants {
	return c.refs
}

func (c *cfBridge) makeCFString(s string) (uintptr, error) {
	b := []byte(s)
	var emptyByte byte
	ptr := unsafe.Pointer(&emptyByte)
	if len(b) > 0 {
		ptr = unsafe.Pointer(&b[0])
	}
	ref, _, _ := purego.SyscallN(
		c.symCFStringCreateWithBytes,
		0,
		uintptr(ptr),
		uintptr(len(b)),
		kCFStringEncodingUTF8,
		0,
	)
	runtime.KeepAlive(b)
	runtime.KeepAlive(&emptyByte)
	if ref == 0 {
		return 0, ports.ErrUnsupported
	}
	return ref, nil
}

func (c *cfBridge) makeCFData(plain []byte) (uintptr, error) {
	// 显式兼容空密文：传非 NULL 的 &emptyByte 与长度 0，确保 CFDataCreate 返回有效空 CFDataRef。
	var emptyByte byte
	ptr := unsafe.Pointer(&emptyByte)
	if len(plain) > 0 {
		ptr = unsafe.Pointer(&plain[0])
	}
	ref, _, _ := purego.SyscallN(
		c.symCFDataCreate,
		0,
		uintptr(ptr),
		uintptr(len(plain)),
	)
	runtime.KeepAlive(plain)
	runtime.KeepAlive(&emptyByte)
	if ref == 0 {
		return 0, ports.ErrUnsupported
	}
	return ref, nil
}

func (c *cfBridge) makeCFDict(keys, vals []uintptr) (uintptr, error) {
	if len(keys) != len(vals) {
		return 0, ports.ErrInvalidArgument
	}
	for i := range keys {
		if keys[i] == 0 || vals[i] == 0 {
			return 0, ports.ErrInvalidArgument
		}
	}
	var keysPtr, valsPtr unsafe.Pointer
	if len(keys) > 0 {
		keysPtr = unsafe.Pointer(&keys[0])
		valsPtr = unsafe.Pointer(&vals[0])
	}
	ref, _, _ := purego.SyscallN(
		c.symCFDictionaryCreate,
		0,
		uintptr(keysPtr),
		uintptr(valsPtr),
		uintptr(len(keys)),
		c.symCFDictKeyCallBacks,
		c.symCFDictValCallBacks,
	)
	runtime.KeepAlive(keys)
	runtime.KeepAlive(vals)
	if ref == 0 {
		return 0, ports.ErrUnsupported
	}
	return ref, nil
}

func (c *cfBridge) copyCFDataBytes(dataRef uintptr) []byte {
	if dataRef == 0 {
		return []byte{}
	}
	lenRaw, _, _ := purego.SyscallN(c.symCFDataGetLength, dataRef)
	n := int(lenRaw)
	if n <= 0 {
		return []byte{}
	}
	bytePtrAddr, _, _ := purego.SyscallN(c.symCFDataGetBytePtr, dataRef)
	if bytePtrAddr == 0 {
		return []byte{}
	}
	// CFDataGetBytePtr 返回不可变 CoreFoundation 只读指针，严禁调用 clear()；
	// 拷贝至 Go 堆切片后，由上层 Store.WithSecret / WithLegacySecret 负责 defer clear(raw)。
	ptr := *(*unsafe.Pointer)(unsafe.Pointer(&bytePtrAddr))
	src := unsafe.Slice((*byte)(ptr), n)
	out := make([]byte, n)
	copy(out, src)
	return out
}

func (c *cfBridge) releaseCF(ref uintptr) {
	if ref != 0 && c.symCFRelease != 0 {
		_, _, _ = purego.SyscallN(c.symCFRelease, ref)
	}
}

func (c *cfBridge) disableUserInteraction() {
	if c.symSetUI != 0 {
		_, _, _ = purego.SyscallN(c.symSetUI, 0)
	}
}

func (c *cfBridge) hasSoftProbe() bool {
	return c.symSetUI != 0 && c.symCopyDef != 0 && c.symGetStatus != 0
}

func (c *cfBridge) softCopyDefault() (uintptr, int32) {
	var kcRef uintptr
	r1, _, _ := purego.SyscallN(c.symCopyDef, uintptr(unsafe.Pointer(&kcRef)))
	runtime.KeepAlive(&kcRef)
	return kcRef, int32(r1)
}

func (c *cfBridge) softGetStatus(kcRef uintptr) (uint32, int32) {
	var kcStatus uint32
	r1, _, _ := purego.SyscallN(c.symGetStatus, kcRef, uintptr(unsafe.Pointer(&kcStatus)))
	runtime.KeepAlive(&kcStatus)
	return kcStatus, int32(r1)
}

func (c *cfBridge) secItemCopyMatching(query uintptr) (uintptr, int32) {
	var result uintptr
	r1, _, _ := purego.SyscallN(c.symSecItemCopyMatching, query, uintptr(unsafe.Pointer(&result)))
	runtime.KeepAlive(&result)
	return result, int32(r1)
}

func (c *cfBridge) secItemAdd(attrs uintptr) int32 {
	r1, _, _ := purego.SyscallN(c.symSecItemAdd, attrs, 0)
	return int32(r1)
}

func (c *cfBridge) secItemUpdate(query, attrsToUpdate uintptr) int32 {
	r1, _, _ := purego.SyscallN(c.symSecItemUpdate, query, attrsToUpdate)
	return int32(r1)
}

func (c *cfBridge) secItemDelete(query uintptr) int32 {
	r1, _, _ := purego.SyscallN(c.symSecItemDelete, query)
	return int32(r1)
}
