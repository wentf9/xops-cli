package keychain

import (
	"bytes"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

const (
	testConstSecClass uintptr = 0x1001 + iota
	testConstSecClassGenericPassword
	testConstSecAttrService
	testConstSecAttrAccount
	testConstSecValueData
	testConstSecReturnData
	testConstSecMatchLimit
	testConstSecMatchLimitOne
	testConstSecUseAuthUI
	testConstSecUseAuthUIFail
	testConstCFBooleanTrue
)

type fakeSecItemAPI struct {
	t *testing.T

	nextRef uintptr
	strings map[uintptr]string
	data    map[uintptr][]byte
	dicts   map[uintptr]map[uintptr]uintptr
	live    map[uintptr]string
	items   map[string][]byte

	softEnabled    bool
	softCopyStatus int32
	softCopyNilRef bool
	softGetStatusV int32
	softKCStatus   uint32

	overrideMatchStatus  int32
	overrideAddStatus    int32
	overrideUpdateStatus int32
	overrideDeleteStatus int32

	failStringAt int
	failDictAt   int
	stringCalls  int
	dictCalls    int

	disableUICalls int
	copyMatchCalls int
	addCalls       int
	updateCalls    int
	deleteCalls    int
	copyBytesCalls int
	softProbeCalls int
}

func newFakeSecItemAPI(t *testing.T) *fakeSecItemAPI {
	t.Helper()
	return &fakeSecItemAPI{
		t:            t,
		nextRef:      0x2000,
		strings:      make(map[uintptr]string),
		data:         make(map[uintptr][]byte),
		dicts:        make(map[uintptr]map[uintptr]uintptr),
		live:         make(map[uintptr]string),
		items:        make(map[string][]byte),
		softEnabled:  true,
		softKCStatus: secUnlockStateStatus | secReadPermStatus | secWritePermStatus,
	}
}

func (f *fakeSecItemAPI) allocRef(kind string) uintptr {
	f.nextRef++
	ref := f.nextRef
	f.live[ref] = kind
	return ref
}

func (f *fakeSecItemAPI) assertNoLeaks() {
	f.t.Helper()
	if len(f.live) != 0 {
		f.t.Fatalf("存在未释放的 CF 引用泄漏: %v", f.live)
	}
}

func (f *fakeSecItemAPI) consts() secItemConstants {
	return secItemConstants{
		secClass:                testConstSecClass,
		secClassGenericPassword: testConstSecClassGenericPassword,
		secAttrService:          testConstSecAttrService,
		secAttrAccount:          testConstSecAttrAccount,
		secValueData:            testConstSecValueData,
		secReturnData:           testConstSecReturnData,
		secMatchLimit:           testConstSecMatchLimit,
		secMatchLimitOne:        testConstSecMatchLimitOne,
		secUseAuthUI:            testConstSecUseAuthUI,
		secUseAuthUIFail:        testConstSecUseAuthUIFail,
		cfBooleanTrue:           testConstCFBooleanTrue,
	}
}

func (f *fakeSecItemAPI) makeCFString(s string) (uintptr, error) {
	f.stringCalls++
	if f.failStringAt > 0 && f.stringCalls == f.failStringAt {
		return 0, ports.ErrUnsupported
	}
	ref := f.allocRef("CFString:" + s)
	f.strings[ref] = s
	return ref, nil
}

func (f *fakeSecItemAPI) makeCFData(b []byte) uintptr {
	ref := f.allocRef("CFData")
	cp := make([]byte, len(b))
	copy(cp, b)
	f.data[ref] = cp
	return ref
}

func (f *fakeSecItemAPI) makeCFDict(keys, vals []uintptr) (uintptr, error) {
	f.dictCalls++
	if f.failDictAt > 0 && f.dictCalls == f.failDictAt {
		return 0, ports.ErrUnsupported
	}
	if len(keys) != len(vals) {
		return 0, ports.ErrInvalidArgument
	}
	m := make(map[uintptr]uintptr, len(keys))
	for i := range keys {
		if keys[i] == 0 || vals[i] == 0 {
			return 0, ports.ErrInvalidArgument
		}
		m[keys[i]] = vals[i]
	}
	ref := f.allocRef("CFDictionary")
	f.dicts[ref] = m
	return ref, nil
}

func (f *fakeSecItemAPI) copyCFDataBytes(dataRef uintptr) []byte {
	f.copyBytesCalls++
	if _, ok := f.live[dataRef]; !ok {
		f.t.Fatalf("copyCFDataBytes 在引用 %#x 释放后被调用", dataRef)
	}
	b := f.data[dataRef]
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func (f *fakeSecItemAPI) releaseCF(ref uintptr) {
	if ref == 0 {
		return
	}
	if _, ok := f.live[ref]; !ok {
		f.t.Fatalf("重复或非法释放 CF 引用 %#x", ref)
	}
	delete(f.live, ref)
}

func (f *fakeSecItemAPI) disableUserInteraction() {
	f.disableUICalls++
}

func (f *fakeSecItemAPI) hasSoftProbe() bool {
	return f.softEnabled
}

func (f *fakeSecItemAPI) softCopyDefault() (uintptr, int32) {
	f.softProbeCalls++
	if f.softCopyStatus != ErrSecSuccess {
		return 0, f.softCopyStatus
	}
	if f.softCopyNilRef {
		return 0, ErrSecSuccess
	}
	return f.allocRef("SecKeychain"), ErrSecSuccess
}

func (f *fakeSecItemAPI) softGetStatus(kcRef uintptr) (uint32, int32) {
	if _, ok := f.live[kcRef]; !ok {
		f.t.Fatalf("softGetStatus 收到未存活的 kcRef %#x", kcRef)
	}
	if f.softGetStatusV != ErrSecSuccess {
		return 0, f.softGetStatusV
	}
	return f.softKCStatus, ErrSecSuccess
}

func (f *fakeSecItemAPI) extractKey(d map[uintptr]uintptr) string {
	if d[testConstSecClass] != testConstSecClassGenericPassword {
		f.t.Fatalf("缺少或错误的 kSecClass: %#x", d[testConstSecClass])
	}
	svc, okSvc := f.strings[d[testConstSecAttrService]]
	acct, okAcct := f.strings[d[testConstSecAttrAccount]]
	if !okSvc || !okAcct {
		f.t.Fatalf("缺少有效的 service/account CFString 引用: svc=%v acct=%v", okSvc, okAcct)
	}
	return svc + "\x00" + acct
}

func (f *fakeSecItemAPI) secItemCopyMatching(query uintptr) (uintptr, int32) {
	f.copyMatchCalls++
	d, ok := f.dicts[query]
	if !ok {
		f.t.Fatalf("SecItemCopyMatching 收到非法 query=%#x", query)
	}
	if len(d) != 6 ||
		d[testConstSecReturnData] != testConstCFBooleanTrue ||
		d[testConstSecMatchLimit] != testConstSecMatchLimitOne ||
		d[testConstSecUseAuthUI] != testConstSecUseAuthUIFail {
		f.t.Fatalf("SecItemCopyMatching 查询键不符合预期（须带 ReturnData=true, MatchLimit=One, AuthUI=Fail，且绝不设 DataProtection）: %#v", d)
	}
	k := f.extractKey(d)
	if f.overrideMatchStatus != ErrSecSuccess {
		return 0, f.overrideMatchStatus
	}
	v, exists := f.items[k]
	if !exists {
		return 0, ErrSecItemNotFound
	}
	return f.makeCFData(v), ErrSecSuccess
}

func (f *fakeSecItemAPI) secItemAdd(attrs uintptr) int32 {
	f.addCalls++
	d, ok := f.dicts[attrs]
	if !ok {
		f.t.Fatalf("SecItemAdd 收到非法 attrs=%#x", attrs)
	}
	if len(d) != 4 {
		f.t.Fatalf("SecItemAdd 字典应仅含 Class/Service/Account/ValueData 4 键，实际=%d", len(d))
	}
	k := f.extractKey(d)
	val, okData := f.data[d[testConstSecValueData]]
	if !okData {
		f.t.Fatalf("SecItemAdd 缺少有效 kSecValueData CFData 引用")
	}
	if f.overrideAddStatus != ErrSecSuccess {
		return f.overrideAddStatus
	}
	if _, exists := f.items[k]; exists {
		return ErrSecDuplicateItem
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	f.items[k] = cp
	return ErrSecSuccess
}

func (f *fakeSecItemAPI) secItemUpdate(query, attrsToUpdate uintptr) int32 {
	f.updateCalls++
	qd, okQ := f.dicts[query]
	ud, okU := f.dicts[attrsToUpdate]
	if !okQ || !okU {
		f.t.Fatalf("SecItemUpdate 收到非法字典引用 query=%v update=%v", okQ, okU)
	}
	if len(qd) != 3 {
		f.t.Fatalf("SecItemUpdate query 应仅含 Class/Service/Account 3 键，实际=%d", len(qd))
	}
	if len(ud) != 1 {
		f.t.Fatalf("SecItemUpdate attrsToUpdate 应仅含 ValueData 1 键，实际=%d", len(ud))
	}
	k := f.extractKey(qd)
	val, okData := f.data[ud[testConstSecValueData]]
	if !okData {
		f.t.Fatalf("SecItemUpdate attrsToUpdate 缺少有效 kSecValueData CFData 引用")
	}
	if f.overrideUpdateStatus != ErrSecSuccess {
		return f.overrideUpdateStatus
	}
	if _, exists := f.items[k]; !exists {
		return ErrSecItemNotFound
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	f.items[k] = cp
	return ErrSecSuccess
}

func (f *fakeSecItemAPI) secItemDelete(query uintptr) int32 {
	f.deleteCalls++
	qd, ok := f.dicts[query]
	if !ok {
		f.t.Fatalf("SecItemDelete 收到非法 query=%#x", query)
	}
	if len(qd) != 3 {
		f.t.Fatalf("SecItemDelete query 应仅含 Class/Service/Account 3 键，实际=%d", len(qd))
	}
	k := f.extractKey(qd)
	if f.overrideDeleteStatus != ErrSecSuccess {
		return f.overrideDeleteStatus
	}
	if _, exists := f.items[k]; !exists {
		return ErrSecItemNotFound
	}
	delete(f.items, k)
	return ErrSecSuccess
}

func writeFakeData(f *fakeSecItemAPI, service, account string, plain []byte) error {
	cfData := f.makeCFData(plain)
	defer f.releaseCF(cfData)
	return secItemWriteDataRef(f, service, account, cfData)
}

func TestSecItemCRUDLifecycleAndEmptyPayload(t *testing.T) {
	defer goleak.VerifyNone(t)
	f := newFakeSecItemAPI(t)

	assertSecItemWriteAndRead(t, f, "s3cr3t-v1", 1, 0)
	// 覆盖写入：SecItemAdd 返回 ErrSecDuplicateItem 后须直接调 SecItemUpdate。
	assertSecItemWriteAndRead(t, f, "s3cr3t-v2", 2, 1)
	// 空密文覆盖边界：写入 0 字节并无损回读空切片。
	assertSecItemWriteAndRead(t, f, "", 3, 2)

	// ProbeReadOnly：必须触发 SecItemCopyMatching(ReturnData=true)，但零字节拷贝入 Go 堆。
	beforeCopy := f.copyBytesCalls
	if err := secItemProbeReadOnly(f, "xops:default", "db-pass"); err != nil {
		t.Fatalf("ProbeReadOnly(existing) = %v, 期望 nil", err)
	}
	if f.copyBytesCalls != beforeCopy {
		t.Fatalf("ProbeReadOnly 严禁将密文拷入 Go 堆: copyBytesCalls=%d -> %d", beforeCopy, f.copyBytesCalls)
	}
	f.assertNoLeaks()

	// Delete + 二次删除返回 ErrSecretNotFound。
	if err := secItemDelete(f, "xops:default", "db-pass"); err != nil {
		t.Fatalf("Delete 失败: %v", err)
	}
	if err := secItemDelete(f, "xops:default", "db-pass"); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("二次 Delete = %v, 期望 ErrSecretNotFound", err)
	}
	if _, err := secItemRead(f, "xops:default", "db-pass"); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("删除后 Read = %v, 期望 ErrSecretNotFound", err)
	}
	f.assertNoLeaks()
}

func assertSecItemWriteAndRead(t *testing.T, f *fakeSecItemAPI, payload string, wantAdd, wantUpdate int) {
	t.Helper()
	if err := writeFakeData(f, "xops:default", "db-pass", []byte(payload)); err != nil {
		t.Fatalf("写入 %q 失败: %v", payload, err)
	}
	if f.addCalls != wantAdd || f.updateCalls != wantUpdate {
		t.Fatalf("写入调用次数不符: add=%d(期望 %d) update=%d(期望 %d)", f.addCalls, wantAdd, f.updateCalls, wantUpdate)
	}
	got, err := secItemRead(f, "xops:default", "db-pass")
	if err != nil || !bytes.Equal(got, []byte(payload)) {
		t.Fatalf("Read = (%q, %v), 期望 (%q, nil)", got, err, payload)
	}
	f.assertNoLeaks()
}

func TestSecItemWriteErrorPropagationAndCFAllocFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	f := newFakeSecItemAPI(t)
	f.overrideAddStatus = ErrSecMissingEntitlement
	if err := writeFakeData(f, "xops:default", "k1", []byte("v")); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("Add(-34018) = %v, 期望 ErrPermissionDenied", err)
	}
	if f.updateCalls != 0 {
		t.Fatalf("非 DuplicateItem 错误不得继续调 SecItemUpdate: updateCalls=%d", f.updateCalls)
	}
	f.assertNoLeaks()

	// CFString / CFDictionary 分配失败时必须零泄漏返回错误。
	for _, failAt := range []int{1, 2} {
		f2 := newFakeSecItemAPI(t)
		f2.failStringAt = failAt
		if _, err := secItemRead(f2, "xops:default", "k1"); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("failStringAt=%d Read = %v, 期望 ErrUnsupported", failAt, err)
		}
		f2.assertNoLeaks()
	}

	f3 := newFakeSecItemAPI(t)
	f3.items["xops:default\x00k1"] = []byte("old")
	f3.failDictAt = 3
	if err := writeFakeData(f3, "xops:default", "k1", []byte("new")); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("updateAttrs 分配失败 = %v, 期望 ErrUnsupported", err)
	}
	f3.assertNoLeaks()
}

func TestSecItemProbeAvailable_SoftProbe(t *testing.T) {
	defer goleak.VerifyNone(t)

	f := newFakeSecItemAPI(t)
	if err := secItemProbeAvailable(f); err != nil {
		t.Fatalf("软探针解锁读写态 = %v, 期望 nil", err)
	}
	if f.softProbeCalls != 1 || f.copyMatchCalls != 0 {
		t.Fatalf("软符号齐全时应走软探针而非回退: soft=%d match=%d", f.softProbeCalls, f.copyMatchCalls)
	}
	f.assertNoLeaks()

	cases := []struct {
		name    string
		setup   func(*fakeSecItemAPI)
		wantErr error
	}{
		{
			name:    "locked",
			setup:   func(f *fakeSecItemAPI) { f.softKCStatus = secReadPermStatus | secWritePermStatus },
			wantErr: ports.ErrVaultLocked,
		},
		{
			name:    "readonly",
			setup:   func(f *fakeSecItemAPI) { f.softKCStatus = secUnlockStateStatus | secReadPermStatus },
			wantErr: ports.ErrPermissionDenied,
		},
		{
			name:    "copy_default_user_canceled",
			setup:   func(f *fakeSecItemAPI) { f.softCopyStatus = ErrSecUserCanceled },
			wantErr: ports.ErrVaultLocked,
		},
		{
			name:    "copy_default_nil_ref",
			setup:   func(f *fakeSecItemAPI) { f.softCopyNilRef = true },
			wantErr: ports.ErrUnsupported,
		},
		{
			name:    "get_status_auth_failed",
			setup:   func(f *fakeSecItemAPI) { f.softGetStatusV = ErrSecAuthFailed },
			wantErr: ports.ErrVaultLocked,
		},
	}
	for _, tc := range cases {
		fc := newFakeSecItemAPI(t)
		tc.setup(fc)
		if err := secItemProbeAvailable(fc); !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: ProbeAvailable = %v, 期望 %v", tc.name, err, tc.wantErr)
		}
		fc.assertNoLeaks()
	}
}

func TestSecItemProbeAvailable_FallbackToProbeReadOnly(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 软符号缺失且哨兵条目不存在（ErrSecItemNotFound）-> 视为可用。
	f := newFakeSecItemAPI(t)
	f.softEnabled = false
	if err := secItemProbeAvailable(f); err != nil {
		t.Fatalf("软符号缺失 + 哨兵不存在 = %v, 期望 nil", err)
	}
	if f.softProbeCalls != 0 || f.copyMatchCalls != 1 || f.copyBytesCalls != 0 {
		t.Fatalf("应静默回退至零拷贝 ProbeReadOnly: soft=%d match=%d copy=%d", f.softProbeCalls, f.copyMatchCalls, f.copyBytesCalls)
	}
	f.assertNoLeaks()

	// 哨兵条目恰好存在时仍须返回 nil 且零拷贝释放 result。
	f.items[probeServiceName+"\x00"+probeAccountName] = []byte("sentinel")
	if err := secItemProbeAvailable(f); err != nil {
		t.Fatalf("软符号缺失 + 哨兵存在 = %v, 期望 nil", err)
	}
	if f.copyBytesCalls != 0 {
		t.Fatalf("回退 ProbeReadOnly 严禁拷贝字节: copy=%d", f.copyBytesCalls)
	}
	f.assertNoLeaks()

	// 锁定态/拒绝交互/取消/缺少 entitlement 须准确透传错误。
	errCases := []struct {
		status  int32
		wantErr error
	}{
		{ErrSecInteractionNotAllowed, ports.ErrVaultLocked},
		{ErrSecUserCanceled, ports.ErrVaultLocked},
		{ErrSecAuthFailed, ports.ErrVaultLocked},
		{ErrSecMissingEntitlement, ports.ErrPermissionDenied},
	}
	for _, tc := range errCases {
		fErr := newFakeSecItemAPI(t)
		fErr.softEnabled = false
		fErr.overrideMatchStatus = tc.status
		if err := secItemProbeAvailable(fErr); !errors.Is(err, tc.wantErr) {
			t.Fatalf("回退状态 %d = %v, 期望 %v", tc.status, err, tc.wantErr)
		}
		fErr.assertNoLeaks()
	}
}
