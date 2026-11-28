package secrettaint

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/secretfact"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetssa"
	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

const (
	slotRecv    = -1
	slotAllArgs = -2
)

func writeToDstSpec(fn *types.Func) (srcSlot, dstSlot int, ok bool) {
	if fn == nil {
		return 0, 0, false
	}
	switch {
	case isBytesOrStringsRecvMethod(fn, []string{"Buffer", "Builder"}, "Write", "WriteString", "WriteByte", "WriteRune"),
		isBytesOrStringsRecvMethod(fn, []string{"Buffer"}, "ReadFrom"):
		return slotAllArgs, slotRecv, true
	case isBytesOrStringsRecvMethod(fn, []string{"Buffer", "Reader"}, "Read", "ReadAt"):
		return slotRecv, 0, true
	case isIOCopyFunc(fn), vetutil.IsPkgSymbol(fn, "encoding/hex", "Encode", "Decode"),
		vetutil.IsPkgSymbol(fn, "encoding/base32", "Encode", "Decode"),
		vetutil.IsPkgSymbol(fn, "encoding/base64", "Encode", "Decode"):
		return 1, 0, true
	case vetutil.IsPkgSymbol(fn, "crypto/subtle", "ConstantTimeCopy"):
		return 2, 1, true
	default:
		return 0, 0, false
	}
}

func (ts *taintScope) writeToDstCallTaint(rc vetssa.ResolvedCall) (vetssa.ScopeRange, bool) {
	srcSlot, _, ok := writeToDstSpec(rc.FuncObj)
	if !ok {
		return vetssa.ScopeRange{}, false
	}
	switch {
	case srcSlot == slotAllArgs:
		return vetssa.CombinedScope(ts.tainted, rc.UserArgs...)
	case srcSlot == slotRecv:
		sc, hit := ts.tainted[rc.Recv]
		return sc, rc.Recv != nil && hit
	case len(rc.UserArgs) > srcSlot:
		sc, hit := ts.tainted[rc.UserArgs[srcSlot]]
		return sc, hit
	default:
		return vetssa.ScopeRange{}, false
	}
}

func writeToDstTargets(rc vetssa.ResolvedCall) []ssa.Value {
	_, dstSlot, ok := writeToDstSpec(rc.FuncObj)
	if !ok {
		return nil
	}
	if dstSlot == slotRecv && rc.Recv != nil {
		return []ssa.Value{rc.Recv}
	}
	if dstSlot >= 0 && len(rc.UserArgs) > dstSlot {
		return []ssa.Value{rc.UserArgs[dstSlot]}
	}
	return nil
}

// isSafePredicate 放行无用户回调的纯谓词与 runtime.KeepAlive（ST-9 / ST-12）。
func isSafePredicate(fn *types.Func) bool {
	if fn == nil || strings.HasSuffix(fn.Name(), "Func") || strings.HasSuffix(fn.Name(), "FuncSeq") {
		return false
	}
	pkgPath, name := vetutil.ObjectPkgPath(fn), fn.Name()
	switch pkgPath {
	case "bytes":
		return slices.Contains([]string{"Equal", "Compare", "Contains"}, name) || hasAnyPrefix(name, "HasPrefix", "HasSuffix", "Index", "LastIndex", "Count")
	case "strings":
		return slices.Contains([]string{"EqualFold", "Compare", "Contains"}, name) || hasAnyPrefix(name, "HasPrefix", "HasSuffix", "Index", "LastIndex", "Count")
	case "crypto/subtle":
		return slices.Contains([]string{"ConstantTimeCompare", "ConstantTimeByteEq", "ConstantTimeEq"}, name)
	case "unicode/utf8":
		return slices.Contains([]string{"Valid", "ValidString", "RuneCount", "RuneCountInString"}, name)
	case "runtime":
		return name == "KeepAlive"
	default:
		return false
	}
}

// isHashCallbackKDFSymbol 识别接收高阶哈希构造器回调（h func() H）的标准库 KDF 函数。
func isHashCallbackKDFSymbol(fn *types.Func) bool {
	return vetutil.IsPkgSymbol(fn, "crypto/hkdf", "Extract", "Expand", "Key") ||
		vetutil.IsPkgSymbol(fn, "crypto/pbkdf2", "Key")
}

// isSafeHashCallbackKDF 强制高阶 KDF 必须为直接静态包函数调用，且首参哈希构造器 h
// 唯一静态溯源至标准库 SHA-256 / SHA-512 构造器（严禁 SHA-1、自定义类型、闭包、形参及混合 Phi）。
func isSafeHashCallbackKDF(rc vetssa.ResolvedCall) bool {
	return rc.Kind == vetssa.CallStaticPkg && isHashCallbackKDFSymbol(rc.FuncObj) &&
		len(rc.UserArgs) >= 1 && tracesOnlyToStdlibHashFuncVal(rc.UserArgs[0], false)
}

// isTaintPreservingTransform 放行无用户回调的局部变换、UTF-16 转换及经闭合校验的 KDF/PEM 派生函数（ST-4 / ST-9 / ST-12）。
func isTaintPreservingTransform(rc vetssa.ResolvedCall) bool {
	fn := rc.FuncObj
	if fn == nil || strings.HasSuffix(fn.Name(), "Func") || strings.HasSuffix(fn.Name(), "FuncSeq") {
		return false
	}
	pkgPath, name := vetutil.ObjectPkgPath(fn), fn.Name()
	switch pkgPath {
	case "bytes":
		return slices.Contains([]string{"Clone", "String", "Bytes", "Repeat", "Join", "NewBuffer", "NewBufferString", "NewReader", "ReadBytes", "ReadString", "Next", "Lines"}, name) ||
			hasAnyPrefix(name, "Trim", "ToLower", "ToUpper", "Replace", "Split", "Cut", "Fields")
	case "strings":
		return slices.Contains([]string{"Clone", "String", "Repeat", "Join", "NewReader", "Lines"}, name) ||
			hasAnyPrefix(name, "Trim", "ToLower", "ToUpper", "Replace", "Split", "Cut", "Fields")
	case "slices":
		return slices.Contains([]string{"Clone", "Concat", "Repeat", "All", "Values", "Backward", "Chunk"}, name)
	case "maps":
		return slices.Contains([]string{"All", "Keys", "Values"}, name)
	case "io":
		return name == "ReadAll"
	case "strconv":
		return !strings.HasPrefix(name, "Append")
	case "encoding/base32", "encoding/base64", "encoding/hex":
		return name == "EncodeToString" || name == "DecodeString"
	case "golang.org/x/sys/windows":
		return name == "UTF16FromString" || name == "UTF16PtrFromString"
	default:
		return vetutil.IsPkgSymbol(fn, "unicode/utf16", "Encode") ||
			vetutil.IsPkgSymbol(fn, "encoding/pem", "Decode") ||
			vetutil.IsPkgSymbol(fn, "crypto/x509", "DecryptPEMBlock") ||
			vetutil.IsPkgSymbol(fn, sshCryptoPkgPath, "ParseRawPrivateKey", "ParseRawPrivateKeyWithPassphrase") ||
			vetutil.IsPkgSymbol(fn, "golang.org/x/crypto/argon2", "IDKey", "Key") ||
			vetutil.IsPkgSymbol(fn, "golang.org/x/crypto/scrypt", "Key") ||
			isSafeHashCallbackKDF(rc)
	}
}

func isAppendToDstFunc(fn *types.Func) bool {
	if fn == nil {
		return false
	}
	switch vetutil.ObjectPkgPath(fn) {
	case "fmt":
		return slices.Contains([]string{"Append", "Appendf", "Appendln"}, fn.Name())
	case "strconv":
		return strings.HasPrefix(fn.Name(), "Append")
	case "encoding/base32", "encoding/base64", "encoding/hex":
		return fn.Name() == "AppendEncode" || fn.Name() == "AppendDecode"
	default:
		return false
	}
}

// taintsOnlyFirstResult 识别仅在槽 0 返回明文或派生密钥且槽 1 error 绝不含明文字节的解码/解析与闭合 KDF 函数
// （base32/base64 的 CorruptInputError 仅含字节偏移，ssh.ParseRawPrivateKey* 仅返回结构/口令错误，
// 闭合校验通过的 crypto/hkdf.* / crypto/pbkdf2.Key 与 scrypt.Key 仅在参数/长度非法时返回静态结构错误；
// 未闭合的高阶 KDF、hex.InvalidByteError 与 strconv.NumError 仍保持全槽位染毒）。
func taintsOnlyFirstResult(rc vetssa.ResolvedCall) bool {
	fn := rc.FuncObj
	return vetutil.IsPkgSymbol(fn, "encoding/base32", "DecodeString", "AppendDecode") ||
		vetutil.IsPkgSymbol(fn, "encoding/base64", "DecodeString", "AppendDecode") ||
		vetutil.IsPkgSymbol(fn, sshCryptoPkgPath, "ParseRawPrivateKey", "ParseRawPrivateKeyWithPassphrase") ||
		isSafeHashCallbackKDF(rc) ||
		vetutil.IsPkgSymbol(fn, "golang.org/x/crypto/scrypt", "Key")
}

func isFmtSprintFunc(fn *types.Func) bool {
	return vetutil.IsPkgSymbol(fn, "fmt", "Sprint", "Sprintf", "Sprintln")
}

func (ts *taintScope) allFmtArgsSafe(args []ssa.Value) bool {
	for _, arg := range args {
		if varElems := vetssa.ExtractVarargsElements(arg); len(varElems) > 0 {
			if !ts.allFmtArgsSafe(varElems) {
				return false
			}
			continue
		}
		if _, tainted := ts.tainted[arg]; tainted && !isSafeFmtValueType(concreteFmtArgType(arg)) {
			return false
		}
	}
	return true
}

// concreteFmtArgType 仅剥离接口装箱（MakeInterface/ChangeInterface），保留 ChangeType 构造的命名类型（ST-13）。
func concreteFmtArgType(v ssa.Value) types.Type {
	for v != nil {
		if mi, ok := v.(*ssa.MakeInterface); ok {
			v = mi.X
		} else if ci, ok := v.(*ssa.ChangeInterface); ok {
			v = ci.X
		} else {
			return v.Type()
		}
	}
	return nil
}

func isSafeFmtValueType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch u := types.Unalias(t).(type) {
	case *types.Basic:
		return true
	case *types.Slice:
		b, ok := types.Unalias(u.Elem()).(*types.Basic)
		return ok && (b.Kind() == types.Byte || b.Kind() == types.Uint8 || b.Kind() == types.Rune)
	default:
		return false
	}
}

// isExactCryptoSanitizer 实施精确符号级密码学净化消费器白名单（含 AEAD.Seal 与 hmac.New 源头验证，ST-5/ST-16）。
func (ts *taintScope) isExactCryptoSanitizer(rc vetssa.ResolvedCall, inSc vetssa.ScopeRange) bool {
	fn := rc.FuncObj
	if fn == nil {
		return false
	}
	pkgPath, name := vetutil.ObjectPkgPath(fn), fn.Name()
	switch pkgPath {
	case "crypto/sha256":
		return slices.Contains([]string{"Sum256", "Sum224", "New", "New224"}, name)
	case "crypto/sha512":
		return slices.Contains([]string{"Sum512", "Sum384", "Sum512_224", "Sum512_256", "New", "New384", "New512_224", "New512_256"}, name)
	case "crypto/hmac":
		return name == "New" && len(rc.UserArgs) >= 1 && tracesOnlyToStdlibHashFuncVal(rc.UserArgs[0], true)
	case "golang.org/x/crypto/chacha20poly1305":
		return name == "New" || name == "NewX"
	case "crypto/aes":
		return name == "NewCipher"
	case "crypto/cipher":
		if slices.Contains([]string{"NewGCM", "NewGCMWithNonceSize", "NewGCMWithTagSize"}, name) {
			return len(rc.UserArgs) >= 1 && tracesOnlyToAESBlock(ts.eng.ssaInfo, rc.UserArgs[0], map[ssa.Value]bool{}, map[*ssa.Function]bool{})
		}
		named, ok := secretfact.RecvNamedType(fn)
		return name == "Seal" && ok && vetutil.IsPkgSymbol(named.Obj(), "crypto/cipher", "AEAD") && ts.isSafeAEADSeal(rc, inSc)
	case sshCryptoPkgPath:
		return slices.Contains([]string{
			"Password", "ParsePrivateKey", "ParsePrivateKeyWithPassphrase",
			"NewSignerFromKey", "NewSignerFromSigner",
		}, name)
	default:
		return name == "Write" && rc.Recv != nil && tracesOnlyToStdlibHashCtor(rc.Recv, map[ssa.Value]bool{})
	}
}

func (ts *taintScope) isSafeAEADSeal(rc vetssa.ResolvedCall, inSc vetssa.ScopeRange) bool {
	if rc.Recv == nil || len(rc.UserArgs) < 1 || !ts.isSafeAEADRecv(rc.Recv) {
		return false
	}
	dst := rc.UserArgs[0]
	_, dstTainted := ts.tainted[dst]
	return !dstTainted && (vetssa.IsNilConst(dst) || vetssa.IsAllowedSliceWriteDst(dst, inSc, ts.callerParams))
}

// isStdlibAEADCtorCall 验证 AEAD 构造器调用属于标准库安全实现；
// 对 crypto/cipher.NewGCM* 强制核验首参 cipher.Block 仅源于 crypto/aes.NewCipher，杜绝自定义 gcmAble 伪造。
func isStdlibAEADCtorCall(s *buildssa.SSA, call *ssa.Call, seenFn map[*ssa.Function]bool) bool {
	obj := vetssa.OriginFuncObj(call.Call.StaticCallee())
	if vetutil.IsPkgSymbol(obj, "golang.org/x/crypto/chacha20poly1305", "New", "NewX") {
		return true
	}
	return vetutil.IsPkgSymbol(obj, "crypto/cipher", "NewGCM", "NewGCMWithNonceSize", "NewGCMWithTagSize") &&
		len(call.Call.Args) >= 1 && tracesOnlyToAESBlock(s, call.Call.Args[0], map[ssa.Value]bool{}, seenFn)
}

// tracesOnlyToAESBlock 追溯传给 cipher.NewGCM* 的 cipher.Block 是否唯一源于标准库 crypto/aes.NewCipher。
func tracesOnlyToAESBlock(s *buildssa.SSA, v ssa.Value, visiting map[ssa.Value]bool, seenFn map[*ssa.Function]bool) bool {
	v = vetssa.UnwrapInterface(v)
	if v == nil || visiting[v] {
		return false
	}
	visiting[v] = true
	defer delete(visiting, v)
	switch val := v.(type) {
	case *ssa.Extract:
		return traceAESBlockCall(s, val.Tuple, val.Index, visiting, seenFn)
	case *ssa.Call:
		return traceAESBlockCall(s, val, 0, visiting, seenFn)
	case *ssa.Phi:
		return allNonNilEdgesMatch(val.Edges, func(e ssa.Value) bool { return tracesOnlyToAESBlock(s, e, visiting, seenFn) })
	case *ssa.FreeVar:
		origins := vetssa.TraceFreeVarOrigins(val)
		return len(origins) > 0 && !slices.ContainsFunc(origins, func(o ssa.Value) bool { return !tracesOnlyToAESBlock(s, o, visiting, seenFn) })
	case *ssa.Alloc:
		vals, ok := collectCellStoreValues(val, map[ssa.Value]bool{})
		return ok && !slices.ContainsFunc(vals, func(sv ssa.Value) bool { return !tracesOnlyToAESBlock(s, sv, visiting, seenFn) })
	case *ssa.UnOp:
		return val.Op == token.MUL && tracesOnlyToAESBlock(s, val.X, visiting, seenFn)
	default:
		return false
	}
}

func traceAESBlockCall(s *buildssa.SSA, callVal ssa.Value, retSlot int, visiting map[ssa.Value]bool, seenFn map[*ssa.Function]bool) bool {
	call, ok := callVal.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	if retSlot == 0 && vetutil.IsPkgSymbol(vetssa.OriginFuncObj(callee), "crypto/aes", "NewCipher") {
		return true
	}
	origFn := vetssa.UnwrapOriginFunc(callee)
	if origFn == nil || !vetssa.IsSamePackageFunc(s, origFn) || len(origFn.Blocks) == 0 {
		return false
	}
	return samePkgReturnsMatch(origFn, retSlot, seenFn, func(rv ssa.Value) bool {
		return tracesOnlyToAESBlock(s, rv, visiting, seenFn)
	})
}

// isStdlibHashCtorCall 验证哈希构造器调用属于标准库安全哈希，并对 crypto/hmac.New 同步核验其首参哈希函数来源。
// 未加密钥的 crypto/sha1.New 严格不在白名单内。
func isStdlibHashCtorCall(call *ssa.Call) bool {
	obj := vetssa.OriginFuncObj(call.Call.StaticCallee())
	if vetutil.IsPkgSymbol(obj, "crypto/sha256", "New", "New224") ||
		vetutil.IsPkgSymbol(obj, "crypto/sha512", "New", "New384", "New512_224", "New512_256") {
		return true
	}
	return vetutil.IsPkgSymbol(obj, "crypto/hmac", "New") && len(call.Call.Args) >= 1 && tracesOnlyToStdlibHashFuncVal(call.Call.Args[0], true)
}

// tracesOnlyToStdlibHashCtor 沿 Extract/Phi/FreeVar/Alloc/UnOp 追溯 hash.Hash 接收者是否全部源于标准库安全哈希构造器。
func tracesOnlyToStdlibHashCtor(v ssa.Value, visiting map[ssa.Value]bool) bool {
	v = vetssa.UnwrapInterface(v)
	if v == nil || visiting[v] {
		return false
	}
	visiting[v] = true
	defer delete(visiting, v)
	switch val := v.(type) {
	case *ssa.Extract:
		return val.Index == 0 && tracesOnlyToStdlibHashCtor(val.Tuple, visiting)
	case *ssa.Call:
		return isStdlibHashCtorCall(val)
	case *ssa.Phi:
		return len(val.Edges) > 0 && !slices.ContainsFunc(val.Edges, func(e ssa.Value) bool { return !tracesOnlyToStdlibHashCtor(e, visiting) })
	case *ssa.FreeVar:
		origins := vetssa.TraceFreeVarOrigins(val)
		return len(origins) > 0 && !slices.ContainsFunc(origins, func(o ssa.Value) bool { return !tracesOnlyToStdlibHashCtor(o, visiting) })
	case *ssa.Alloc:
		vals, ok := vetssa.LoadedCellValues(val)
		return ok && !slices.ContainsFunc(vals, func(sv ssa.Value) bool { return !tracesOnlyToStdlibHashCtor(sv, visiting) })
	case *ssa.UnOp:
		return val.Op == token.MUL && tracesOnlyToStdlibHashCtor(val.X, visiting)
	default:
		return false
	}
}

// tracesOnlyToStdlibHashFuncVal 验证传入标准库密码学原语（hmac.New / hkdf.* / pbkdf2.Key）的哈希构造器函数值
// 是否仅源于标准库允许集合：hmac.New 传 allowSHA1=true（保 RFC 6238 TOTP）；
// 高阶 KDF 路径传 allowSHA1=false（严格限定 SHA-256 / SHA-512 系列，禁 SHA-1 与任意自定义/动态回调）。
func tracesOnlyToStdlibHashFuncVal(v ssa.Value, allowSHA1 bool) bool {
	targets, allKnown := vetssa.ResolveFuncValues(v)
	return allKnown && len(targets) > 0 && !slices.ContainsFunc(targets, func(tgt ssa.Value) bool {
		fn, ok := tgt.(*ssa.Function)
		if !ok {
			return true
		}
		obj := vetssa.OriginFuncObj(fn)
		if allowSHA1 && vetutil.IsPkgSymbol(obj, "crypto/sha1", "New") {
			return false
		}
		return !vetutil.IsPkgSymbol(obj, "crypto/sha256", "New", "New224") &&
			!vetutil.IsPkgSymbol(obj, "crypto/sha512", "New", "New384", "New512_224", "New512_256")
	})
}

func isBufferOrReaderWriteToFunc(fn *types.Func) bool {
	return isBytesOrStringsRecvMethod(fn, []string{"Buffer", "Reader"}, "WriteTo")
}

func isBytesOrStringsRecvMethod(fn *types.Func, recvTypes []string, methodNames ...string) bool {
	pkgPath := vetutil.ObjectPkgPath(fn)
	named, ok := secretfact.RecvNamedType(fn)
	return (pkgPath == "bytes" || pkgPath == "strings") && slices.Contains(methodNames, fn.Name()) && ok && slices.Contains(recvTypes, named.Obj().Name())
}

func isIOCopyFunc(fn *types.Func) bool {
	return vetutil.IsPkgSymbol(fn, "io", "Copy", "CopyN", "CopyBuffer")
}
func isIOCopyBufferFunc(fn *types.Func) bool { return vetutil.IsPkgSymbol(fn, "io", "CopyBuffer") }
func isFmtAppendFunc(fn *types.Func) bool {
	return vetutil.IsPkgSymbol(fn, "fmt", "Append", "Appendf", "Appendln")
}
func hasAnyPrefix(s string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}
