package secutil

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"slices"
)

// PathRecord 表示无状态路径作用域差分算子的输入条目（按 Path 字典序排列）。
type PathRecord struct {
	Path           string
	Recursive      bool
	ProtectedZones []string
}

// DiffScopedPaths 对比排序后的词法与规范路径集，检测两类安全作用域升级：
//  1. 未被词法快照完全覆盖的规范受保护路径或新增受保护分区（捕获 Protected-A -> Protected-B）；
//  2. 同路径由非递归翻转为递归，或未匹配规范递归根数量严格大于已消失词法递归根数量。
func DiffScopedPaths(lexical, canonical []PathRecord) (addedProtected []string, recursiveExpanded bool) {
	unmatchedCanRec := 0
	for _, cp := range canonical {
		isAddedProt, samePathFlip, unmatchedRec := classifyCanonicalPath(lexical, cp)
		if isAddedProt {
			addedProtected = append(addedProtected, cp.Path)
		}
		recursiveExpanded = recursiveExpanded || samePathFlip
		if unmatchedRec {
			unmatchedCanRec++
		}
	}
	return addedProtected, recursiveExpanded || unmatchedCanRec > countDisappearedRecursive(lexical, canonical)
}

func classifyCanonicalPath(lexical []PathRecord, cp PathRecord) (addedProtected, samePathFlip, unmatchedRec bool) {
	lp, matched := findPathRecord(lexical, cp.Path)
	isProt := len(cp.ProtectedZones) > 0
	if !matched {
		return isProt, false, cp.Recursive
	}
	return isProt && !IsSubsetSortedStrings(cp.ProtectedZones, lp.ProtectedZones), cp.Recursive && !lp.Recursive, false
}

func countDisappearedRecursive(lexical, canonical []PathRecord) int {
	count := 0
	for _, lp := range lexical {
		if _, exists := findPathRecord(canonical, lp.Path); lp.Recursive && !exists {
			count++
		}
	}
	return count
}

func findPathRecord(sorted []PathRecord, target string) (PathRecord, bool) {
	idx, found := slices.BinarySearchFunc(sorted, target, func(item PathRecord, key string) int {
		return cmp.Compare(item.Path, key)
	})
	if !found {
		return PathRecord{}, false
	}
	return sorted[idx], true
}

// IsSubsetSortedStrings 判断已升序排列的字符串切片 sub 是否为 sup 的子集。
func IsSubsetSortedStrings(sub, sup []string) bool {
	i, j := 0, 0
	for i < len(sub) && j < len(sup) {
		switch cmp.Compare(sub[i], sup[j]) {
		case 0:
			i, j = i+1, j+1
		case 1:
			j++
		default:
			return false
		}
	}
	return i == len(sub)
}

// CanonicalWriter 提供零反射、带显式长度前缀的规范二进制写入原语，供 security.WriteCanonical 组合使用。
type CanonicalWriter struct {
	w   io.Writer
	err error
}

// NewCanonicalWriter 构造绑定至目标 io.Writer 的规范二进制写入器。
func NewCanonicalWriter(w io.Writer) *CanonicalWriter { return &CanonicalWriter{w: w} }

// Err 返回写入过程中记录的首个错误。
func (e *CanonicalWriter) Err() error { return e.err }

// Fail 记录首个非 nil 错误，后续写入自动短路。
func (e *CanonicalWriter) Fail(err error) {
	if err != nil && e.err == nil {
		e.err = err
	}
}

// WriteRaw 在无错状态下写入原始字节序列。
func (e *CanonicalWriter) WriteRaw(p []byte) {
	if e.err == nil && len(p) > 0 {
		_, e.err = e.w.Write(p)
	}
}

// WriteUint8 写入单字节无符号整数。
func (e *CanonicalWriter) WriteUint8(v uint8) { e.WriteRaw([]byte{v}) }

// WriteInt64 以大端 8 字节写入有符号整数。
func (e *CanonicalWriter) WriteInt64(v int64) { e.WriteUint64(uint64(v)) }

// WriteUint64 以大端 8 字节写入无符号整数。
func (e *CanonicalWriter) WriteUint64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.WriteRaw(buf[:])
}

// WriteBytes 以长度前缀方式写入字节切片。
func (e *CanonicalWriter) WriteBytes(p []byte) { e.WriteUint64(uint64(len(p))); e.WriteRaw(p) }

// WriteString 以长度前缀方式写入 UTF-8 字符串。
func (e *CanonicalWriter) WriteString(s string) {
	e.WriteUint64(uint64(len(s)))
	e.WriteRaw([]byte(s))
}

// WriteStrings 以数量及逐项长度前缀方式写入字符串切片。
func (e *CanonicalWriter) WriteStrings(items []string) {
	e.WriteUint64(uint64(len(items)))
	for _, item := range items {
		e.WriteString(item)
	}
}

// WriteOpt 按存在标志字节（0/1）编码可选字段，并在存在但无效时失败关闭。
func (e *CanonicalWriter) WriteOpt(ok, valid bool, invalidErr error, write func()) {
	if !ok {
		e.WriteUint8(0)
		return
	}
	if !valid {
		e.Fail(invalidErr)
		return
	}
	e.WriteUint8(1)
	write()
}

// WriteParams 以数量及逐项键值长度前缀方式写入规范参数列表。
func (e *CanonicalWriter) WriteParams(params []BindingParam) {
	e.WriteUint64(uint64(len(params)))
	for _, kv := range params {
		e.WriteString(kv.Key)
		e.WriteString(kv.Value)
	}
}

// DigestCanonical 使用 SHA-256 哈希 writeFn 输出的规范字节流。
func DigestCanonical(writeFn func(io.Writer) error) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	h := sha256.New()
	if err := writeFn(h); err != nil {
		return sum, err
	}
	h.Sum(sum[:0])
	return sum, nil
}
