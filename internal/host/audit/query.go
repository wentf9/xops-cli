package audit

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// QueryFilter 描述针对本地 JSONL 审计日志的只读过滤与分页裁剪条件。
// 字符串过滤项均自动去除首尾空白并按大小写不敏感精确匹配；Limit <= 0 表示不限制条数（负数在入口拒绝）。
type QueryFilter struct {
	// Phase 可选按审计阶段过滤（如 "authorized" / "finalized"）。
	Phase string
	// Outcome 可选按审计结果过滤（如 "pending" / "succeeded" / "aborted_by_crash"）。
	Outcome string
	// NodeID 可选按目标节点标识过滤。
	NodeID string
	// OperationID 可选按精确操作标识过滤。
	OperationID algebraic.Option[security.OperationID]
	// TraceID 可选按精确调用链标识过滤。
	TraceID algebraic.Option[security.TraceID]
	// Limit 可选返回条数上限；0 表示不截断返回全部命中记录，负数严格失败关闭。
	Limit int
	// Tail 为 true 且 Limit 触发截断时保留最后 Limit 条命中记录，否则保留最前 Limit 条。
	Tail bool
}

// QuerySpec 是执行本地审计日志只读查询 QueryFile 的显式入参规格。
type QuerySpec struct {
	// ScopedFS 为必选沙箱文件系统端口（生产使用 osfs.NewScopedRootFS()）。
	ScopedFS ports.ScopedRootFS
	// RootDir 为必选本地根目录（通常为 ~/.xops 或自定义审计目录）。
	RootDir pathalg.LocalDir
	// FileName 为必选审计日志相对路径（如 "audit.jsonl"）。
	FileName pathalg.LocalRootedDest
	// MaxBytes 限制单次有界读取的最大字节数；0 使用默认值 64 MiB，负数或超 256 MiB 上限严格失败关闭。
	MaxBytes int64
	// Filter 指定记录过滤与 Limit/Tail 裁剪规则。
	Filter QueryFilter
}

// QueryResult 封装本地审计日志只读查询的命中总数、截断标志与有序结果切片。
type QueryResult struct {
	// TotalMatched 为裁剪前命中过滤条件的记录总数。
	TotalMatched int
	// Truncated 表示结果是否因 Filter.Limit 被截断。
	Truncated bool
	// Entries 为裁剪后的只读审计记录切片（按文件原始先后顺序排列）。
	Entries []ports.AuditEntry
}

// QueryFile 在共享旁路锁保护下有界读取本地 JSONL 审计日志并按条件过滤裁剪：
//   - 根目录、父目录或目标文件不存在时零副作用返回空 QueryResult（不创建任何目录或 .lock 文件）；
//   - 父目录链或目标文件为符号链接或非预期文件类型时严格失败关闭；
//   - 任意非空 JSONL 行反序列化失败或记录无效时立即失败关闭返回包装 ErrCorruptAuditLog 的错误。
func QueryFile(ctx context.Context, spec QuerySpec) (QueryResult, error) {
	limits, err := validateQuerySpec(ctx, spec)
	if err != nil {
		return QueryResult{}, err
	}
	raw, found, err := readAuditFileLocked(ctx, spec, limits)
	if err != nil || !found {
		return QueryResult{}, err
	}
	return filterAuditJSONL(raw, spec.Filter)
}

func validateQuerySpec(ctx context.Context, spec QuerySpec) (ports.ReadLimits, error) {
	if ctx == nil {
		return zeroVal[ports.ReadLimits](), ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return zeroVal[ports.ReadLimits](), err
	}
	if spec.ScopedFS == nil || !spec.RootDir.IsValid() {
		return zeroVal[ports.ReadLimits](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ScopedFS/RootDir"))
	}
	if !spec.FileName.IsValid() {
		return zeroVal[ports.ReadLimits](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "FileName"))
	}
	if err := validateQueryFilter(spec.Filter); err != nil {
		return zeroVal[ports.ReadLimits](), err
	}
	maxBytes := spec.MaxBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxAuditReadBytes
	}
	if maxBytes < 0 || maxBytes > maxAllowedAuditReadBytes {
		return zeroVal[ports.ReadLimits](), i18n.EF(
			ports.ErrInvalidArgument,
			i18n.KeyHostLimitOutOfRange,
			i18n.Str("field", "MaxBytes"),
			i18n.Int64("value", spec.MaxBytes),
			i18n.Int64("max", maxAllowedAuditReadBytes),
		)
	}
	return ports.NewReadLimits(maxBytes)
}

func validateQueryFilter(f QueryFilter) error {
	if f.Limit < 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "Filter.Limit"))
	}
	if opID, ok := f.OperationID.Get(); ok && !opID.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "Filter.OperationID"))
	}
	if traceID, ok := f.TraceID.Get(); ok && !traceID.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "Filter.TraceID"))
	}
	return nil
}

func readAuditFileLocked(ctx context.Context, spec QuerySpec, limits ports.ReadLimits) ([]byte, bool, error) {
	var raw []byte
	readErr := spec.ScopedFS.WithRoot(spec.RootDir, func(root ports.RootHandle) error {
		parentExists, pErr := checkAuditParentDir(root, spec.FileName)
		if pErr != nil {
			return pErr
		}
		if !parentExists {
			return ports.ErrNotFound
		}
		info, stErr := root.Lstat(spec.FileName)
		if stErr != nil {
			return stErr
		}
		if info.IsSymlink() {
			return i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", spec.FileName.String()))
		}
		if !info.IsRegular() {
			return i18n.EF(ports.ErrNotRegularFile, i18n.KeyHostPathNotRegular, i18n.BoundStr("path", spec.FileName.String()))
		}
		return osfs.WithSidecarLock(ctx, root, spec.FileName, ports.LockShared, auditFilePerm, func(ports.LockedFile) error {
			var rErr error
			raw, rErr = root.ReadAllBounded(spec.FileName, limits)
			return rErr
		})
	})
	if errors.Is(readErr, ports.ErrNotFound) {
		return nil, false, nil
	}
	if readErr != nil {
		return nil, false, readErr
	}
	return raw, true, nil
}

type normalizedQueryFilter struct {
	phase   string
	outcome string
	nodeID  string
	opID    algebraic.Option[security.OperationID]
	traceID algebraic.Option[security.TraceID]
}

func filterAuditJSONL(raw []byte, f QueryFilter) (QueryResult, error) {
	nf := normalizedQueryFilter{
		phase:   strings.TrimSpace(f.Phase),
		outcome: strings.TrimSpace(f.Outcome),
		nodeID:  strings.TrimSpace(f.NodeID),
		opID:    f.OperationID,
		traceID: f.TraceID,
	}
	var matched []ports.AuditEntry
	lineNo := 0
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		lineNo++
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var entry ports.AuditEntry
		if err := jsonv2.Unmarshal(trimmed, &entry); err != nil {
			return QueryResult{}, i18n.WrapS(ErrCorruptAuditLog, err, i18n.KeyHostAuditLineUnmarshalFailed, i18n.Int("line", lineNo))
		}
		if !entry.IsValid() {
			return QueryResult{}, i18n.EF(ErrCorruptAuditLog, i18n.KeyHostAuditLineUnmarshalFailed, i18n.Int("line", lineNo))
		}
		if matchesAuditQueryFilter(entry, nf) {
			matched = append(matched, entry)
		}
	}
	return sliceQueryResult(matched, f.Limit, f.Tail), nil
}

func matchesAuditQueryFilter(entry ports.AuditEntry, nf normalizedQueryFilter) bool {
	if nf.phase != "" && !strings.EqualFold(entry.Phase().String(), nf.phase) {
		return false
	}
	if nf.outcome != "" && !strings.EqualFold(entry.Outcome().String(), nf.outcome) {
		return false
	}
	if opID, ok := nf.opID.Get(); ok && !entry.OperationID().Equal(opID) {
		return false
	}
	if traceID, ok := nf.traceID.Get(); ok && !entry.TraceID().Equal(traceID) {
		return false
	}
	if nf.nodeID != "" && !strings.EqualFold(entry.Binding().NodeID(), nf.nodeID) {
		return false
	}
	return true
}

func sliceQueryResult(matched []ports.AuditEntry, limit int, tail bool) QueryResult {
	total := len(matched)
	if limit <= 0 || total <= limit {
		return QueryResult{
			TotalMatched: total,
			Truncated:    false,
			Entries:      matched,
		}
	}
	var out []ports.AuditEntry
	if tail {
		out = slices.Clone(matched[total-limit:])
	} else {
		out = slices.Clone(matched[:limit])
	}
	return QueryResult{
		TotalMatched: total,
		Truncated:    true,
		Entries:      out,
	}
}
