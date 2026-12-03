package invresolve

import (
	"context"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// streamOnlyFormatImporter 是只实现 ports.FormatImporter 的窄包装器，
// 用于 ForMCPSandbox() 在物理层彻底剥离 ports.FileFormatImporter 能力（0 匿名接口断言）。
type streamOnlyFormatImporter struct {
	inner ports.FormatImporter
}

func (w streamOnlyFormatImporter) Format() string { return w.inner.Format() }

func (w streamOnlyFormatImporter) Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error) {
	return w.inner.Import(ctx, sourceName, r)
}

// StripFileFormatImporter 将任意 ports.FormatImporter 包装为仅实现纯流 ports.FormatImporter 的窄视图，
// 确保经 ports.ImportFromFile 调用时恒定失败关闭返回 ports.ErrUnsupported。
func StripFileFormatImporter(imp ports.FormatImporter) ports.FormatImporter {
	if imp == nil {
		return nil
	}
	if _, already := imp.(streamOnlyFormatImporter); already {
		return imp
	}
	return streamOnlyFormatImporter{inner: imp}
}

// WrapStreamOnlyImporters 复制导入器注册表并将全部成员经 StripFileFormatImporter 剥离文件导入能力。
func WrapStreamOnlyImporters(src map[string]ports.FormatImporter) map[string]ports.FormatImporter {
	if len(src) == 0 {
		return make(map[string]ports.FormatImporter)
	}
	out := make(map[string]ports.FormatImporter, len(src))
	for k, imp := range src {
		out[k] = StripFileFormatImporter(imp)
	}
	return out
}

// IndexManagedNames 构建受管节点 ID 与全部别名的只读集合。
func IndexManagedNames(nodes []inventory.Node) map[string]bool {
	managed := make(map[string]bool, len(nodes)*2)
	for _, n := range nodes {
		managed[n.ID().String()] = true
		for _, a := range n.Aliases() {
			managed[a.String()] = true
		}
	}
	return managed
}

// ProxyJumpHopHosts 提取有效 ProxyJumpChain 中的全部跳板主机名；非 ProxyJumpChain 返回 nil。
func ProxyJumpHopHosts(route option.ProxyRoute) []string {
	chain, ok := route.(*option.ProxyJumpChain)
	if !ok || !chain.IsValid() {
		return nil
	}
	hops := chain.Hops().Slice()
	out := make([]string, len(hops))
	for i, h := range hops {
		out[i] = h.Host()
	}
	return out
}

// BuildImporterRegistry 校验并构建按小写格式名索引的外部 FormatImporter 注册表。
func BuildImporterRegistry(raw []ports.FormatImporter) (map[string]ports.FormatImporter, error) {
	reg := make(map[string]ports.FormatImporter, len(raw))
	for i, imp := range raw {
		if imp == nil || strings.TrimSpace(imp.Format()) == "" {
			return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Importers"), domi18n.Int("index", i))
		}
		name := strings.ToLower(strings.TrimSpace(imp.Format()))
		if _, dup := reg[name]; dup {
			return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyUCInvDupImportFormat, domi18n.BoundStr("format", name))
		}
		reg[name] = imp
	}
	return reg, nil
}

// UpsertAsset 在资产切片上执行严格区分创建与更新语义的插入/替换，返回新切片与被替换旧实体。
func UpsertAsset[T any](items []T, item T, upd bool, kind, id string, match func(T) bool) ([]T, T, error) {
	idx := slices.IndexFunc(items, match)
	switch {
	case !upd && idx >= 0:
		return nil, ZeroVal[T](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", kind), domi18n.BoundStr("value", id))
	case upd && idx < 0:
		return nil, ZeroVal[T](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id)
	case upd:
		prev := items[idx]
		items[idx] = item
		return items, prev, nil
	default:
		return append(items, item), ZeroVal[T](), nil
	}
}

// RemoveProtectedAsset 在确认无反向引用后从资产切片中删除目标实体，否则返回结构化 AssetReferencedError。
func RemoveProtectedAsset[T any](items []T, kind, id string, match func(T) bool, canDel func() (bool, []inventory.AssetReference)) ([]T, T, error) {
	idx := slices.IndexFunc(items, match)
	if idx < 0 {
		return nil, ZeroVal[T](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id)
	}
	if ok, refs := canDel(); !ok {
		return nil, ZeroVal[T](), NewAssetReferencedError(kind, id, refs)
	}
	rem := items[idx]
	return slices.Delete(items, idx, idx+1), rem, nil
}

// MergeStagedAsset 将首连登记暂存的可选实体合并至现有资产切片（已存在且完全相等时幂等复用，不等时冲突失败）。
func MergeStagedAsset[T any](items []T, staged algebraic.Option[T], kind string, sameID, equal func(T, T) bool, idStr func(T) string) ([]T, error) {
	val, ok := staged.Get()
	if !ok {
		return items, nil
	}
	if idx := slices.IndexFunc(items, func(x T) bool { return sameID(x, val) }); idx < 0 {
		return append(items, val), nil
	} else if !equal(items[idx], val) {
		return nil, domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", kind), domi18n.BoundStr("value", idStr(val)))
	}
	return items, nil
}

// SecretRefsIf 仅在条件成立时惰性求值凭据引用列表。
func SecretRefsIf(ok bool, fn func() []secret.Ref) []secret.Ref {
	if !ok {
		return nil
	}
	return fn()
}

// NodePrivSecretRefs 返回节点可选提权口令凭据引用切片。
func NodePrivSecretRefs(n inventory.Node) []secret.Ref {
	if ref, ok := n.PrivilegePasswordRef().Get(); ok {
		return []secret.Ref{ref}
	}
	return nil
}

// SecretRefsForIdentity 提取全图中归属于指定 IdentityID 的全部去重排序凭据引用。
func SecretRefsForIdentity(g inventory.Graph, id inventory.IdentityID) []secret.Ref {
	owner := id.String()
	var out []secret.Ref
	for _, sr := range g.AllSecretReferences() {
		if sr.Location >= inventory.SecretLocAuthPassword && sr.Location <= inventory.SecretLocChallengeSecret && sr.OwnerID == owner {
			out = append(out, sr.Ref)
		}
	}
	slices.SortFunc(out, secret.Ref.Compare)
	return slices.CompactFunc(out, secret.Ref.Equal)
}

// EnsureRefsUnreferenced 核验候选凭据列表在目标资产图及活跃 Pending 集合中均已无任何引用，否则返回 SecretReferencedError。
func EnsureRefsUnreferenced(next inventory.Graph, refs []secret.Ref, pending []inventory.PendingSecretRef) error {
	sorted := slices.Clone(refs)
	slices.SortFunc(sorted, secret.Ref.Compare)
	for _, ref := range slices.CompactFunc(sorted, secret.Ref.Equal) {
		if canGC, blocking := next.CanGCSecret(ref, pending...); !canGC {
			return NewSecretReferencedError(ref.String(), blocking)
		}
	}
	return nil
}

// ImportSourceSpec 承载导入源校验所需的只读参数。
type ImportSourceSpec struct {
	Format           string
	HasReader        bool
	FilePath         algebraic.Option[pathalg.LocalSourcePath]
	FollowIncludes   bool
	SymlinkPolicy    pathalg.SymlinkPolicy
	SyncMode         inventory.ImportSyncMode
	SyncScope        algebraic.Option[inventory.SyncScope]
	MergePolicy      algebraic.Option[inventory.ImportMergePolicy]
	Bundle           algebraic.Option[inventory.ImportBundle]
	ExpectedRevision algebraic.Option[ports.Revision]
}

// NormalizeImportSyncMode 将零值同步模式兼容归一化为最安全的只增模式 ImportSyncAddOnly，
// 并对越界非法枚举值严格失败关闭。
func NormalizeImportSyncMode(raw inventory.ImportSyncMode) (inventory.ImportSyncMode, error) {
	if raw.IsZero() {
		return inventory.ImportSyncAddOnly, nil
	}
	if !raw.IsValid() {
		return inventory.ImportSyncInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "sync_mode"))
	}
	return raw, nil
}

// ValidateImportSource 校验三类互斥导入源（Bundle / Reader / FilePath）、同步模式、作用域、合并策略与可选 ExpectedRevision。
func ValidateImportSource(spec ImportSourceSpec) (inventory.ImportSyncMode, error) {
	mode, err := NormalizeImportSyncMode(spec.SyncMode)
	if err != nil {
		return inventory.ImportSyncInvalid, err
	}
	if err := validateImportOptionFields(spec); err != nil {
		return inventory.ImportSyncInvalid, err
	}
	if err := validateImportSourceExclusivity(spec); err != nil {
		return inventory.ImportSyncInvalid, err
	}
	if err := validateImportSyncScope(spec, mode); err != nil {
		return inventory.ImportSyncInvalid, err
	}
	return mode, nil
}

func validateImportOptionFields(spec ImportSourceSpec) error {
	if !spec.SymlinkPolicy.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SymlinkPolicy"))
	}
	if rev, ok := spec.ExpectedRevision.Get(); ok && !rev.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	}
	if mp, ok := spec.MergePolicy.Get(); ok && !mp.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "MergePolicy"))
	}
	if sc, ok := spec.SyncScope.Get(); ok && !sc.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SyncScope"))
	}
	return nil
}

func validateImportSourceExclusivity(spec ImportSourceSpec) error {
	b, hasBundle := spec.Bundle.Get()
	fp, hasFile := spec.FilePath.Get()
	hasFormat := strings.TrimSpace(spec.Format) != ""
	nonDefaultSymlink := spec.SymlinkPolicy != pathalg.SymlinkReject
	switch {
	case hasBundle && (hasFormat || spec.HasReader || hasFile || spec.FollowIncludes || nonDefaultSymlink):
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Bundle"), domi18n.Str("second", "Format/Reader/FilePath"))
	case hasBundle && !b.IsValid():
		return domi18n.WrapSentinel(ErrInvalidRequest, inventory.ErrInvalidImportBundle)
	case hasFile && spec.HasReader:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "FilePath"), domi18n.Str("second", "Reader"))
	case hasFile && (!hasFormat || !fp.IsValid()):
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "FilePath"))
	case spec.HasReader && !hasFormat:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Format"))
	case spec.HasReader && spec.FollowIncludes:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Reader"), domi18n.Str("second", "FollowIncludes"))
	case spec.HasReader && nonDefaultSymlink:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Reader"), domi18n.Str("second", "SymlinkPolicy"))
	case !hasBundle && !hasFile && !spec.HasReader:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "Bundle, (Format, Reader), (Format, FilePath)"))
	}
	return nil
}

func validateImportSyncScope(spec ImportSourceSpec, mode inventory.ImportSyncMode) error {
	sc, hasScope := spec.SyncScope.Get()
	if mode != inventory.ImportSyncAddOnly && !hasScope && spec.FilePath.IsNone() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvSyncScopeRequired, domi18n.Str("mode", mode.String()))
	}
	if fmtName := strings.ToLower(strings.TrimSpace(spec.Format)); hasScope && fmtName != "" && sc.Format() != fmtName {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMismatch,
			domi18n.Str("field", "sync_scope.format"), domi18n.BoundStr("actual", sc.Format()), domi18n.BoundStr("expected", fmtName))
	}
	return nil
}
