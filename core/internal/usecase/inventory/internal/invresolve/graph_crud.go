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

type streamOnlyFormatImporter struct {
	inner ports.FormatImporter
}

func (w streamOnlyFormatImporter) Format() string { return w.inner.Format() }

func (w streamOnlyFormatImporter) Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error) {
	return w.inner.Import(ctx, sourceName, r)
}

func StripFileFormatImporter(imp ports.FormatImporter) ports.FormatImporter {
	if imp == nil {
		return nil
	}
	if _, already := imp.(streamOnlyFormatImporter); already {
		return imp
	}
	return streamOnlyFormatImporter{inner: imp}
}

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

func UpsertAsset[T any](items []T, item T, upd bool, kind, id string, match func(T) bool) ([]T, T, error) {
	idx := slices.IndexFunc(items, match)
	switch {
	case !upd && idx >= 0:
		return nil, algebraic.Zero[T](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", kind), domi18n.BoundStr("value", id))
	case upd && idx < 0:
		return nil, algebraic.Zero[T](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id)
	case upd:
		prev := items[idx]
		items[idx] = item
		return items, prev, nil
	default:
		return append(items, item), algebraic.Zero[T](), nil
	}
}

func RemoveProtectedAsset[T any](items []T, kind, id string, match func(T) bool, canDel func() (bool, []inventory.AssetReference)) ([]T, T, error) {
	idx := slices.IndexFunc(items, match)
	if idx < 0 {
		return nil, algebraic.Zero[T](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id)
	}
	if ok, refs := canDel(); !ok {
		return nil, algebraic.Zero[T](), NewAssetReferencedError(kind, id, refs)
	}
	rem := items[idx]
	return slices.Delete(items, idx, idx+1), rem, nil
}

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

func SecretRefsIf(ok bool, fn func() []secret.Ref) []secret.Ref {
	if !ok {
		return nil
	}
	return fn()
}

func NodePrivSecretRefs(n inventory.Node) []secret.Ref {
	if ref, ok := n.PrivilegePasswordRef().Get(); ok {
		return []secret.Ref{ref}
	}
	return nil
}

func SecretRefsForIdentity(g inventory.Graph, id inventory.IdentityID) []secret.Ref {
	owner := id.String()
	var out []secret.Ref
	for _, sr := range g.AllSecretReferences() {
		if sr.Location.IsIdentityAuthLocation() && sr.OwnerID == owner {
			out = append(out, sr.Ref)
		}
	}
	slices.SortFunc(out, secret.Ref.Compare)
	return slices.CompactFunc(out, secret.Ref.Equal)
}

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

func NormalizeImportSyncMode(raw inventory.ImportSyncMode) (inventory.ImportSyncMode, error) {
	if raw.IsZero() {
		return inventory.ImportSyncAddOnly, nil
	}
	if !raw.IsValid() {
		return inventory.ImportSyncInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "sync_mode"))
	}
	return raw, nil
}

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
	if !spec.SymlinkPolicy.AllowsOperatorRead() {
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
