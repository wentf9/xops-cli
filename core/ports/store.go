package ports

import (
	"cmp"
	"context"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
)

//xops:opaque
//xops:failclosed
type Revision struct{ value string }

func ParseRevision(raw string) (Revision, error) {
	if !isValidASCIIToken(raw, maxPortTokenLen) {
		return Revision{}, domi18n.EF(ErrInvalidRevision, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "revision"), domi18n.BoundStr("value", raw))
	}
	return Revision{value: raw}, nil
}
func (r Revision) IsValid() bool          { return r.value != "" }
func (r Revision) IsZero() bool           { return r.value == "" }
func (r Revision) String() string         { return r.value }
func (r Revision) Equal(o Revision) bool  { return r.IsValid() && o.IsValid() && r.value == o.value }
func (r Revision) Compare(o Revision) int { return cmp.Compare(r.value, o.value) }
func (r Revision) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, r.IsValid(), r.value, ErrInvalidRevision)
}
func (r Revision) MarshalText() ([]byte, error) { return r.AppendText(nil) }
func (r *Revision) UnmarshalText(t []byte) error {
	return unmarshalTextWithReset(r, Revision{}, t, ErrNilReceiver, ParseRevision)
}

//xops:opaque
//xops:failclosed
type InventorySnapshot struct {
	revision Revision
	graph    inventory.Graph
	valid    bool
}

func NewInventorySnapshot(revision Revision, graph inventory.Graph) (InventorySnapshot, error) {
	if !revision.IsValid() {
		return InventorySnapshot{}, domi18n.EF(ErrInvalidRevision, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "revision"))
	}
	if !graph.IsValid() {
		return InventorySnapshot{}, domi18n.WrapSentinel(ErrInvalidArgument, inventory.ErrInvalidGraph)
	}
	return InventorySnapshot{revision: revision, graph: graph, valid: true}, nil
}
func (s InventorySnapshot) IsValid() bool {
	return s.valid && s.revision.IsValid() && s.graph.IsValid()
}
func (s InventorySnapshot) IsZero() bool           { return !s.IsValid() }
func (s InventorySnapshot) Revision() Revision     { return s.revision }
func (s InventorySnapshot) Graph() inventory.Graph { return s.graph }

// 严分 Committed、NotApplied、AppliedNotDurable（Applied && !Durable）与 OutcomeUnknown 四态。
//
//xops:opaque
//xops:failclosed
type DurabilityOutcome struct {
	status   fsm.DurabilityStatus
	revision algebraic.Option[Revision]
	detail   string
	valid    bool
}

func NewDurabilityCommitted(revision Revision) (DurabilityOutcome, error) {
	if !revision.IsValid() {
		return DurabilityOutcome{}, domi18n.EF(ErrInvalidDurability, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "revision"))
	}
	return DurabilityOutcome{status: fsm.DurabilityCommitted, revision: algebraic.Some(revision), valid: true}, nil
}

func NewDurabilityNotApplied(detail string) (DurabilityOutcome, error) {
	return newDurDetail(fsm.DurabilityNotApplied, algebraic.None[Revision](), detail, true)
}

func NewDurabilityAppliedNotDurable(revision algebraic.Option[Revision], detail string) (DurabilityOutcome, error) {
	if rev, ok := revision.Get(); ok && !rev.IsValid() {
		return DurabilityOutcome{}, fieldErr(ErrInvalidDurability, "revision")
	}
	return newDurDetail(fsm.DurabilityAppliedNotDurable, revision, detail, false)
}

func NewDurabilityOutcomeUnknown(detail string) (DurabilityOutcome, error) {
	return newDurDetail(fsm.DurabilityOutcomeUnknown, algebraic.None[Revision](), detail, false)
}
func newDurDetail(st fsm.DurabilityStatus, rev algebraic.Option[Revision], detail string, allowEmpty bool) (DurabilityOutcome, error) {
	clean, err := sanitizeBoundedText(detail, maxPortDetailBytes, allowEmpty, ErrInvalidDurability)
	if err != nil {
		return DurabilityOutcome{}, err
	}
	return DurabilityOutcome{status: st, revision: rev, detail: clean, valid: true}, nil
}
func (d DurabilityOutcome) IsValid() bool {
	rev, ok := d.revision.Get()
	return isValidDurabilityState(d.valid, d.status, ok, rev.IsValid(), d.detail)
}
func (d DurabilityOutcome) IsZero() bool { return !d.IsValid() }
func (d DurabilityOutcome) Status() fsm.DurabilityStatus {
	return algebraic.OrZero(d.IsValid(), d.status)
}
func (d DurabilityOutcome) Applied() bool                        { return d.IsValid() && d.status.Applied() }
func (d DurabilityOutcome) Durable() bool                        { return d.IsValid() && d.status.Durable() }
func (d DurabilityOutcome) Revision() algebraic.Option[Revision] { return d.revision }
func (d DurabilityOutcome) Detail() string                       { return d.detail }
func (d DurabilityOutcome) Equal(o DurabilityOutcome) bool {
	return d.IsValid() && o.IsValid() && d.status == o.status && d.detail == o.detail && optEqualFunc(d.revision, o.revision, Revision.Equal)
}
func (d DurabilityOutcome) MarshalJSONTo(e jEnc) error {
	return encE(e, d.IsValid(), ErrInvalidDurability, durWire{Status: d.status, Revision: d.revision, Detail: d.detail})
}
func (d *DurabilityOutcome) UnmarshalJSONFrom(c jDec) error {
	return decE(d, c, ErrInvalidDurability, decodeDurabilityWire)
}

//xops:opaque
//xops:failclosed
type JournalGenerationSnapshot struct {
	generation uint64
	records    []fsm.TransferJournalRecord
	corrupt    bool
	err        error
	valid      bool
}

func NewJournalGenerationSnapshot(generation uint64, records []fsm.TransferJournalRecord) (JournalGenerationSnapshot, error) {
	cloned, err := validateJournalRecords(generation, records, true, "journal_generation_snapshot")
	if err != nil {
		return JournalGenerationSnapshot{}, err
	}
	return JournalGenerationSnapshot{generation: generation, records: cloned, valid: true}, nil
}

func NewCorruptJournalGenerationSnapshot(generation uint64, cause error, partialPrefix ...fsm.TransferJournalRecord) (JournalGenerationSnapshot, error) {
	if cause == nil {
		return JournalGenerationSnapshot{}, fieldErr(ErrInvalidArgument, "corrupt_journal_generation_snapshot")
	}
	cloned, err := validateJournalRecords(generation, partialPrefix, false, "corrupt_journal_generation_snapshot")
	if err != nil {
		return JournalGenerationSnapshot{}, err
	}
	return JournalGenerationSnapshot{generation: generation, records: cloned, corrupt: true, err: cause, valid: true}, nil
}
func (s JournalGenerationSnapshot) IsValid() bool {
	return s.valid && s.generation > 0 && ((s.corrupt && s.err != nil) || (!s.corrupt && s.err == nil && len(s.records) > 0))
}
func (s JournalGenerationSnapshot) IsZero() bool { return !s.IsValid() }
func (s JournalGenerationSnapshot) Generation() uint64 {
	return algebraic.OrZero(s.IsValid(), s.generation)
}
func (s JournalGenerationSnapshot) Records() []fsm.TransferJournalRecord {
	if s.IsValid() && !s.corrupt {
		return slices.Clone(s.records)
	}
	return nil
}

func (s JournalGenerationSnapshot) PartialRecords() []fsm.TransferJournalRecord {
	if s.IsValid() && s.corrupt && len(s.records) > 0 {
		return slices.Clone(s.records)
	}
	return nil
}
func (s JournalGenerationSnapshot) Corrupt() bool { return !s.IsValid() || s.corrupt }
func (s JournalGenerationSnapshot) Err() error {
	if !s.IsValid() {
		return ErrCorruptData
	}
	return s.err
}
func (s JournalGenerationSnapshot) Equal(o JournalGenerationSnapshot) bool {
	return s.IsValid() && o.IsValid() && s.generation == o.generation && s.corrupt == o.corrupt &&
		slices.EqualFunc(s.records, o.records, fsm.TransferJournalRecord.Equal) &&
		((s.err == nil && o.err == nil) || (s.err != nil && o.err != nil && s.err.Error() == o.err.Error()))
}

type FileImportOptionsSpec struct {
	FollowIncludes bool                  `json:"follow_includes,omitzero"`
	SyncSourceKey  string                `json:"sync_source_key,omitzero"`
	SymlinkPolicy  pathalg.SymlinkPolicy `json:"symlink_policy,omitzero"`
}

//xops:opaque
//xops:failclosed
type FileImportOptions struct {
	s     FileImportOptionsSpec
	valid bool
}

func DefaultFileImportOptions() FileImportOptions {
	return FileImportOptions{valid: true}
}

func NewFileImportOptions(spec FileImportOptionsSpec) (FileImportOptions, error) {
	if !spec.SymlinkPolicy.AllowsOperatorRead() {
		return FileImportOptions{}, fieldErr(ErrInvalidArgument, "symlink_policy")
	}
	key, err := validateOptionalSyncSourceKey(spec.SyncSourceKey, ErrInvalidArgument)
	if err != nil {
		return FileImportOptions{}, err
	}
	spec.SyncSourceKey = key
	return FileImportOptions{s: spec, valid: true}, nil
}
func (o FileImportOptions) IsValid() bool        { return o.valid && o.s.SymlinkPolicy.AllowsOperatorRead() }
func (o FileImportOptions) IsZero() bool         { return !o.IsValid() }
func (o FileImportOptions) FollowIncludes() bool { return o.IsValid() && o.s.FollowIncludes }
func (o FileImportOptions) SyncSourceKey() string {
	return algebraic.OrZero(o.IsValid(), o.s.SyncSourceKey)
}
func (o FileImportOptions) SymlinkPolicy() pathalg.SymlinkPolicy {
	return algebraic.OrZero(o.IsValid(), o.s.SymlinkPolicy)
}
func (o FileImportOptions) Equal(other FileImportOptions) bool {
	return o.IsValid() && other.IsValid() && o.s == other.s
}
func (o FileImportOptions) MarshalJSONTo(e jEnc) error      { return enc(e, o.IsValid(), o.s) }
func (o *FileImportOptions) UnmarshalJSONFrom(c jDec) error { return dec(o, c, NewFileImportOptions) }

type TabularImportOptionsSpec struct {
	IgnoreUnknownColumns bool                                   `json:"ignore_unknown_columns,omitzero"`
	ColumnMap            map[string]string                      `json:"column_map,omitzero"`
	DefaultProfiles      []inventory.ProfileID                  `json:"default_profiles,omitzero"`
	DefaultIdentity      algebraic.Option[inventory.IdentityID] `json:"default_identity,omitzero"`
	DefaultAuthKind      string                                 `json:"default_auth_kind,omitzero"`
	DefaultUser          algebraic.Option[option.Username]      `json:"default_user,omitzero"`
	Sheet                string                                 `json:"sheet,omitzero"`
}

//xops:opaque
//xops:failclosed
type TabularImportOptions struct {
	ignoreUnknownColumns bool
	columnMap            map[string]string
	defaultProfiles      []inventory.ProfileID
	defaultIdentity      algebraic.Option[inventory.IdentityID]
	defaultAuthKind      string
	defaultUser          algebraic.Option[option.Username]
	sheet                string
	valid                bool
}

const maxTabularDefaultProfiles = 8

func DefaultTabularImportOptions() TabularImportOptions {
	return TabularImportOptions{valid: true}
}

func NewTabularImportOptions(spec TabularImportOptionsSpec) (TabularImportOptions, error) {
	normMap, err := validateTabularColumnMap(spec.ColumnMap)
	if err != nil {
		return TabularImportOptions{}, err
	}
	profs, err := validateTabularDefaultProfiles(spec.DefaultProfiles)
	if err != nil {
		return TabularImportOptions{}, err
	}
	if id, ok := spec.DefaultIdentity.Get(); ok && !id.IsValid() {
		return TabularImportOptions{}, fieldErr(ErrInvalidArgument, "default_identity")
	}
	authKind := strings.ToLower(strings.TrimSpace(spec.DefaultAuthKind))
	if authKind != "" && authKind != "agent" && authKind != "password_prompt" && authKind != "private_key" {
		return TabularImportOptions{}, fieldErr(ErrInvalidArgument, "default_auth_kind")
	}
	if spec.DefaultIdentity.IsSome() && authKind != "" {
		return TabularImportOptions{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonMutuallyExclusive,
			domi18n.Str("first", "default_identity"), domi18n.Str("second", "default_auth_kind"))
	}
	if u, ok := spec.DefaultUser.Get(); ok && !u.IsValid() {
		return TabularImportOptions{}, fieldErr(ErrInvalidArgument, "default_user")
	}
	sheet := strings.TrimSpace(spec.Sheet)
	if sheet != "" && security.HasForbiddenStrictText(sheet) {
		return TabularImportOptions{}, fieldErr(ErrInvalidArgument, "sheet")
	}
	return TabularImportOptions{
		ignoreUnknownColumns: spec.IgnoreUnknownColumns,
		columnMap:            normMap,
		defaultProfiles:      profs,
		defaultIdentity:      spec.DefaultIdentity,
		defaultAuthKind:      authKind,
		defaultUser:          spec.DefaultUser,
		sheet:                sheet,
		valid:                true,
	}, nil
}

func validateTabularColumnMap(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	norm := make(map[string]string, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		v := raw[k]
		tk, tv := strings.TrimSpace(k), strings.TrimSpace(v)
		if tk == "" || tv == "" || security.HasForbiddenStrictText(tk) || security.HasForbiddenStrictText(tv) {
			return nil, fieldErr(ErrInvalidArgument, "column_map")
		}
		lk := strings.ToLower(tk)
		if seen[lk] {
			return nil, fieldErr(ErrInvalidArgument, "column_map")
		}
		seen[lk] = true
		norm[tk] = tv
	}
	return norm, nil
}

func validateTabularDefaultProfiles(raw []inventory.ProfileID) ([]inventory.ProfileID, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxTabularDefaultProfiles {
		return nil, fieldErr(ErrInvalidArgument, "default_profiles")
	}
	out := make([]inventory.ProfileID, 0, len(raw))
	seen := make(map[inventory.ProfileID]bool, len(raw))
	for _, pid := range raw {
		if !pid.IsValid() || seen[pid] {
			return nil, fieldErr(ErrInvalidArgument, "default_profiles")
		}
		seen[pid] = true
		out = append(out, pid)
	}
	return out, nil
}

func (o TabularImportOptions) IsValid() bool { return o.valid }
func (o TabularImportOptions) IsZero() bool  { return !o.IsValid() }
func (o TabularImportOptions) IgnoreUnknownColumns() bool {
	return o.IsValid() && o.ignoreUnknownColumns
}
func (o TabularImportOptions) DefaultAuthKind() string {
	return algebraic.OrZero(o.IsValid(), o.defaultAuthKind)
}
func (o TabularImportOptions) DefaultIdentity() algebraic.Option[inventory.IdentityID] {
	return algebraic.OrZero(o.IsValid(), o.defaultIdentity)
}
func (o TabularImportOptions) DefaultUser() algebraic.Option[option.Username] {
	return algebraic.OrZero(o.IsValid(), o.defaultUser)
}
func (o TabularImportOptions) Sheet() string { return algebraic.OrZero(o.IsValid(), o.sheet) }
func (o TabularImportOptions) DefaultProfiles() []inventory.ProfileID {
	if !o.IsValid() || len(o.defaultProfiles) == 0 {
		return nil
	}
	return slices.Clone(o.defaultProfiles)
}
func (o TabularImportOptions) HasOptions() bool {
	return o.IsValid() && (o.ignoreUnknownColumns || len(o.columnMap) > 0 ||
		len(o.defaultProfiles) > 0 || o.defaultIdentity.IsSome() ||
		o.defaultAuthKind != "" || o.defaultUser.IsSome() || o.sheet != "")
}
func (o TabularImportOptions) ColumnMap() map[string]string {
	if !o.IsValid() || len(o.columnMap) == 0 {
		return nil
	}
	return maps.Clone(o.columnMap)
}
func (o TabularImportOptions) Equal(other TabularImportOptions) bool {
	return o.IsValid() && other.IsValid() &&
		o.ignoreUnknownColumns == other.ignoreUnknownColumns &&
		o.defaultAuthKind == other.defaultAuthKind &&
		o.sheet == other.sheet &&
		maps.Equal(o.columnMap, other.columnMap) &&
		slices.EqualFunc(o.defaultProfiles, other.defaultProfiles, inventory.ProfileID.Equal) &&
		optEqualFunc(o.defaultIdentity, other.defaultIdentity, inventory.IdentityID.Equal) &&
		optEqualFunc(o.defaultUser, other.defaultUser, option.Username.Equal)
}

type InventoryStore interface {
	Load(ctx context.Context) (InventorySnapshot, error)
	CommitCAS(ctx context.Context, expected Revision, next inventory.Graph) (DurabilityOutcome, error)
}

type JournalStore interface {
	Append(ctx context.Context, record fsm.TransferJournalRecord) error
	Load(ctx context.Context, transferID security.OperationID) ([]fsm.TransferJournalRecord, error)
	LoadGenerations(ctx context.Context, transferID security.OperationID) ([]JournalGenerationSnapshot, error)
	PruneGeneration(ctx context.Context, transferID security.OperationID, generation uint64) error
	PruneSupersededGeneration(ctx context.Context, transferID security.OperationID, generation uint64) error
	ListActive(ctx context.Context) ([]security.OperationID, error)
	Delete(ctx context.Context, transferID security.OperationID) error
}

type FormatImporter interface {
	Format() string
	Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error)
}

type FileFormatImporter interface {
	FormatImporter
	ImportFile(ctx context.Context, path pathalg.LocalSourcePath, opts FileImportOptions) (inventory.ImportBundle, error)
}

type TabularFormatImporter interface {
	FormatImporter
	ImportWithOptions(ctx context.Context, sourceName string, r io.Reader, opts TabularImportOptions) (inventory.ImportBundle, error)
	ImportFileWithOptions(ctx context.Context, path pathalg.LocalSourcePath, fileOpts FileImportOptions, tabOpts TabularImportOptions) (inventory.ImportBundle, error)
}

// PasswordEnrollSecret holds a transient raw password extracted for one imported identity.
// Callers must Clear it on every exit path and never log, serialize, or persist Raw.
type PasswordEnrollSecret struct {
	IdentityID     inventory.IdentityID
	PlaceholderRef secret.Ref
	Raw            []byte
}

func (s *PasswordEnrollSecret) Clear() {
	if s == nil {
		return
	}
	clear(s.Raw)
	s.Raw = nil
}

// PasswordEnrollmentPayload pairs a password-free ImportBundle (holding only placeholder refs)
// with transient per-identity raw password buffers for local CLI enrollment.
type PasswordEnrollmentPayload struct {
	Bundle  inventory.ImportBundle
	Secrets []PasswordEnrollSecret
}

func (p *PasswordEnrollmentPayload) Clear() {
	if p == nil {
		return
	}
	for i := range p.Secrets {
		p.Secrets[i].Clear()
	}
	p.Secrets = nil
}

// PasswordEnrollFormatImporter is an opt-in seam implemented only by local CLI tabular importers.
// Plain Import and ImportFile never extract password columns.
type PasswordEnrollFormatImporter interface {
	TabularFormatImporter
	ImportWithPasswordEnroll(ctx context.Context, sourceName string, r io.Reader, tabOpts TabularImportOptions) (PasswordEnrollmentPayload, error)
	ImportFileWithPasswordEnroll(ctx context.Context, path pathalg.LocalSourcePath, fileOpts FileImportOptions, tabOpts TabularImportOptions) (PasswordEnrollmentPayload, error)
}

func ImportWithTabularOptions(
	ctx context.Context,
	imp FormatImporter,
	sourceName string,
	r io.Reader,
	tabOpts TabularImportOptions,
) (inventory.ImportBundle, error) {
	if ctx == nil {
		return algebraic.Zero[inventory.ImportBundle](), ErrNilContext
	}
	if imp == nil {
		return algebraic.Zero[inventory.ImportBundle](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "format_importer"))
	}
	if !tabOpts.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), fieldErr(ErrInvalidArgument, "tabular_import_options")
	}
	if !tabOpts.HasOptions() {
		return imp.Import(ctx, sourceName, r)
	}
	if ti, ok := imp.(TabularFormatImporter); ok {
		return ti.ImportWithOptions(ctx, sourceName, r, tabOpts)
	}
	return algebraic.Zero[inventory.ImportBundle](), ErrUnsupported
}

func ImportFileWithTabularOptions(
	ctx context.Context,
	imp FormatImporter,
	path pathalg.LocalSourcePath,
	fileOpts FileImportOptions,
	tabOpts TabularImportOptions,
) (inventory.ImportBundle, error) {
	if !tabOpts.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), fieldErr(ErrInvalidArgument, "tabular_import_options")
	}
	if !tabOpts.HasOptions() {
		return ImportFromFile(ctx, imp, path, fileOpts)
	}
	if ctx == nil {
		return algebraic.Zero[inventory.ImportBundle](), ErrNilContext
	}
	if imp == nil {
		return algebraic.Zero[inventory.ImportBundle](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "format_importer"))
	}
	if !path.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), fieldErr(ErrInvalidArgument, "path")
	}
	if !fileOpts.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), fieldErr(ErrInvalidArgument, "file_import_options")
	}
	if ti, ok := imp.(TabularFormatImporter); ok {
		return ti.ImportFileWithOptions(ctx, path, fileOpts, tabOpts)
	}
	return algebraic.Zero[inventory.ImportBundle](), ErrUnsupported
}

func ImportFromFile(
	ctx context.Context,
	imp FormatImporter,
	path pathalg.LocalSourcePath,
	opts FileImportOptions,
) (inventory.ImportBundle, error) {
	if ctx == nil {
		return algebraic.Zero[inventory.ImportBundle](), ErrNilContext
	}
	if imp == nil {
		return algebraic.Zero[inventory.ImportBundle](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "format_importer"))
	}
	if !path.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), fieldErr(ErrInvalidArgument, "path")
	}
	if !opts.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), fieldErr(ErrInvalidArgument, "file_import_options")
	}
	if fi, ok := imp.(FileFormatImporter); ok {
		return fi.ImportFile(ctx, path, opts)
	}
	return algebraic.Zero[inventory.ImportBundle](), ErrUnsupported
}
