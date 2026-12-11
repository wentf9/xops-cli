package ports

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

type VaultReencryptRequestSpec struct {
	ExpectedGeneration algebraic.Option[uint64] `json:"expected_generation,omitzero"`
	DryRun             bool                     `json:"dry_run,omitzero"`
}

//xops:opaque
//xops:failclosed
type VaultReencryptRequest struct {
	s     VaultReencryptRequestSpec
	valid bool
}

func NewVaultReencryptRequest(spec VaultReencryptRequestSpec) (VaultReencryptRequest, error) {
	return VaultReencryptRequest{s: spec, valid: true}, nil
}
func (r VaultReencryptRequest) IsValid() bool { return r.valid }
func (r VaultReencryptRequest) IsZero() bool  { return !r.IsValid() }
func (r VaultReencryptRequest) ExpectedGeneration() algebraic.Option[uint64] {
	return algebraic.OrZero(r.IsValid(), r.s.ExpectedGeneration)
}
func (r VaultReencryptRequest) DryRun() bool { return r.IsValid() && r.s.DryRun }
func (r VaultReencryptRequest) Equal(o VaultReencryptRequest) bool {
	return r.IsValid() && o.IsValid() &&
		r.s.DryRun == o.s.DryRun &&
		optEqualFunc(r.s.ExpectedGeneration, o.s.ExpectedGeneration, func(a, b uint64) bool { return a == b })
}
func (r VaultReencryptRequest) MarshalJSONTo(e jEnc) error { return enc(e, r.IsValid(), r.s) }
func (r *VaultReencryptRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewVaultReencryptRequest)
}

type VaultReencryptReportSpec struct {
	PreviousGeneration uint64 `json:"previous_generation"`
	NewGeneration      uint64 `json:"new_generation"`
	DEKKeyID           string `json:"dek_key_id,omitzero"`
	ReencryptedItems   uint64 `json:"reencrypted_items"`
	DryRun             bool   `json:"dry_run,omitzero"`
}

//xops:opaque
//xops:failclosed
type VaultReencryptReport struct {
	s     VaultReencryptReportSpec
	valid bool
}

func NewVaultReencryptReport(spec VaultReencryptReportSpec) (VaultReencryptReport, error) {
	genOK := spec.NewGeneration > spec.PreviousGeneration || (spec.DryRun && spec.NewGeneration >= spec.PreviousGeneration)
	if !genOK {
		return VaultReencryptReport{}, fieldErr(ErrInvalidArgument, "vault_reencrypt_report")
	}
	if err := validateOptionalASCIIToken(spec.DEKKeyID, "dek_key_id"); err != nil {
		return VaultReencryptReport{}, err
	}
	return VaultReencryptReport{s: spec, valid: true}, nil
}
func (r VaultReencryptReport) IsValid() bool {
	return r.valid && (r.s.NewGeneration > r.s.PreviousGeneration || (r.s.DryRun && r.s.NewGeneration >= r.s.PreviousGeneration))
}
func (r VaultReencryptReport) IsZero() bool { return !r.IsValid() }
func (r VaultReencryptReport) PreviousGeneration() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.PreviousGeneration)
}
func (r VaultReencryptReport) NewGeneration() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.NewGeneration)
}
func (r VaultReencryptReport) DEKKeyID() string { return algebraic.OrZero(r.IsValid(), r.s.DEKKeyID) }
func (r VaultReencryptReport) ReencryptedItems() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.ReencryptedItems)
}
func (r VaultReencryptReport) DryRun() bool { return r.IsValid() && r.s.DryRun }
func (r VaultReencryptReport) Equal(o VaultReencryptReport) bool {
	return r.IsValid() && o.IsValid() && r.s == o.s
}
func (r VaultReencryptReport) MarshalJSONTo(e jEnc) error { return enc(e, r.IsValid(), r.s) }
func (r *VaultReencryptReport) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewVaultReencryptReport)
}

type VaultCloneRequestSpec struct {
	DestDir   pathalg.LocalDir `json:"dest_dir"`
	Overwrite bool             `json:"overwrite,omitzero"`
}

//xops:opaque
//xops:failclosed
type VaultCloneRequest struct {
	s     VaultCloneRequestSpec
	valid bool
}

func NewVaultCloneRequest(spec VaultCloneRequestSpec) (VaultCloneRequest, error) {
	if err := validateVaultLocalDir(spec.DestDir, "dest_dir"); err != nil {
		return VaultCloneRequest{}, err
	}
	return VaultCloneRequest{s: spec, valid: true}, nil
}
func (r VaultCloneRequest) IsValid() bool {
	return r.valid && r.s.DestDir.IsValid() && !isFilesystemRootLocalDir(r.s.DestDir)
}
func (r VaultCloneRequest) IsZero() bool { return !r.IsValid() }
func (r VaultCloneRequest) DestDir() pathalg.LocalDir {
	return algebraic.OrZero(r.IsValid(), r.s.DestDir)
}
func (r VaultCloneRequest) Overwrite() bool { return r.IsValid() && r.s.Overwrite }
func (r VaultCloneRequest) Equal(o VaultCloneRequest) bool {
	return r.IsValid() && o.IsValid() && r.s.DestDir.Equal(o.s.DestDir) && r.s.Overwrite == o.s.Overwrite
}
func (r VaultCloneRequest) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *VaultCloneRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewVaultCloneRequest) }

type VaultCloneReportSpec struct {
	DestDir       pathalg.LocalDir `json:"dest_dir"`
	Generation    uint64           `json:"generation"`
	CopiedItems   uint64           `json:"copied_items"`
	VerifiedFiles uint64           `json:"verified_files"`
}

//xops:opaque
//xops:failclosed
type VaultCloneReport struct {
	s     VaultCloneReportSpec
	valid bool
}

func NewVaultCloneReport(spec VaultCloneReportSpec) (VaultCloneReport, error) {
	if err := validateVaultLocalDir(spec.DestDir, "dest_dir"); err != nil {
		return VaultCloneReport{}, err
	}
	return VaultCloneReport{s: spec, valid: true}, nil
}
func (r VaultCloneReport) IsValid() bool {
	return r.valid && r.s.DestDir.IsValid() && !isFilesystemRootLocalDir(r.s.DestDir)
}
func (r VaultCloneReport) IsZero() bool { return !r.IsValid() }
func (r VaultCloneReport) DestDir() pathalg.LocalDir {
	return algebraic.OrZero(r.IsValid(), r.s.DestDir)
}
func (r VaultCloneReport) Generation() uint64  { return algebraic.OrZero(r.IsValid(), r.s.Generation) }
func (r VaultCloneReport) CopiedItems() uint64 { return algebraic.OrZero(r.IsValid(), r.s.CopiedItems) }
func (r VaultCloneReport) VerifiedFiles() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.VerifiedFiles)
}
func (r VaultCloneReport) Equal(o VaultCloneReport) bool {
	return r.IsValid() && o.IsValid() && r.s.DestDir.Equal(o.s.DestDir) &&
		r.s.Generation == o.s.Generation && r.s.CopiedItems == o.s.CopiedItems && r.s.VerifiedFiles == o.s.VerifiedFiles
}
func (r VaultCloneReport) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *VaultCloneReport) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewVaultCloneReport) }

type VaultRestoreRequestSpec struct {
	SourceDir pathalg.LocalDir `json:"source_dir"`
	Force     bool             `json:"force,omitzero"`
}

//xops:opaque
//xops:failclosed
type VaultRestoreRequest struct {
	s     VaultRestoreRequestSpec
	valid bool
}

func NewVaultRestoreRequest(spec VaultRestoreRequestSpec) (VaultRestoreRequest, error) {
	if err := validateVaultLocalDir(spec.SourceDir, "source_dir"); err != nil {
		return VaultRestoreRequest{}, err
	}
	return VaultRestoreRequest{s: spec, valid: true}, nil
}
func (r VaultRestoreRequest) IsValid() bool {
	return r.valid && r.s.SourceDir.IsValid() && !isFilesystemRootLocalDir(r.s.SourceDir)
}
func (r VaultRestoreRequest) IsZero() bool { return !r.IsValid() }
func (r VaultRestoreRequest) SourceDir() pathalg.LocalDir {
	return algebraic.OrZero(r.IsValid(), r.s.SourceDir)
}
func (r VaultRestoreRequest) Force() bool { return r.IsValid() && r.s.Force }
func (r VaultRestoreRequest) Equal(o VaultRestoreRequest) bool {
	return r.IsValid() && o.IsValid() && r.s.SourceDir.Equal(o.s.SourceDir) && r.s.Force == o.s.Force
}
func (r VaultRestoreRequest) MarshalJSONTo(e jEnc) error { return enc(e, r.IsValid(), r.s) }
func (r *VaultRestoreRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewVaultRestoreRequest)
}

type VaultRestoreReportSpec struct {
	SourceDir     pathalg.LocalDir `json:"source_dir"`
	Generation    uint64           `json:"generation"`
	RestoredItems uint64           `json:"restored_items"`
	VerifiedFiles uint64           `json:"verified_files"`
}

//xops:opaque
//xops:failclosed
type VaultRestoreReport struct {
	s     VaultRestoreReportSpec
	valid bool
}

func NewVaultRestoreReport(spec VaultRestoreReportSpec) (VaultRestoreReport, error) {
	if err := validateVaultLocalDir(spec.SourceDir, "source_dir"); err != nil {
		return VaultRestoreReport{}, err
	}
	return VaultRestoreReport{s: spec, valid: true}, nil
}
func (r VaultRestoreReport) IsValid() bool {
	return r.valid && r.s.SourceDir.IsValid() && !isFilesystemRootLocalDir(r.s.SourceDir)
}
func (r VaultRestoreReport) IsZero() bool { return !r.IsValid() }
func (r VaultRestoreReport) SourceDir() pathalg.LocalDir {
	return algebraic.OrZero(r.IsValid(), r.s.SourceDir)
}
func (r VaultRestoreReport) Generation() uint64 { return algebraic.OrZero(r.IsValid(), r.s.Generation) }
func (r VaultRestoreReport) RestoredItems() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.RestoredItems)
}
func (r VaultRestoreReport) VerifiedFiles() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.VerifiedFiles)
}
func (r VaultRestoreReport) Equal(o VaultRestoreReport) bool {
	return r.IsValid() && o.IsValid() && r.s.SourceDir.Equal(o.s.SourceDir) &&
		r.s.Generation == o.s.Generation && r.s.RestoredItems == o.s.RestoredItems && r.s.VerifiedFiles == o.s.VerifiedFiles
}
func (r VaultRestoreReport) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *VaultRestoreReport) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewVaultRestoreReport) }

type VaultPruneRequestSpec struct {
	DryRun bool `json:"dry_run,omitzero"`
}

//xops:opaque
//xops:failclosed
type VaultPruneRequest struct {
	s     VaultPruneRequestSpec
	valid bool
}

func NewVaultPruneRequest(spec VaultPruneRequestSpec) (VaultPruneRequest, error) {
	return VaultPruneRequest{s: spec, valid: true}, nil
}
func (r VaultPruneRequest) IsValid() bool { return r.valid }
func (r VaultPruneRequest) IsZero() bool  { return !r.IsValid() }
func (r VaultPruneRequest) DryRun() bool  { return r.IsValid() && r.s.DryRun }
func (r VaultPruneRequest) Equal(o VaultPruneRequest) bool {
	return r.IsValid() && o.IsValid() && r.s == o.s
}
func (r VaultPruneRequest) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *VaultPruneRequest) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewVaultPruneRequest) }

type VaultPruneReportSpec struct {
	DryRun               bool   `json:"dry_run,omitzero"`
	RemovedTempFiles     uint64 `json:"removed_temp_files"`
	RemovedReencryptDirs uint64 `json:"removed_reencrypt_dirs"`
	SkippedActiveLocks   uint64 `json:"skipped_active_locks"`
	ReclaimedBytes       uint64 `json:"reclaimed_bytes"`
}

//xops:opaque
//xops:failclosed
type VaultPruneReport struct {
	s     VaultPruneReportSpec
	valid bool
}

func NewVaultPruneReport(spec VaultPruneReportSpec) (VaultPruneReport, error) {
	return VaultPruneReport{s: spec, valid: true}, nil
}
func (r VaultPruneReport) IsValid() bool { return r.valid }
func (r VaultPruneReport) IsZero() bool  { return !r.IsValid() }
func (r VaultPruneReport) DryRun() bool  { return r.IsValid() && r.s.DryRun }
func (r VaultPruneReport) RemovedTempFiles() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.RemovedTempFiles)
}
func (r VaultPruneReport) RemovedReencryptDirs() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.RemovedReencryptDirs)
}
func (r VaultPruneReport) SkippedActiveLocks() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.SkippedActiveLocks)
}
func (r VaultPruneReport) ReclaimedBytes() uint64 {
	return algebraic.OrZero(r.IsValid(), r.s.ReclaimedBytes)
}
func (r VaultPruneReport) Equal(o VaultPruneReport) bool {
	return r.IsValid() && o.IsValid() && r.s == o.s
}
func (r VaultPruneReport) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *VaultPruneReport) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewVaultPruneReport) }
