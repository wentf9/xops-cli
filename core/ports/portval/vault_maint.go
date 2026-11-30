package portval

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// VaultKDFParamsSpec 是构造不可变 VaultKDFParams 的显式入参规格（Argon2id 参数三元组）。
type VaultKDFParamsSpec struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// VaultKDFParams 表示离线凭据库 Argon2id 密钥派生参数三元组；零值恒无效（fail-closed）。
//
//xops:opaque
//xops:failclosed
type VaultKDFParams struct {
	s     VaultKDFParamsSpec
	valid bool
}

// NewVaultKDFParams 校验时间轮次、内存（KiB）与并行度均为正整数并构造不可变 VaultKDFParams。
func NewVaultKDFParams(spec VaultKDFParamsSpec) (VaultKDFParams, error) {
	if err := pc.ValidateVaultKDFParams(spec.Time, spec.MemoryKiB, spec.Threads, ErrInvalidArgument); err != nil {
		return VaultKDFParams{}, err
	}
	return VaultKDFParams{s: spec, valid: true}, nil
}
func (p VaultKDFParams) IsValid() bool {
	return p.valid && p.s.Time > 0 && p.s.MemoryKiB > 0 && p.s.Threads > 0
}
func (p VaultKDFParams) IsZero() bool      { return !p.IsValid() }
func (p VaultKDFParams) Time() uint32      { return pc.OrZero(p.IsValid(), p.s.Time) }
func (p VaultKDFParams) MemoryKiB() uint32 { return pc.OrZero(p.IsValid(), p.s.MemoryKiB) }
func (p VaultKDFParams) Threads() uint8    { return pc.OrZero(p.IsValid(), p.s.Threads) }
func (p VaultKDFParams) Equal(o VaultKDFParams) bool {
	return p.IsValid() && o.IsValid() && p.s == o.s
}
func (p VaultKDFParams) MarshalJSONTo(e jEnc) error      { return enc(e, p.IsValid(), p.s) }
func (p *VaultKDFParams) UnmarshalJSONFrom(c jDec) error { return dec(p, c, NewVaultKDFParams) }

// VaultInspectReportSpec 是构造不可变 VaultInspectReport 的显式入参规格（零明文、零 SecretBox）。
type VaultInspectReportSpec struct {
	FormatVersion      uint32                           `json:"format_version"`
	UnlockMode         VaultUnlockMode                  `json:"unlock_mode"`
	KDF                string                           `json:"kdf,omitzero"`
	KDFParams          algebraic.Option[VaultKDFParams] `json:"kdf_params,omitzero"`
	KDFIsolation       string                           `json:"kdf_isolation,omitzero"`
	Generation         uint64                           `json:"generation"`
	DEKKeyID           string                           `json:"dek_key_id,omitzero"`
	ItemCount          uint64                           `json:"item_count"`
	CorruptItems       uint64                           `json:"corrupt_items,omitzero"`
	OrphanTempFiles    uint64                           `json:"orphan_temp_files,omitzero"`
	StaleReencryptDirs uint64                           `json:"stale_reencrypt_dirs,omitzero"`
	KnownStores        []string                         `json:"known_stores,omitzero"`
}

// VaultInspectReport 表示离线凭据库只读体检快照（含格式版本、解锁模式、KDF 参数/隔离级别、代际与完整性计数）；
// 零值恒无效（fail-closed）。
//
//xops:opaque
//xops:failclosed
type VaultInspectReport struct {
	s     VaultInspectReportSpec
	valid bool
}

// NewVaultInspectReport 校验只读体检字段并构造不可变 VaultInspectReport（KnownStores 规范排序去重）。
func NewVaultInspectReport(spec VaultInspectReportSpec) (VaultInspectReport, error) {
	if spec.FormatVersion == 0 || !spec.UnlockMode.IsValid() {
		return VaultInspectReport{}, pc.FieldErr(ErrInvalidArgument, "vault_inspect_report")
	}
	if kp, ok := spec.KDFParams.Get(); ok && !kp.IsValid() {
		return VaultInspectReport{}, pc.FieldErr(ErrInvalidArgument, "kdf_params")
	}
	if err := pc.FirstErr(
		pc.ValidateOptionalASCIIToken(spec.KDF, "kdf", ErrInvalidArgument),
		pc.ValidateOptionalASCIIToken(spec.KDFIsolation, "kdf_isolation", ErrInvalidArgument),
		pc.ValidateOptionalASCIIToken(spec.DEKKeyID, "dek_key_id", ErrInvalidArgument),
	); err != nil {
		return VaultInspectReport{}, err
	}
	stores, err := pc.NormalizeKnownStores(spec.KnownStores, ErrInvalidArgument)
	if err != nil {
		return VaultInspectReport{}, err
	}
	spec.KnownStores = stores
	return VaultInspectReport{s: spec, valid: true}, nil
}
func (r VaultInspectReport) IsValid() bool {
	if !r.valid || r.s.FormatVersion == 0 || !r.s.UnlockMode.IsValid() {
		return false
	}
	if kp, ok := r.s.KDFParams.Get(); ok && !kp.IsValid() {
		return false
	}
	return true
}
func (r VaultInspectReport) IsZero() bool          { return !r.IsValid() }
func (r VaultInspectReport) FormatVersion() uint32 { return pc.OrZero(r.IsValid(), r.s.FormatVersion) }
func (r VaultInspectReport) UnlockMode() VaultUnlockMode {
	return pc.OrZero(r.IsValid(), r.s.UnlockMode)
}
func (r VaultInspectReport) KDF() string { return pc.OrZero(r.IsValid(), r.s.KDF) }
func (r VaultInspectReport) KDFParams() algebraic.Option[VaultKDFParams] {
	return pc.OrZero(r.IsValid(), r.s.KDFParams)
}
func (r VaultInspectReport) KDFTime() uint32 {
	kp, ok := r.KDFParams().Get()
	return pc.OrZero(ok, kp.Time())
}
func (r VaultInspectReport) KDFMemoryKiB() uint32 {
	kp, ok := r.KDFParams().Get()
	return pc.OrZero(ok, kp.MemoryKiB())
}
func (r VaultInspectReport) KDFThreads() uint8 {
	kp, ok := r.KDFParams().Get()
	return pc.OrZero(ok, kp.Threads())
}
func (r VaultInspectReport) KDFIsolation() string { return pc.OrZero(r.IsValid(), r.s.KDFIsolation) }
func (r VaultInspectReport) Generation() uint64   { return pc.OrZero(r.IsValid(), r.s.Generation) }
func (r VaultInspectReport) DEKKeyID() string     { return pc.OrZero(r.IsValid(), r.s.DEKKeyID) }
func (r VaultInspectReport) ItemCount() uint64    { return pc.OrZero(r.IsValid(), r.s.ItemCount) }
func (r VaultInspectReport) CorruptItems() uint64 { return pc.OrZero(r.IsValid(), r.s.CorruptItems) }
func (r VaultInspectReport) OrphanTempFiles() uint64 {
	return pc.OrZero(r.IsValid(), r.s.OrphanTempFiles)
}
func (r VaultInspectReport) StaleReencryptDirs() uint64 {
	return pc.OrZero(r.IsValid(), r.s.StaleReencryptDirs)
}
func (r VaultInspectReport) KnownStores() []string {
	return pc.PickIf(r.IsValid(), slices.Clone(r.s.KnownStores), nil)
}
func (r VaultInspectReport) Equal(o VaultInspectReport) bool {
	return r.IsValid() && o.IsValid() &&
		r.s.FormatVersion == o.s.FormatVersion &&
		r.s.UnlockMode == o.s.UnlockMode &&
		r.s.KDF == o.s.KDF &&
		pc.OptEqualFunc(r.s.KDFParams, o.s.KDFParams, VaultKDFParams.Equal) &&
		r.s.KDFIsolation == o.s.KDFIsolation &&
		r.s.Generation == o.s.Generation &&
		r.s.DEKKeyID == o.s.DEKKeyID &&
		r.s.ItemCount == o.s.ItemCount &&
		r.s.CorruptItems == o.s.CorruptItems &&
		r.s.OrphanTempFiles == o.s.OrphanTempFiles &&
		r.s.StaleReencryptDirs == o.s.StaleReencryptDirs &&
		slices.Equal(r.s.KnownStores, o.s.KnownStores)
}
func (r VaultInspectReport) MarshalJSONTo(e jEnc) error { return enc(e, r.IsValid(), r.s) }
func (r *VaultInspectReport) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewVaultInspectReport)
}

// VaultRewrapRequestSpec 是构造不可变 VaultRewrapRequest 的显式入参规格（口令经独立借用形参传入，严禁含 SecretBox）。
type VaultRewrapRequestSpec struct {
	TargetUnlockMode VaultUnlockMode                           `json:"target_unlock_mode"`
	KDFParams        algebraic.Option[VaultKDFParams]          `json:"kdf_params,omitzero"`
	NewKeyFileDir    algebraic.Option[pathalg.LocalDir]        `json:"new_key_file_dir,omitzero"`
	NewKeyFileDest   algebraic.Option[pathalg.LocalRootedDest] `json:"new_key_file_dest,omitzero"`
}

// VaultRewrapRequest 表示重写离线凭据库包装密钥（改密、passphrase <-> key_file 互切或 KDF 参数升级）的不可变请求；
// 零值恒无效（fail-closed）。
//
//xops:opaque
//xops:failclosed
type VaultRewrapRequest struct {
	s     VaultRewrapRequestSpec
	valid bool
}

// NewVaultRewrapRequest 校验目标解锁模式与互斥参数（passphrase 禁设 NewKeyFileDir/NewKeyFileDest，key_file 禁设 KDFParams；
// NewKeyFileDir 与 NewKeyFileDest 必须成对出现且目录不得为文件系统根）并构造不可变请求。
func NewVaultRewrapRequest(spec VaultRewrapRequestSpec) (VaultRewrapRequest, error) {
	if !isValidVaultRewrapSpec(spec) {
		return VaultRewrapRequest{}, pc.FieldErr(ErrInvalidArgument, "vault_rewrap_request")
	}
	return VaultRewrapRequest{s: spec, valid: true}, nil
}

func isValidVaultRewrapSpec(spec VaultRewrapRequestSpec) bool {
	if !spec.TargetUnlockMode.IsValid() {
		return false
	}
	if kp, ok := spec.KDFParams.Get(); ok {
		if !kp.IsValid() || spec.TargetUnlockMode != VaultUnlockModePassphrase {
			return false
		}
	}
	dir, hasDir := spec.NewKeyFileDir.Get()
	dest, hasDest := spec.NewKeyFileDest.Get()
	if hasDir != hasDest {
		return false
	}
	if hasDir {
		if spec.TargetUnlockMode != VaultUnlockModeKeyFile || !dest.IsValid() ||
			!dir.IsValid() || pc.IsFilesystemRootLocalDir(dir) {
			return false
		}
	}
	return true
}

func (r VaultRewrapRequest) IsValid() bool { return r.valid && isValidVaultRewrapSpec(r.s) }
func (r VaultRewrapRequest) IsZero() bool  { return !r.IsValid() }
func (r VaultRewrapRequest) TargetUnlockMode() VaultUnlockMode {
	return pc.OrZero(r.IsValid(), r.s.TargetUnlockMode)
}
func (r VaultRewrapRequest) KDFParams() algebraic.Option[VaultKDFParams] {
	return pc.OrZero(r.IsValid(), r.s.KDFParams)
}
func (r VaultRewrapRequest) NewKeyFileDir() algebraic.Option[pathalg.LocalDir] {
	return pc.OrZero(r.IsValid(), r.s.NewKeyFileDir)
}
func (r VaultRewrapRequest) NewKeyFileDest() algebraic.Option[pathalg.LocalRootedDest] {
	return pc.OrZero(r.IsValid(), r.s.NewKeyFileDest)
}
func (r VaultRewrapRequest) Equal(o VaultRewrapRequest) bool {
	return r.IsValid() && o.IsValid() &&
		r.s.TargetUnlockMode == o.s.TargetUnlockMode &&
		pc.OptEqualFunc(r.s.KDFParams, o.s.KDFParams, VaultKDFParams.Equal) &&
		pc.OptEqualFunc(r.s.NewKeyFileDir, o.s.NewKeyFileDir, pathalg.LocalDir.Equal) &&
		pc.OptEqualFunc(r.s.NewKeyFileDest, o.s.NewKeyFileDest, pathalg.LocalRootedDest.Equal)
}
func (r VaultRewrapRequest) MarshalJSONTo(e jEnc) error { return enc(e, r.IsValid(), r.s) }
func (r *VaultRewrapRequest) UnmarshalJSONFrom(c jDec) error {
	return dec(r, c, NewVaultRewrapRequest)
}

// VaultRewrapReportSpec 是构造不可变 VaultRewrapReport 的显式入参规格。
type VaultRewrapReportSpec struct {
	PreviousUnlockMode VaultUnlockMode                  `json:"previous_unlock_mode"`
	UnlockMode         VaultUnlockMode                  `json:"unlock_mode"`
	KDF                string                           `json:"kdf,omitzero"`
	KDFParams          algebraic.Option[VaultKDFParams] `json:"kdf_params,omitzero"`
	Generation         uint64                           `json:"generation"`
	KeyFilePath        string                           `json:"key_file_path,omitzero"`
}

// VaultRewrapReport 表示离线凭据库 Rewrap 完成后的不可变结果快照；零值恒无效（fail-closed）。
//
//xops:opaque
//xops:failclosed
type VaultRewrapReport struct {
	s     VaultRewrapReportSpec
	valid bool
}

// NewVaultRewrapReport 校验前后解锁模式与可选 KDF/密钥文件路径并构造不可变报告。
func NewVaultRewrapReport(spec VaultRewrapReportSpec) (VaultRewrapReport, error) {
	if !spec.PreviousUnlockMode.IsValid() || !spec.UnlockMode.IsValid() {
		return VaultRewrapReport{}, pc.FieldErr(ErrInvalidArgument, "vault_rewrap_report")
	}
	if kp, ok := spec.KDFParams.Get(); ok && !kp.IsValid() {
		return VaultRewrapReport{}, pc.FieldErr(ErrInvalidArgument, "kdf_params")
	}
	if err := pc.ValidateOptionalASCIIToken(spec.KDF, "kdf", ErrInvalidArgument); err != nil {
		return VaultRewrapReport{}, err
	}
	cleanKeyPath, err := pc.SanitizeBoundedText(spec.KeyFilePath, maxPortDetailBytes, true, ErrInvalidArgument)
	if err != nil {
		return VaultRewrapReport{}, err
	}
	spec.KeyFilePath = cleanKeyPath
	return VaultRewrapReport{s: spec, valid: true}, nil
}
func (r VaultRewrapReport) IsValid() bool {
	if !r.valid || !r.s.PreviousUnlockMode.IsValid() || !r.s.UnlockMode.IsValid() {
		return false
	}
	if kp, ok := r.s.KDFParams.Get(); ok && !kp.IsValid() {
		return false
	}
	return true
}
func (r VaultRewrapReport) IsZero() bool { return !r.IsValid() }
func (r VaultRewrapReport) PreviousUnlockMode() VaultUnlockMode {
	return pc.OrZero(r.IsValid(), r.s.PreviousUnlockMode)
}
func (r VaultRewrapReport) UnlockMode() VaultUnlockMode {
	return pc.OrZero(r.IsValid(), r.s.UnlockMode)
}
func (r VaultRewrapReport) KDF() string { return pc.OrZero(r.IsValid(), r.s.KDF) }
func (r VaultRewrapReport) KDFParams() algebraic.Option[VaultKDFParams] {
	return pc.OrZero(r.IsValid(), r.s.KDFParams)
}
func (r VaultRewrapReport) Generation() uint64  { return pc.OrZero(r.IsValid(), r.s.Generation) }
func (r VaultRewrapReport) KeyFilePath() string { return pc.OrZero(r.IsValid(), r.s.KeyFilePath) }
func (r VaultRewrapReport) Equal(o VaultRewrapReport) bool {
	return r.IsValid() && o.IsValid() &&
		r.s.PreviousUnlockMode == o.s.PreviousUnlockMode &&
		r.s.UnlockMode == o.s.UnlockMode &&
		r.s.KDF == o.s.KDF &&
		pc.OptEqualFunc(r.s.KDFParams, o.s.KDFParams, VaultKDFParams.Equal) &&
		r.s.Generation == o.s.Generation &&
		r.s.KeyFilePath == o.s.KeyFilePath
}
func (r VaultRewrapReport) MarshalJSONTo(e jEnc) error      { return enc(e, r.IsValid(), r.s) }
func (r *VaultRewrapReport) UnmarshalJSONFrom(c jDec) error { return dec(r, c, NewVaultRewrapReport) }
