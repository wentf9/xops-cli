package credmigrate

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type VaultDefaultStoreSyncer interface {
	SyncVaultDefaultStore(ctx context.Context, storeName string) error
}

type MigrateSecretsRequest struct {
	FromStore        string
	ToStore          string
	DeleteSource     bool
	SetDefault       bool
	DryRun           bool
	ExpectedRevision algebraic.Option[ports.Revision]
	ExtraPending     []inventory.PendingSecretRef
	ScopeSummary     string
	Risk             algebraic.Option[security.RiskLevel]
	Approver         ports.ApprovalPort
	OperationStream  *events.OperationStream
}

type MigratedSecretItem struct {
	SourceRef     secret.Ref                   `json:"source_ref"`
	TargetRef     algebraic.Option[secret.Ref] `json:"target_ref,omitzero"`
	RefCount      int                          `json:"ref_count"`
	Copied        bool                         `json:"copied,omitzero"`
	SourceDeleted bool                         `json:"source_deleted,omitzero"`
}

type MigrateSecretsResultSpec struct {
	FromStore             string
	ToStore               string
	DryRun                bool
	DeleteSourceRequested bool
	SetDefaultRequested   bool
	SourceRefCount        int
	MigratedCount         int
	RewrittenRefCount     int
	SourceDeletedCount    int
	BaseRevision          algebraic.Option[ports.Revision]
	Revision              algebraic.Option[ports.Revision]
	Durability            algebraic.Option[ports.DurabilityOutcome]
	Committed             bool
	Compensated           bool
	UncertainDurability   bool
	DoNotRetry            bool
	ConfigSynced          bool
	DefaultStore          string
	Items                 []MigratedSecretItem
	SourceRetained        []credutil.RetainedSecret
	SourceMissing         []secret.Ref
}

//xops:opaque
//xops:failclosed
type MigrateSecretsResult struct {
	s     MigrateSecretsResultSpec
	valid bool
}

func NewMigrateSecretsResult(spec MigrateSecretsResultSpec) (MigrateSecretsResult, error) {
	from, to, err := validateStorePair(spec.FromStore, spec.ToStore)
	if err != nil {
		return MigrateSecretsResult{}, err
	}
	if err := validateResultCountsAndMeta(spec); err != nil {
		return MigrateSecretsResult{}, err
	}
	defStore := strings.TrimSpace(spec.DefaultStore)
	if defStore != "" {
		if _, err := secret.NewRef(defStore, "item"); err != nil {
			return MigrateSecretsResult{}, domi18n.WrapS(credutil.ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultStore"))
		}
	}
	if err := validateResultSlices(spec, to); err != nil {
		return MigrateSecretsResult{}, err
	}
	cloned := spec
	cloned.FromStore = from
	cloned.ToStore = to
	cloned.DefaultStore = defStore
	cloned.Items = slices.Clone(spec.Items)
	cloned.SourceRetained = cloneRetainedSecrets(spec.SourceRetained)
	cloned.SourceMissing = slices.Clone(spec.SourceMissing)
	return MigrateSecretsResult{s: cloned, valid: true}, nil
}

func validateStorePair(rawFrom, rawTo string) (string, string, error) {
	from := strings.TrimSpace(rawFrom)
	if from == "" {
		return "", "", domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "FromStore"))
	}
	if _, err := secret.NewRef(from, "item"); err != nil {
		return "", "", domi18n.WrapS(credutil.ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "FromStore"))
	}
	to := strings.TrimSpace(rawTo)
	if to == "" {
		return "", "", domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "ToStore"))
	}
	if _, err := secret.NewRef(to, "item"); err != nil {
		return "", "", domi18n.WrapS(credutil.ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ToStore"))
	}
	if from == to {
		return "", "", domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyUCCredMigrateSameStore, domi18n.BoundStr("store", from))
	}
	return from, to, nil
}

func validateResultCountsAndMeta(spec MigrateSecretsResultSpec) error {
	for _, c := range []struct {
		name string
		val  int
	}{
		{"SourceRefCount", spec.SourceRefCount},
		{"MigratedCount", spec.MigratedCount},
		{"RewrittenRefCount", spec.RewrittenRefCount},
		{"SourceDeletedCount", spec.SourceDeletedCount},
	} {
		if c.val < 0 {
			return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNegative, domi18n.Str("field", c.name))
		}
	}
	if rev, ok := spec.BaseRevision.Get(); ok && !rev.IsValid() {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "BaseRevision"))
	}
	if rev, ok := spec.Revision.Get(); ok && !rev.IsValid() {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Revision"))
	}
	if dur, ok := spec.Durability.Get(); ok && !dur.IsValid() {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Durability"))
	}
	return nil
}

func validateResultSlices(spec MigrateSecretsResultSpec, toStore string) error {
	for i, it := range spec.Items {
		if !it.SourceRef.IsValid() || it.RefCount <= 0 {
			return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Items"), domi18n.Int("index", i))
		}
		if tr, ok := it.TargetRef.Get(); ok && (!tr.IsValid() || tr.Store() != toStore) {
			return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Items"), domi18n.Int("index", i))
		}
	}
	for i, r := range spec.SourceRetained {
		if !r.Ref.IsValid() {
			return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "SourceRetained"), domi18n.Int("index", i))
		}
	}
	for i, ref := range spec.SourceMissing {
		if !ref.IsValid() {
			return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "SourceMissing"), domi18n.Int("index", i))
		}
	}
	return nil
}

func cloneRetainedSecrets(src []credutil.RetainedSecret) []credutil.RetainedSecret {
	if len(src) == 0 {
		return nil
	}
	out := make([]credutil.RetainedSecret, len(src))
	for i, r := range src {
		out[i] = credutil.RetainedSecret{
			Ref:        r.Ref,
			References: slices.Clone(r.References),
		}
	}
	return out
}

func (r MigrateSecretsResult) IsValid() bool {
	return r.valid && r.s.FromStore != "" && r.s.ToStore != "" && r.s.FromStore != r.s.ToStore
}

func (r MigrateSecretsResult) IsZero() bool { return !r.IsValid() }

func (r MigrateSecretsResult) FromStore() string {
	return algebraic.OrZero(r.IsValid(), r.s.FromStore)
}
func (r MigrateSecretsResult) ToStore() string {
	return algebraic.OrZero(r.IsValid(), r.s.ToStore)
}
func (r MigrateSecretsResult) DryRun() bool {
	return r.IsValid() && r.s.DryRun
}
func (r MigrateSecretsResult) DeleteSourceRequested() bool {
	return r.IsValid() && r.s.DeleteSourceRequested
}
func (r MigrateSecretsResult) SetDefaultRequested() bool {
	return r.IsValid() && r.s.SetDefaultRequested
}

func (r MigrateSecretsResult) SourceRefCount() int {
	return algebraic.OrZero(r.IsValid(), r.s.SourceRefCount)
}
func (r MigrateSecretsResult) MigratedCount() int {
	return algebraic.OrZero(r.IsValid(), r.s.MigratedCount)
}
func (r MigrateSecretsResult) RewrittenRefCount() int {
	return algebraic.OrZero(r.IsValid(), r.s.RewrittenRefCount)
}
func (r MigrateSecretsResult) SourceDeletedCount() int {
	return algebraic.OrZero(r.IsValid(), r.s.SourceDeletedCount)
}

func (r MigrateSecretsResult) BaseRevision() algebraic.Option[ports.Revision] {
	return algebraic.OrZero(r.IsValid(), r.s.BaseRevision)
}
func (r MigrateSecretsResult) Revision() algebraic.Option[ports.Revision] {
	return algebraic.OrZero(r.IsValid(), r.s.Revision)
}
func (r MigrateSecretsResult) Durability() algebraic.Option[ports.DurabilityOutcome] {
	return algebraic.OrZero(r.IsValid(), r.s.Durability)
}

func (r MigrateSecretsResult) Committed() bool {
	return r.IsValid() && r.s.Committed
}
func (r MigrateSecretsResult) Compensated() bool {
	return r.IsValid() && r.s.Compensated
}
func (r MigrateSecretsResult) UncertainDurability() bool {
	return r.IsValid() && r.s.UncertainDurability
}
func (r MigrateSecretsResult) DoNotRetry() bool {
	return r.IsValid() && r.s.DoNotRetry
}
func (r MigrateSecretsResult) ConfigSynced() bool {
	return r.IsValid() && r.s.ConfigSynced
}
func (r MigrateSecretsResult) DefaultStore() string {
	return algebraic.OrZero(r.IsValid(), r.s.DefaultStore)
}

func (r MigrateSecretsResult) Items() []MigratedSecretItem {
	if !r.IsValid() {
		return nil
	}
	return slices.Clone(r.s.Items)
}
func (r MigrateSecretsResult) SourceRetained() []credutil.RetainedSecret {
	if !r.IsValid() {
		return nil
	}
	return cloneRetainedSecrets(r.s.SourceRetained)
}
func (r MigrateSecretsResult) SourceMissing() []secret.Ref {
	if !r.IsValid() {
		return nil
	}
	return slices.Clone(r.s.SourceMissing)
}

type MigrateDeps struct {
	Gate                   gate.Authorizer
	Vault                  ports.SecretVault
	Store                  ports.InventoryStore
	Clock                  ports.Clock
	DefaultStoreSyncer     VaultDefaultStoreSyncer
	ErrStoreUnavailable    error
	ErrInvalidSecretBox    error
	ErrSagaRolledBack      error
	ErrUncertainDurability error
	ErrSagaUncertain       error
	ErrVaultConfigSyncFail error
	ClassifyOpErrorCode    credutil.OpErrorClassifier
	ResolveKnownStores     func(ctx context.Context, baseKnown []string) ([]string, bool, error)
	EnsureStoreUnlocked    func(ctx context.Context, storeName string, approver ports.ApprovalPort) error
	CollectPendingRefs     func(extra []inventory.PendingSecretRef) ([]inventory.PendingSecretRef, error)
	AllocateRandomRef      func(storeID string) (secret.Ref, error)
}
