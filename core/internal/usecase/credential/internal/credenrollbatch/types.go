package credenrollbatch

import (
	"context"
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type EnrollBatchRequest struct {
	Format               string
	SourceName           string
	FilePath             algebraic.Option[pathalg.LocalSourcePath]
	Reader               io.Reader
	SymlinkPolicy        pathalg.SymlinkPolicy
	SyncMode             inventory.ImportSyncMode
	SyncScope            algebraic.Option[inventory.SyncScope]
	MergePolicy          algebraic.Option[inventory.ImportMergePolicy]
	IgnoreUnknownColumns bool
	ColumnMap            map[string]string
	DefaultProfiles      []inventory.ProfileID
	DefaultIdentity      algebraic.Option[inventory.IdentityID]
	DefaultAuthKind      string
	DefaultUser          algebraic.Option[option.Username]
	Sheet                string
	TargetStore          string
	PlanOnly             bool
	DryRun               bool
	ExpectedRevision     algebraic.Option[ports.Revision]
	ExtraPending         []inventory.PendingSecretRef
	ScopeSummary         string
	Risk                 algebraic.Option[security.RiskLevel]
	Approver             ports.ApprovalPort
	OperationStream      *events.OperationStream
}

type EnrollBatchResultSpec struct {
	TargetStore         string
	PlanOnly            bool
	DryRun              bool
	Applied             bool
	BaseRevision        algebraic.Option[ports.Revision]
	Revision            algebraic.Option[ports.Revision]
	Durability          algebraic.Option[ports.DurabilityOutcome]
	Report              inventory.ImportReport
	PasswordsToEnroll   int
	EnrolledPasswords   int
	ReusedPasswords     int
	OldSecretsDeleted   int
	OldSecretsRetained  []credutil.RetainedSecret
	Compensated         bool
	UncertainDurability bool
	DoNotRetry          bool
}

//xops:opaque
//xops:failclosed
type EnrollBatchResult struct {
	s     EnrollBatchResultSpec
	valid bool
}

func NewEnrollBatchResult(spec EnrollBatchResultSpec) (EnrollBatchResult, error) {
	if spec.TargetStore == "" {
		return EnrollBatchResult{}, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "TargetStore"))
	}
	if spec.PasswordsToEnroll < 0 || spec.EnrolledPasswords < 0 || spec.ReusedPasswords < 0 || spec.OldSecretsDeleted < 0 {
		return EnrollBatchResult{}, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "password_counts"))
	}
	cloned := spec
	cloned.OldSecretsRetained = cloneRetainedSecrets(spec.OldSecretsRetained)
	return EnrollBatchResult{s: cloned, valid: true}, nil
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

func (r EnrollBatchResult) IsValid() bool { return r.valid && r.s.TargetStore != "" }
func (r EnrollBatchResult) IsZero() bool  { return !r.IsValid() }
func (r EnrollBatchResult) TargetStore() string {
	return algebraic.OrZero(r.IsValid(), r.s.TargetStore)
}
func (r EnrollBatchResult) PlanOnly() bool { return r.IsValid() && r.s.PlanOnly }
func (r EnrollBatchResult) DryRun() bool   { return r.IsValid() && r.s.DryRun }
func (r EnrollBatchResult) Applied() bool  { return r.IsValid() && r.s.Applied }
func (r EnrollBatchResult) BaseRevision() algebraic.Option[ports.Revision] {
	return algebraic.OrZero(r.IsValid(), r.s.BaseRevision)
}
func (r EnrollBatchResult) Revision() algebraic.Option[ports.Revision] {
	return algebraic.OrZero(r.IsValid(), r.s.Revision)
}
func (r EnrollBatchResult) Durability() algebraic.Option[ports.DurabilityOutcome] {
	return algebraic.OrZero(r.IsValid(), r.s.Durability)
}
func (r EnrollBatchResult) Report() inventory.ImportReport {
	return algebraic.OrZero(r.IsValid(), r.s.Report)
}
func (r EnrollBatchResult) PasswordsToEnroll() int {
	return algebraic.OrZero(r.IsValid(), r.s.PasswordsToEnroll)
}
func (r EnrollBatchResult) EnrolledPasswords() int {
	return algebraic.OrZero(r.IsValid(), r.s.EnrolledPasswords)
}
func (r EnrollBatchResult) ReusedPasswords() int {
	return algebraic.OrZero(r.IsValid(), r.s.ReusedPasswords)
}
func (r EnrollBatchResult) OldSecretsDeleted() int {
	return algebraic.OrZero(r.IsValid(), r.s.OldSecretsDeleted)
}
func (r EnrollBatchResult) OldSecretsRetained() []credutil.RetainedSecret {
	if !r.IsValid() {
		return nil
	}
	return cloneRetainedSecrets(r.s.OldSecretsRetained)
}
func (r EnrollBatchResult) Compensated() bool { return r.IsValid() && r.s.Compensated }
func (r EnrollBatchResult) UncertainDurability() bool {
	return r.IsValid() && r.s.UncertainDurability
}
func (r EnrollBatchResult) DoNotRetry() bool { return r.IsValid() && r.s.DoNotRetry }

type ImportHooks struct {
	StrictAgentOrMCP  bool
	Importers         map[string]ports.FormatImporter
	MaxJumpDepth      int
	GlobalProxy       option.ProxyRoute
	AdHocRules        inventory.AdHocRuleSet
	ActiveEnrollNodes func() map[inventory.NodeID]bool
	ErrImportConflict error
}

type EnrollBatchDeps struct {
	Gate                   gate.Authorizer
	Vault                  ports.SecretVault
	Store                  ports.InventoryStore
	Clock                  ports.Clock
	DefaultVaultStore      string
	ErrStoreUnavailable    error
	ErrInvalidSecretBox    error
	ErrSagaRolledBack      error
	ErrUncertainDurability error
	ErrSagaUncertain       error
	ClassifyOpErrorCode    credutil.OpErrorClassifier
	ResolveKnownStores     func(ctx context.Context, baseKnown []string) ([]string, bool, error)
	EnsureStoreUnlocked    func(ctx context.Context, storeName string, approver ports.ApprovalPort) error
	CollectPendingRefs     func(extra []inventory.PendingSecretRef) ([]inventory.PendingSecretRef, error)
	AllocateRandomRef      func(storeID string) (secret.Ref, error)
}
