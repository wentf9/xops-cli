package credential

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type DoctorSeverity = creddoctor.DoctorSeverity

const (
	DoctorSeverityInvalid = creddoctor.DoctorSeverityInvalid
	DoctorSeverityInfo    = creddoctor.DoctorSeverityInfo
	DoctorSeverityWarn    = creddoctor.DoctorSeverityWarn
	DoctorSeverityError   = creddoctor.DoctorSeverityError
)

func ParseDoctorSeverity(raw string) (DoctorSeverity, error) {
	return creddoctor.ParseDoctorSeverity(raw)
}

type DoctorFinding = creddoctor.DoctorFinding

func NewLocalizedDoctorFinding(sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) DoctorFinding {
	return creddoctor.NewLocalizedDoctorFinding(sev, code, subject, msg, cause)
}

type DoctorRequest struct {
	SkipSecretProbe bool
	ExtraPending    []inventory.PendingSecretRef
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type DoctorReport = creddoctor.DoctorReport

func (s *Service) Doctor(ctx context.Context, req DoctorRequest) (DoctorReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return DoctorReport{}, err
	}
	gateReq, err := buildInspectGateRequest("vault_doctor", "", nil, req.Risk.OrElse(security.RiskSafe), "credential doctor", req.Approver, req.OperationStream)
	if err != nil {
		return DoctorReport{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var rep DoctorReport
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		pending, pErr := s.collectPendingRefs(req.ExtraPending)
		if pErr != nil {
			return pErr
		}
		rep = creddoctor.RunDoctor(authCtx, creddoctor.RunDoctorDeps{
			Vault: s.vault, VaultControl: s.vaultControl, VaultControlRouter: s.vaultControlRouter,
			Store: s.store, KnownStores: s.knownStores, HasKnownStores: s.hasKnownStores,
			Pending: pending, SkipSecretProbe: req.SkipSecretProbe,
		})
		return nil
	})
	return rep, err
}

type VaultSecretCheckSpec = creddoctor.VaultSecretCheckSpec

type VaultSecretCheckResult = creddoctor.VaultSecretCheckResult

func InspectVaultAndSecrets(ctx context.Context, spec VaultSecretCheckSpec) VaultSecretCheckResult {
	return creddoctor.InspectVaultAndSecrets(ctx, spec)
}

func NormalizeKnownStores(raw []string, baseErr error) ([]string, error) {
	return credutil.NormalizeKnownStores(raw, baseErr)
}

func MergeSortedUniqueStrings(a, b []string) []string {
	return credutil.MergeSortedUniqueStrings(a, b)
}
