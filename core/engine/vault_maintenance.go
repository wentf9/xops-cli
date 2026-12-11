package engine

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func (f *VaultFacade) InspectVault(ctx context.Context, req VaultInspectRequest) (VaultInspectReport, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).InspectVault, req)
}

func (f *VaultFacade) RewrapVault(
	ctx context.Context, req VaultRewrapCallRequest,
	//xops:borrowed
	currentPass *secret.SecretBox,
	//xops:borrowed
	newPass *secret.SecretBox,
) (VaultRewrapCallResult, error) {
	return runCredOp(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultRewrapCallResult, error) {
		return svc.RewrapVault(c, req, currentPass, newPass)
	})
}

func (f *VaultFacade) RewrapVaultFromBytes(ctx context.Context, req VaultRewrapCallRequest, currentRaw, newRaw []byte) (VaultRewrapCallResult, error) {
	return runCredOp(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultRewrapCallResult, error) {
		return svc.RewrapVaultFromBytes(c, req, currentRaw, newRaw)
	})
}

func (f *VaultFacade) RewrapVaultInteractive(ctx context.Context, req InteractiveVaultRewrapRequest) (VaultRewrapCallResult, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).RewrapVaultInteractive, req)
}

func (f *VaultFacade) ReencryptVault(
	ctx context.Context, req VaultReencryptCallRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) (VaultReencryptReport, error) {
	return runCredOp(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultReencryptReport, error) {
		return svc.ReencryptVault(c, req, pass)
	})
}

func (f *VaultFacade) ReencryptVaultFromBytes(ctx context.Context, req VaultReencryptCallRequest, rawPass []byte) (VaultReencryptReport, error) {
	return runCredOp(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (VaultReencryptReport, error) {
		return svc.ReencryptVaultFromBytes(c, req, rawPass)
	})
}

func (f *VaultFacade) ReencryptVaultInteractive(ctx context.Context, req InteractiveVaultReencryptRequest) (VaultReencryptReport, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).ReencryptVaultInteractive, req)
}

func (f *VaultFacade) CloneVault(ctx context.Context, req VaultCloneCallRequest) (VaultCloneReport, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).CloneVault, req)
}

func (f *VaultFacade) RestoreVault(ctx context.Context, req VaultRestoreCallRequest) (VaultRestoreReport, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).RestoreVault, req)
}

func (f *VaultFacade) PruneVault(ctx context.Context, req VaultPruneCallRequest) (VaultPruneReport, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).PruneVault, req)
}

func (f *VaultFacade) MigrateSecrets(ctx context.Context, req MigrateSecretsRequest) (MigrateSecretsResult, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).MigrateSecrets, req)
}

func (f *VaultFacade) DoctorFix(ctx context.Context, req DoctorFixRequest) (DoctorFixReport, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).DoctorFix, req)
}

func (f *VaultFacade) EnrollTOTP(
	ctx context.Context, req EnrollTOTPRequest,
	//xops:borrowed
	seed *secret.SecretBox,
) (EnrollTOTPResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollTOTPResult, error) {
		return e.inventory.EnrollTOTP(c, req, seed)
	})
}

func (f *VaultFacade) EnrollTOTPFromBytes(ctx context.Context, req EnrollTOTPRequest, rawSeed []byte) (EnrollTOTPResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollTOTPResult, error) {
		return e.inventory.EnrollTOTPFromBytes(c, req, rawSeed)
	})
}

func (f *VaultFacade) EnrollChallenge(ctx context.Context, req EnrollChallengeRequest) (EnrollChallengeResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).EnrollChallenge, req)
}
