package engine

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/events"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
)

func callCred[A, R any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*uccred.Service, context.Context, A) (R, error), arg A) (R, error) {
	return runCredOp(e, ctx, stream, func(c context.Context, svc *uccred.Service) (R, error) { return fn(svc, c, arg) })
}

func callCredErr[A any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*uccred.Service, context.Context, A) error, arg A) error {
	return runCredOpErr(e, ctx, stream, func(c context.Context, svc *uccred.Service) error { return fn(svc, c, arg) })
}

func callCredBytesErr[A any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*uccred.Service, context.Context, A, []byte) error, arg A, raw []byte) error {
	return runCredOpErr(e, ctx, stream, func(c context.Context, svc *uccred.Service) error { return fn(svc, c, arg, raw) })
}

//xops:syncclosure
func runCredOp[T any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(context.Context, *uccred.Service) (T, error)) (T, error) {
	defer closeStreamIfNonNil(stream)
	if e == nil || !e.initialized {
		return algebraic.Zero[T](), ErrEngineNotInitialized
	}
	if e.credential == nil {
		return algebraic.Zero[T](), ErrVaultUnavailable
	}
	return runOp(e, ctx, func(c context.Context) (T, error) { return fn(c, e.credential) })
}

//xops:syncclosure
func runCredOpErr(e *Engine, ctx context.Context, stream *events.OperationStream, fn func(context.Context, *uccred.Service) error) error {
	_, err := runCredOp(e, ctx, stream, func(c context.Context, svc *uccred.Service) (struct{}, error) { return struct{}{}, fn(c, svc) })
	return err
}

func (f *VaultFacade) DefaultVaultStore() string {
	e := f.engine()
	if e == nil || !e.initialized || e.credential == nil || e.IsClosed() {
		return ""
	}
	return e.credential.DefaultVaultStore()
}

func (f *VaultFacade) ControlledStores() []string {
	e := f.engine()
	if e == nil || !e.initialized || e.credential == nil || e.IsClosed() {
		return nil
	}
	return e.credential.ControlledStores()
}

func (f *VaultFacade) VaultStatus(ctx context.Context, req VaultOpRequest) (VaultStatus, error) {
	statusReq := uccred.StatusRequest{
		Store: req.Store, Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).Status, statusReq)
}

func (f *VaultFacade) VaultInit(ctx context.Context, req VaultOpRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	return runCredOpErr(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) error { return svc.Init(c, req, pass) })
}

func (f *VaultFacade) VaultInitFromBytes(ctx context.Context, req VaultOpRequest, rawPassphrase []byte) error {
	return callCredBytesErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).InitFromBytes, req, rawPassphrase)
}

func (f *VaultFacade) VaultInitWithKeyFile(ctx context.Context, req VaultOpRequest) error {
	return callCredErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).InitWithKeyFile, req)
}

func (f *VaultFacade) VaultInitInteractive(ctx context.Context, req InteractiveVaultOpRequest) error {
	return callCredErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).InitInteractive, req)
}

func (f *VaultFacade) VaultUnlock(ctx context.Context, req VaultOpRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	return runCredOpErr(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) error { return svc.Unlock(c, req, pass) })
}

func (f *VaultFacade) VaultUnlockFromBytes(ctx context.Context, req VaultOpRequest, rawPassphrase []byte) error {
	return callCredBytesErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).UnlockFromBytes, req, rawPassphrase)
}

func (f *VaultFacade) VaultUnlockWithKeyFile(ctx context.Context, req VaultOpRequest) error {
	return callCredErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).UnlockWithKeyFile, req)
}

func (f *VaultFacade) VaultUnlockInteractive(ctx context.Context, req InteractiveVaultOpRequest) error {
	return callCredErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).UnlockInteractive, req)
}

func (f *VaultFacade) VaultLock(ctx context.Context, req VaultOpRequest) error {
	return callCredErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).Lock, req)
}

func (f *VaultFacade) VaultDoctor(ctx context.Context, req VaultDoctorRequest) (CredentialDoctorRep, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).Doctor, req)
}

func (f *VaultFacade) FindSecretReferences(ctx context.Context, req FindSecretReferencesRequest) ([]inventory.SecretReference, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).FindReferences, req)
}

//xops:syncclosure
//xops:borrowed
func (f *VaultFacade) WithSecret(ctx context.Context, req WithSecretRequest, fn func(box *secret.SecretBox) error) error {
	defer closeStreamIfNonNil(req.OperationStream)
	e := f.engine()
	if e == nil || !e.initialized {
		return ErrEngineNotInitialized
	}
	if fn == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNilCallback)
	}
	return runCredOpErr(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) error {
		return svc.WithSecret(c, req, func(box *secret.SecretBox) error { return fn(box) })
	})
}

//xops:syncclosure
//xops:borrowed
func (f *VaultFacade) WithPromptedSecret(ctx context.Context, prompt SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	e := f.engine()
	if e == nil || !e.initialized {
		return ErrEngineNotInitialized
	}
	if fn == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNilCallback)
	}
	return runCredOpErr(e, ctx, nil, func(c context.Context, svc *uccred.Service) error {
		return svc.WithPromptedSecret(c, prompt, func(box *secret.SecretBox) error { return fn(box) })
	})
}

func (f *VaultFacade) DeleteSecret(ctx context.Context, req DeleteSecretRequest) error {
	return callCredErr(f.engine(), ctx, req.OperationStream, (*uccred.Service).DeleteSecret, req)
}

func (f *VaultFacade) GCUnreferencedSecrets(ctx context.Context, req GCUnreferencedRequest) (GCUnreferencedResult, error) {
	return callCred(f.engine(), ctx, req.OperationStream, (*uccred.Service).GCUnreferencedSecrets, req)
}

func (f *VaultFacade) ExecuteVaultSaga(ctx context.Context, req VaultSagaRequest,
	//xops:borrowed
	newSecret *secret.SecretBox,
) (SagaResult, error) {
	return runCredOp(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (SagaResult, error) {
		return svc.ExecuteVaultSaga(c, req, newSecret)
	})
}

func (f *VaultFacade) ExecuteVaultSagaFromBytes(ctx context.Context, req VaultSagaRequest, rawSecret []byte) (SagaResult, error) {
	return runCredOp(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (SagaResult, error) {
		return svc.ExecuteVaultSagaFromBytes(c, req, rawSecret)
	})
}

func (f *VaultFacade) ExecuteVaultSagaInteractive(ctx context.Context, req InteractiveVaultSagaRequest) (SagaResult, error) {
	return callCred(f.engine(), ctx, req.Saga.OperationStream, (*uccred.Service).ExecuteVaultSagaInteractive, req)
}

func (f *VaultFacade) RotateSecret(ctx context.Context, req RotateSecretRequest,
	//xops:borrowed
	newSecret *secret.SecretBox,
) (SagaResult, error) {
	return runCredOp(f.engine(), ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (SagaResult, error) {
		return svc.RotateSecret(c, req, newSecret)
	})
}

func (f *VaultFacade) RotateSecretInteractive(ctx context.Context, req InteractiveRotateSecretRequest) (SagaResult, error) {
	return callCred(f.engine(), ctx, req.Rotate.OperationStream, (*uccred.Service).RotateSecretInteractive, req)
}
