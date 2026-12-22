package engine

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/gate"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

type (
	ImportEnrollRequest    = uccred.EnrollBatchRequest
	ImportEnrollResultSpec = uccred.EnrollBatchResultSpec
	ImportEnrollResult     = uccred.EnrollBatchResult
)

func NewImportEnrollResult(s ImportEnrollResultSpec) (ImportEnrollResult, error) {
	return mapRes(uccred.NewEnrollBatchResult(s))
}

func (f *InventoryFacade) ImportWithPasswordEnroll(ctx context.Context, req ImportEnrollRequest) (ImportEnrollResult, error) {
	e := f.engine()
	if e == nil || !e.initialized {
		closeStreamIfNonNil(req.OperationStream)
		return algebraic.Zero[ImportEnrollResult](), ErrEngineNotInitialized
	}
	if e.profile == gate.PolicyProfileStrictAgent {
		closeStreamIfNonNil(req.OperationStream)
		return algebraic.Zero[ImportEnrollResult](), domi18n.EF(ErrAuthorizationDenied, domi18n.KeyUCCredEnrollBatchForbidden)
	}
	if e.credential == nil {
		closeStreamIfNonNil(req.OperationStream)
		return algebraic.Zero[ImportEnrollResult](), ErrVaultUnavailable
	}
	invCfg := e.inventory.EnrollImportConfig()
	if invCfg.StrictAgentOrMCP {
		closeStreamIfNonNil(req.OperationStream)
		return algebraic.Zero[ImportEnrollResult](), domi18n.EF(ErrAuthorizationDenied, domi18n.KeyUCCredEnrollBatchForbidden)
	}
	return runCredOp(e, ctx, req.OperationStream, func(c context.Context, svc *uccred.Service) (ImportEnrollResult, error) {
		return svc.EnrollImportBatch(c, uccred.EnrollImportHooks{
			StrictAgentOrMCP:  invCfg.StrictAgentOrMCP,
			Importers:         invCfg.Importers,
			MaxJumpDepth:      invCfg.MaxJumpDepth,
			GlobalProxy:       invCfg.GlobalProxy,
			AdHocRules:        invCfg.AdHocRules,
			ActiveEnrollNodes: invCfg.ActiveEnrollNodes,
			ErrImportConflict: ucinv.ErrImportConflict,
		}, req)
	})
}
