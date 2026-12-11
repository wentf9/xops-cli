package credutil

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type GCUnreferencedResult struct {
	Deleted  []secret.Ref
	Retained []RetainedSecret
	Missing  []secret.Ref
}

type RetainedSecret struct {
	Ref        secret.Ref
	References []inventory.SecretReference
}

func GCUnreferencedOnGraph(
	ctx context.Context,
	vault ports.SecretVault,
	g inventory.Graph,
	candidates []secret.Ref,
	pending []inventory.PendingSecretRef,
) (GCUnreferencedResult, error) {
	uniq, err := CanonicalizeSecretRefs(candidates, ErrInvalidRequest)
	if err != nil || len(uniq) == 0 {
		return GCUnreferencedResult{}, err
	}
	var res GCUnreferencedResult
	for _, ref := range uniq {
		canGC, refs := g.CanGCSecret(ref, pending...)
		if !canGC {
			res.Retained = append(res.Retained, RetainedSecret{Ref: ref, References: refs})
			continue
		}
		delErr := vault.Delete(ctx, ref)
		switch {
		case delErr == nil:
			res.Deleted = append(res.Deleted, ref)
		case errors.Is(delErr, ports.ErrSecretNotFound):
			res.Missing = append(res.Missing, ref)
		default:
			return res, delErr
		}
	}
	return res, nil
}
