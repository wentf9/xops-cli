package sesspriv

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type SessionCanonicalizeInput struct {
	Pool            *pool.Pool
	Plan            plan.SealedConnectionPlan
	BaseBinding     security.OperationBinding
	Inner           gate.CanonicalizeFunc
	WorkDir         algebraic.Option[pathalg.RemotePath]
	StrictPaths     bool
	Spill           bool
	SpillArtifactID string
}

func sessionCanonSentinels() remotecanon.Sentinels {
	return remotecanon.Sentinels{
		Invalid: sessplan.ErrInvalidRequest,
		Symlink: ports.ErrSymlinkRejected,
	}
}

func NeedsSessionCanonicalizer(in SessionCanonicalizeInput) bool {
	wd, hasWD := in.WorkDir.Get()
	return in.Spill || (in.StrictPaths && hasWD && wd.IsValid())
}

func MakeSessionCanonicalizer(in SessionCanonicalizeInput) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
		binding, extraPaths, extraRec, innerRisk, innerVerdict, innerFloor, err := runInnerCanonicalizer(ctx, in.BaseBinding, in.Inner)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		wd, hasWD := in.WorkDir.Get()
		needWD := in.StrictPaths && hasWD && wd.IsValid()
		wdPaths, spillDir, spillFile, err := probeSessionCanonicalPaths(ctx, in.Pool, in.Plan, wd, needWD, in.Spill, in.SpillArtifactID)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		canPaths, recPaths := mergeSessionCanonicalPaths(binding, extraPaths, extraRec, wdPaths, spillDir, spillFile, in.Spill)
		canBind, err := rebuildBindingWithPaths(binding, canPaths, recPaths)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		risk := innerRisk
		if in.Spill {
			eff := security.RiskModerate
			if r, ok := innerRisk.Get(); ok {
				eff = eff.Join(r)
			}
			risk = algebraic.Some(eff)
		}
		return gate.CanonicalizeResult{
			Binding: canBind, Paths: canPaths, RecursivePaths: recPaths,
			Risk: risk, Verdict: innerVerdict, DecisionFloor: innerFloor,
		}, nil
	}
}

func runInnerCanonicalizer(
	ctx context.Context,
	baseBinding security.OperationBinding,
	inner gate.CanonicalizeFunc,
) (
	binding security.OperationBinding,
	extraPaths, extraRec []string,
	risk algebraic.Option[security.RiskLevel],
	verdict algebraic.Option[security.Verdict],
	floor algebraic.Option[security.GuardrailDecision],
	err error,
) {
	binding = baseBinding
	if inner == nil {
		return binding, nil, nil, risk, verdict, floor, nil
	}
	res, err := inner(ctx)
	if err != nil {
		return binding, nil, nil, risk, verdict, floor, err
	}
	return res.Binding, res.Paths, res.RecursivePaths, res.Risk, res.Verdict, res.DecisionFloor, nil
}

func probeSessionCanonicalPaths(
	ctx context.Context,
	p *pool.Pool,
	connPlan plan.SealedConnectionPlan,
	wd pathalg.RemotePath,
	needWD, needSpill bool,
	spillArtifactID string,
) ([]string, pathalg.RemotePath, pathalg.RemotePath, error) {
	if !needWD && !needSpill {
		return nil, algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[pathalg.RemotePath](), nil
	}
	if err := validateSpillArtifactID(needSpill, spillArtifactID); err != nil {
		return nil, algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[pathalg.RemotePath](), err
	}
	var wdPaths []string
	var spillDir, spillFile pathalg.RemotePath
	err := p.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		rfs, oErr := lease.OpenRemoteFS(leaseCtx)
		if oErr != nil {
			return oErr
		}
		defer func() { _ = rfs.Close() }()
		var pErr error
		wdPaths, spillDir, spillFile, pErr = probeCanonicalOnRemoteFS(leaseCtx, rfs, wd, needWD, needSpill, spillArtifactID)
		return pErr
	})
	return wdPaths, spillDir, spillFile, err
}

func probeCanonicalOnRemoteFS(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	wd pathalg.RemotePath,
	needWD, needSpill bool,
	spillArtifactID string,
) ([]string, pathalg.RemotePath, pathalg.RemotePath, error) {
	zPath := algebraic.Zero[pathalg.RemotePath]()
	ns, err := remotecanon.ProbeNamespace(ctx, rfs, sessplan.ErrInvalidRequest)
	if err != nil {
		return nil, zPath, zPath, err
	}
	var wdPaths []string
	if needWD {
		if wdPaths, err = remotecanon.ResolveCanonicalListWithNS(ctx, rfs, ns, []pathalg.RemotePath{wd}, "", nil, sessionCanonSentinels()); err != nil {
			return nil, zPath, zPath, err
		}
	}
	var spillDir, spillFile pathalg.RemotePath
	if needSpill {
		if spillDir, err = joinSpillDir(ns.CWD()); err != nil {
			return nil, zPath, zPath, err
		}
		if spillFile, err = joinSpillFile(spillDir, spillArtifactID); err != nil {
			return nil, zPath, zPath, err
		}
	}
	return wdPaths, spillDir, spillFile, nil
}

func mergeSessionCanonicalPaths(
	binding security.OperationBinding,
	extraPaths, extraRec, wdPaths []string,
	spillDir, spillFile pathalg.RemotePath,
	needSpill bool,
) (canPaths, recPaths []string) {
	baseCan := binding.CanonicalPaths()
	baseRec := binding.RecursivePaths()
	mergedExtra := append([]string(nil), extraPaths...)
	mergedRec := append([]string(nil), extraRec...)
	if needSpill {
		baseCan = stripString(baseCan, RemoteSpillLexicalPlaceholder)
		mergedExtra = append(stripString(mergedExtra, RemoteSpillLexicalPlaceholder), spillDir.String())
		if spillFile.IsValid() {
			mergedExtra = append(mergedExtra, spillFile.String())
		}
	}
	mergedExtra = append(mergedExtra, wdPaths...)
	return mergeSortedUniqueStrings(baseCan, mergedExtra), mergeSortedUniqueStrings(baseRec, mergedRec)
}

func joinSpillDir(home pathalg.RemotePath) (pathalg.RemotePath, error) {
	cacheName, err := pathalg.ParseRemoteName(".cache")
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	mcpName, err := pathalg.ParseRemoteName("xops-mcp")
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	return home.Join(cacheName, mcpName)
}

func joinSpillFile(spillDir pathalg.RemotePath, artifactID string) (pathalg.RemotePath, error) {
	if err := validateSpillArtifactID(true, artifactID); err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	fileName, err := pathalg.ParseRemoteName("exec-" + artifactID + ".log")
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	return spillDir.Join(fileName)
}

func VerifyWorkDirInLease(
	ctx context.Context,
	//xops:borrowed
	rfsOpener RemoteFSOpener,
	binding security.OperationBinding,
	enforce bool,
	wdOpt algebraic.Option[pathalg.RemotePath],
) error {
	wd, hasWD := wdOpt.Get()
	if !enforce || !hasWD || !wd.IsValid() {
		return nil
	}
	if rfsOpener == nil {
		return domi18n.EF(sessplan.ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "RemoteFSOpener"))
	}
	rfs, err := rfsOpener.OpenRemoteFS(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()
	return remotecanon.VerifyPathAuthorized(ctx, true, rfs, binding, wd, sessionCanonSentinels())
}
