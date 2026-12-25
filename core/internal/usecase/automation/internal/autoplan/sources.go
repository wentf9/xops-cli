package autoplan

import (
	"cmp"
	"context"
	"io"
	"io/fs"
	"maps"
	"math"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/ports"
)

type LocalSourceLoader struct {
	ScopedFS         ports.ScopedRootFS
	OperatorReadFS   ports.OperatorReadFS
	MaxScriptBytes   int64
	MaxCopyBytes     int64
	MaxTemplateBytes int64
}

func (l LocalSourceLoader) ValidatePlaybookLocalSourceAccess(pb playbook.Playbook, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	for _, st := range pb.StepSlice() {
		if err := l.validateActionLocalSource(st.Action(), scopedRoot); err != nil {
			return err
		}
	}
	return nil
}

func (l LocalSourceLoader) validateActionLocalSource(act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		return nil
	case *playbook.StepScript:
		return l.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepCopy:
		return l.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepTemplate:
		return l.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepEnsure:
		return cmp.Or(l.validateActionLocalSource(v.Check(), scopedRoot), l.validateActionLocalSource(v.Action(), scopedRoot))
	default:
		return ErrUnsupportedAction
	}
}

func (l LocalSourceLoader) validateSingleLocalSource(src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	if _, hasScoped := scopedRoot.Get(); hasScoped {
		if l.ScopedFS == nil {
			return ErrScopedFSUnavailable
		}
		if src.IsAbs() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSandboxAbsForbid, domi18n.BoundStr("path", src.String()))
		}
		if policy.AllowsOperatorFollow() {
			return domi18n.EF(ErrSymlinkPolicyDenied, domi18n.KeyUCAutoSandboxFollowUnsup)
		}
		if _, err := pathalg.ParseLocalRootedDest(src.String()); err != nil {
			return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "sandbox_source_path"), domi18n.BoundStr("value", src.String()))
		}
		return nil
	}
	if l.OperatorReadFS == nil {
		return ErrOperatorReadUnavailable
	}
	return nil
}

func (l LocalSourceLoader) PreloadPlaybookScriptSources(
	ctx context.Context,
	pb playbook.Playbook,
	targets []TargetMeta,
	scopedRoot algebraic.Option[pathalg.LocalDir],
) (map[string][]byte, error) {
	sources := make(map[string][]byte)
	for _, st := range pb.StepSlice() {
		if !StepMatchesAnyTarget(st, targets) {
			continue
		}
		if err := l.preloadActionScriptSources(ctx, st.Action(), scopedRoot, sources); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (l LocalSourceLoader) preloadActionScriptSources(ctx context.Context, act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	switch v := act.(type) {
	case *playbook.StepScript:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxScriptBytes, scopedRoot, cache)
	case *playbook.StepEnsure:
		return cmp.Or(l.preloadActionScriptSources(ctx, v.Check(), scopedRoot, cache), l.preloadActionScriptSources(ctx, v.Action(), scopedRoot, cache))
	case *playbook.StepShell, *playbook.StepCopy, *playbook.StepTemplate:
		return nil
	default:
		return ErrUnsupportedAction
	}
}

func (l LocalSourceLoader) PreloadPlaybookSources(
	ctx context.Context,
	pb playbook.Playbook,
	targets []TargetMeta,
	scopedRoot algebraic.Option[pathalg.LocalDir],
	scriptSeed map[string][]byte,
) (map[string][]byte, error) {
	sources := make(map[string][]byte, len(scriptSeed))
	maps.Copy(sources, scriptSeed)
	for _, st := range pb.StepSlice() {
		if !StepMatchesAnyTarget(st, targets) {
			continue
		}
		if err := l.preloadActionSources(ctx, st.Action(), scopedRoot, sources); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (l LocalSourceLoader) preloadActionSources(ctx context.Context, act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		return nil
	case *playbook.StepScript:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxScriptBytes, scopedRoot, cache)
	case *playbook.StepCopy:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxCopyBytes, scopedRoot, cache)
	case *playbook.StepTemplate:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxTemplateBytes, scopedRoot, cache)
	case *playbook.StepEnsure:
		return cmp.Or(l.preloadActionSources(ctx, v.Check(), scopedRoot, cache), l.preloadActionSources(ctx, v.Action(), scopedRoot, cache))
	default:
		return ErrUnsupportedAction
	}
}

func (l LocalSourceLoader) loadLocalSourceInto(
	ctx context.Context,
	src pathalg.LocalSourcePath,
	policy pathalg.SymlinkPolicy,
	maxBytes int64,
	scopedRoot algebraic.Option[pathalg.LocalDir],
	cache map[string][]byte,
) error {
	key := SourceCacheKey(src, policy)
	if existing, ok := cache[key]; ok {
		if int64(len(existing)) > maxBytes {
			return domi18n.EF(
				ports.ErrLimitExceeded,
				domi18n.KeyUCAutoLocalSourceLimit,
				domi18n.BoundStr("source", src.String()),
				domi18n.Int64("size", int64(len(existing))),
				domi18n.Int64("limit", maxBytes),
			)
		}
		return nil
	}
	data, err := l.readLocalSourceBounded(ctx, src, policy, maxBytes, scopedRoot)
	if err != nil {
		return err
	}
	cache[key] = data
	return nil
}

func (l LocalSourceLoader) readLocalSourceBounded(
	ctx context.Context,
	src pathalg.LocalSourcePath,
	policy pathalg.SymlinkPolicy,
	maxBytes int64,
	scopedRoot algebraic.Option[pathalg.LocalDir],
) ([]byte, error) {
	limits, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	if rootDir, hasScoped := scopedRoot.Get(); hasScoped {
		if l.ScopedFS == nil {
			return nil, ErrScopedFSUnavailable
		}
		dest, err := pathalg.ParseLocalRootedDest(src.String())
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		var data []byte
		err = l.ScopedFS.WithRoot(rootDir, func(root ports.RootHandle) error {
			var rErr error
			data, rErr = root.ReadAllBounded(dest, limits)
			return rErr
		})
		return data, err
	}
	if l.OperatorReadFS == nil {
		return nil, ErrOperatorReadUnavailable
	}
	var data []byte
	err = l.OperatorReadFS.WithOperatorRead(ctx, src, policy, func(r ports.BoundedReadHandle, size int64) error {
		if size > maxBytes {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoLocalSourceLimit, domi18n.BoundStr("source", src.String()), domi18n.Int64("size", size), domi18n.Int64("limit", maxBytes))
		}
		lr := io.Reader(r)
		if maxBytes < math.MaxInt64 {
			lr = io.LimitReader(r, maxBytes+1)
		}
		var rErr error
		data, rErr = io.ReadAll(lr)
		if rErr == nil && int64(len(data)) > maxBytes {
			return domi18n.EF(
				ports.ErrLimitExceeded,
				domi18n.KeyUCAutoLocalSourceLimit,
				domi18n.BoundStr("source", src.String()),
				domi18n.Int64("size", int64(len(data))),
				domi18n.Int64("limit", maxBytes),
			)
		}
		return rErr
	})
	return data, err
}

// Prefix output filenames with "node-" so valid NodeIDs like con/nul/aux/com1 are not rejected as Windows reserved device names.
func WriteBatchNodeOutputs(
	scopedFS ports.ScopedRootFS,
	outDirOpt algebraic.Option[pathalg.LocalDir],
	perm fs.FileMode,
	nodeID inventory.NodeID,
	stdout, stderr []byte,
) (algebraic.Option[pathalg.LocalRootedDest], algebraic.Option[pathalg.LocalRootedDest], error) {
	return WriteBatchNodeOutputsWithLabel(scopedFS, outDirOpt, perm, nodeID.String(), nodeID, stdout, stderr)
}

func WriteBatchNodeOutputsWithLabel(
	scopedFS ports.ScopedRootFS,
	outDirOpt algebraic.Option[pathalg.LocalDir],
	perm fs.FileMode,
	fileLabel string,
	nodeID inventory.NodeID,
	stdout, stderr []byte,
) (algebraic.Option[pathalg.LocalRootedDest], algebraic.Option[pathalg.LocalRootedDest], error) {
	noneDest := algebraic.None[pathalg.LocalRootedDest]()
	outDir, hasOut := outDirOpt.Get()
	if !hasOut {
		return noneDest, noneDest, nil
	}
	stem := fileLabel
	if stem == "" {
		stem = nodeID.String()
	}
	outDest, e1 := pathalg.ParseLocalRootedDest("node-" + stem + ".stdout.log")
	errDest, e2 := pathalg.ParseLocalRootedDest("node-" + stem + ".stderr.log")
	if cmp.Or(e1, e2) != nil && stem != nodeID.String() {
		outDest, e1 = pathalg.ParseLocalRootedDest("node-" + nodeID.String() + ".stdout.log")
		errDest, e2 = pathalg.ParseLocalRootedDest("node-" + nodeID.String() + ".stderr.log")
	}
	if err := cmp.Or(e1, e2); err != nil {
		return noneDest, noneDest, err
	}
	writeBytes := func(w io.Writer, data []byte) error {
		if len(data) == 0 {
			return nil
		}
		_, err := w.Write(data)
		return err
	}
	err := scopedFS.WithRoot(outDir, func(root ports.RootHandle) error {
		if wErr := root.AtomicReplace(outDest, perm, func(w io.Writer) error { return writeBytes(w, stdout) }); wErr != nil {
			return wErr
		}
		return root.AtomicReplace(errDest, perm, func(w io.Writer) error { return writeBytes(w, stderr) })
	})
	if err != nil {
		return noneDest, noneDest, err
	}
	return algebraic.Some(outDest), algebraic.Some(errDest), nil
}
