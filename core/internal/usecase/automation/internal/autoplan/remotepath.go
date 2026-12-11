package autoplan

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/ports"
)

type PlaybookPathInventory struct {
	LexicalPaths []string
	NodePaths    map[inventory.NodeID][]pathalg.RemotePath
	HasProbePath bool
	HasFileWrite bool
}

func CollectPlaybookRemotePaths(pb playbook.Playbook, targets []TargetMeta) (PlaybookPathInventory, error) {
	lexSet := make(map[string]struct{})
	nodeSets := make(map[inventory.NodeID]map[string]pathalg.RemotePath, len(targets))
	hasWrite := false
	for _, st := range pb.StepSlice() {
		stepPaths, stepWrites, err := ExtractActionRemotePaths(st.Action())
		if err != nil {
			return PlaybookPathInventory{}, err
		}
		hasWrite = hasWrite || stepWrites
		recordStepNodePaths(st, stepPaths, targets, lexSet, nodeSets)
	}
	nodePaths, hasProbe := sortNodeRemotePaths(nodeSets)
	return PlaybookPathInventory{
		LexicalPaths: slices.Sorted(maps.Keys(lexSet)), NodePaths: nodePaths,
		HasProbePath: hasProbe, HasFileWrite: hasWrite,
	}, nil
}

func recordStepNodePaths(st playbook.Step, stepPaths []pathalg.RemotePath, targets []TargetMeta, lexSet map[string]struct{}, nodeSets map[inventory.NodeID]map[string]pathalg.RemotePath) {
	if len(stepPaths) == 0 {
		return
	}
	for _, target := range targets {
		if !st.MatchesTags(target.Tags) {
			continue
		}
		m := nodeSets[target.NodeID]
		if m == nil {
			m = make(map[string]pathalg.RemotePath, len(stepPaths))
			nodeSets[target.NodeID] = m
		}
		for _, p := range stepPaths {
			lexSet[p.String()], m[p.String()] = struct{}{}, p
		}
	}
}

func sortNodeRemotePaths(nodeSets map[inventory.NodeID]map[string]pathalg.RemotePath) (map[inventory.NodeID][]pathalg.RemotePath, bool) {
	nodePaths := make(map[inventory.NodeID][]pathalg.RemotePath, len(nodeSets))
	hasProbe := false
	for id, m := range nodeSets {
		keys := slices.Sorted(maps.Keys(m))
		list := make([]pathalg.RemotePath, 0, len(keys))
		for _, k := range keys {
			list = append(list, m[k])
		}
		hasProbe = hasProbe || len(list) > 0
		nodePaths[id] = list
	}
	return nodePaths, hasProbe
}

func ExtractActionRemotePaths(act playbook.StepAction) ([]pathalg.RemotePath, bool, error) {
	switch v := act.(type) {
	case *playbook.StepShell:
		if wd, ok := v.WorkDir().Get(); ok && wd.IsValid() {
			return []pathalg.RemotePath{wd}, false, nil
		}
		return nil, false, nil
	case *playbook.StepScript:
		if wd, ok := v.WorkDir().Get(); ok && wd.IsValid() {
			return []pathalg.RemotePath{wd}, false, nil
		}
		return nil, false, nil
	case *playbook.StepCopy:
		return []pathalg.RemotePath{v.Dest()}, true, nil
	case *playbook.StepTemplate:
		return []pathalg.RemotePath{v.Dest()}, true, nil
	case *playbook.StepEnsure:
		p1, w1, e1 := ExtractActionRemotePaths(v.Check())
		p2, w2, e2 := ExtractActionRemotePaths(v.Action())
		return append(p1, p2...), w1 || w2, cmp.Or(e1, e2)
	default:
		return nil, false, ErrUnsupportedAction
	}
}

func CheckRemoteNoClobber(ctx context.Context, rfs ports.RemoteFSPort, dest pathalg.RemotePath, spec ports.RemoteWriteSpec) error {
	if !spec.NoClobber() {
		return nil
	}
	_, err := rfs.Lstat(ctx, dest)
	if err == nil {
		return domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCAutoRemoteExists, domi18n.BoundStr("path", dest.String()))
	}
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	return err
}
