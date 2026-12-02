package cmdtransfer

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type scpBatchNodeView struct {
	NodeID           inventory.NodeID   `json:"node_id"`
	OK               bool               `json:"ok"`
	RemotePath       pathalg.RemotePath `json:"remote_path,omitzero"`
	FilesUploaded    int                `json:"files_uploaded,omitzero"`
	DirsCreated      int                `json:"dirs_created,omitzero"`
	BytesTransferred int64              `json:"bytes_transferred,omitzero"`
	Digest           string             `json:"digest,omitzero"`
	Duration         algebraic.Duration `json:"duration"`
	Error            string             `json:"error,omitzero"`
}

type scpBatchView struct {
	OK             bool               `json:"ok"`
	Direction      string             `json:"direction"`
	RemotePath     pathalg.RemotePath `json:"remote_path"`
	SucceededCount int                `json:"succeeded_count"`
	FailedCount    int                `json:"failed_count"`
	Duration       algebraic.Duration `json:"duration"`
	Results        []scpBatchNodeView `json:"results"`
}

func runBatchSCPUpload(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed scpArgs,
	jsonOut bool,
) int {
	batchClient, ok := runner.(clikit.TransferBatchRelayClient)
	if !ok {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "TransferBatchRelayClient")))
	}
	srcSpec, err := buildUploadSource(rt, parsed, parsed.srcRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	remotePath, err := pathalg.ParseRemotePath(parsed.dstRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteDestPath)), i18n.BoundStr("value", parsed.dstRaw)))
	}
	targets, failCode, err := resolveBatchSCPTargets(ctx, runner, parsed)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	priv := clikit.ToTransferPrivilegeOptions(parsed.priv)
	if priv.PromptPassword && priv.PasswordRef.IsNone() && parsed.concurrency > 1 && !jsonOut {
		rt.WriteErr(rt.Loc().T(i18n.KeyCLIExecBatchPromptSeqNote))
	}
	req := engine.BatchSCPUploadRequest{
		Targets:         targets,
		Source:          srcSpec,
		RemoteDest:      remotePath,
		Recursive:       parsed.recursive,
		ExpandIntoDir:   parsed.expandIntoDir,
		NoClobber:       parsed.noClobber,
		Resume:          parsed.resume,
		PreserveMode:    parsed.preserve,
		PreserveTimes:   parsed.preserve,
		SymlinkPolicy:   parsed.symlinkPolicy,
		Perm:            parsed.perm,
		ChunkSize:       parsed.chunkSize,
		NodeConcurrency: parsed.concurrency,
		MaxFiles:        parsed.maxFiles,
		MaxTotalBytes:   parsed.maxTotalBytes,
		ExpectedDigest:  parsed.expectedDigest,
		FailFast:        parsed.failFast,
		Privilege:       priv,
	}
	rep, runErr := executeBatchSCPWithProgress(ctx, rt, batchClient, req, parsed, jsonOut)
	return renderBatchSCPResult(rt, remotePath, rep, runErr, jsonOut)
}

func resolveBatchSCPTargets(
	ctx context.Context,
	runner clikit.SessionRunner,
	parsed scpArgs,
) ([]engine.BatchSCPTarget, int, error) {
	if urc, ok := runner.(clikit.UnifiedResolverClient); ok {
		return resolveBatchSCPTargetsUnified(ctx, urc, parsed)
	}
	resolver, ok := runner.(clikit.BatchTargetResolver)
	if !ok {
		return nil, clikit.ExitGeneral, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "BatchTargetResolver"))
	}
	specs, fallbackNodes, err := collectBatchSCPTargetSpecs(ctx, resolver, parsed)
	if err != nil {
		return nil, clikit.ExitUsage, err
	}
	if len(specs) == 0 {
		return nil, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return resolveFallbackBatchSCPTargets(ctx, resolver, parsed, specs, fallbackNodes)
}

func resolveFallbackBatchSCPTargets(
	ctx context.Context,
	resolver clikit.BatchTargetResolver,
	parsed scpArgs,
	specs []string,
	fallbackNodes []inventory.Node,
) ([]engine.BatchSCPTarget, int, error) {
	out := make([]engine.BatchSCPTarget, 0, len(specs))
	seenManaged := make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		resolved, rErr := resolver.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target:              spec,
			CLIOptions:          parsed.cliOpts,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		})
		if rErr != nil {
			return nil, clikit.ExitSSHError, rErr
		}
		if shouldSkipFallbackResolvedTarget(resolved, parsed, fallbackNodes, seenManaged) {
			continue
		}
		out = append(out, engine.BatchSCPTarget{Target: resolved})
	}
	if len(out) == 0 {
		return nil, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return out, clikit.ExitOK, nil
}

func shouldSkipFallbackResolvedTarget(
	resolved engine.ResolvedTarget,
	parsed scpArgs,
	fallbackNodes []inventory.Node,
	seenManaged map[string]struct{},
) bool {
	if !resolved.IsValid() {
		return false
	}
	if parsed.hasExclusions() && isFallbackSpecExcluded(resolved.NodeID(), fallbackNodes, parsed.excludeNodes, parsed.excludeTags) {
		return true
	}
	if resolved.OriginKind().IsPersistedInventory() {
		if _, dup := seenManaged[resolved.NodeID()]; dup {
			return true
		}
		seenManaged[resolved.NodeID()] = struct{}{}
	}
	return false
}

func resolveBatchSCPTargetsUnified(
	ctx context.Context,
	urc clikit.UnifiedResolverClient,
	parsed scpArgs,
) ([]engine.BatchSCPTarget, int, error) {
	selRes, err := urc.ResolveSelection(ctx, engine.SelectionRequest{
		All:                 parsed.allNodes,
		Nodes:               parsed.nodes,
		Tags:                parsed.tags,
		Targets:             parsed.targets,
		ExcludeNodes:        parsed.excludeNodes,
		ExcludeTags:         parsed.excludeTags,
		CLIOptions:          parsed.cliOpts,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
	})
	if err != nil {
		if errors.Is(err, engine.ErrInvalidRequest) {
			return nil, clikit.ExitUsage, err
		}
		return nil, clikit.ExitSSHError, err
	}
	items := selRes.Items()
	if len(items) == 0 {
		return nil, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	out := make([]engine.BatchSCPTarget, 0, len(items))
	for _, item := range items {
		rt, ok := item.Target()
		if !ok {
			continue
		}
		out = append(out, engine.BatchSCPTarget{Target: rt, SlotNodeID: item.NodeID})
	}
	if len(out) == 0 {
		return nil, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return out, clikit.ExitOK, nil
}

func collectBatchSCPTargetSpecs(
	ctx context.Context,
	resolver clikit.BatchTargetResolver,
	parsed scpArgs,
) ([]string, []inventory.Node, error) {
	seen := make(map[string]struct{})
	var specs []string
	var nodes []inventory.Node
	needNodes := parsed.allNodes || len(parsed.nodes) > 0 || len(parsed.tags) > 0 || (len(parsed.targets) > 0 && parsed.hasExclusions())
	if needNodes {
		var err error
		nodes, _, err = resolver.ListNodes(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return nil, nil, err
		}
	}
	if parsed.allNodes || len(parsed.nodes) > 0 || len(parsed.tags) > 0 {
		matched, err := selectBatchInventoryNodes(nodes, parsed)
		if err != nil {
			return nil, nil, err
		}
		specs = appendUniqueSpecs(specs, seen, matched)
	}
	filteredTargets := filterFallbackTargets(parsed.targets, nodes, parsed)
	return appendUniqueSpecs(specs, seen, filteredTargets), nodes, nil
}

func selectBatchInventoryNodes(
	nodes []inventory.Node,
	parsed scpArgs,
) ([]string, error) {
	nodeIDs, err := parseFallbackNodeIDs("--nodes", parsed.nodes)
	if err != nil {
		return nil, err
	}
	excludeIDs, err := parseFallbackNodeIDs("--exclude-nodes", parsed.excludeNodes)
	if err != nil {
		return nil, err
	}
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All:          parsed.allNodes,
		Nodes:        nodeIDs,
		Tags:         parsed.tags,
		ExcludeNodes: excludeIDs,
		ExcludeTags:  parsed.excludeTags,
	})
	if err != nil {
		return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIExecSelectorInvalid)
	}
	out := make([]string, 0, len(nodes))
	for _, node := range nodes {
		if sel.MatchesNode(node) {
			out = append(out, node.ID().String())
		}
	}
	return out, nil
}

func parseFallbackNodeIDs(flag string, raw []string) ([]inventory.NodeID, error) {
	out := make([]inventory.NodeID, 0, len(raw))
	for _, item := range raw {
		id, err := inventory.ParseNodeID(item)
		if err != nil {
			return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", flag), i18n.BoundStr("value", item))
		}
		out = append(out, id)
	}
	return out, nil
}

func appendUniqueSpecs(dst []string, seen map[string]struct{}, items []string) []string {
	for _, item := range items {
		if _, dup := seen[item]; !dup {
			seen[item] = struct{}{}
			dst = append(dst, item)
		}
	}
	return dst
}

func executeBatchSCPWithProgress(
	ctx context.Context,
	rt *clikit.Runtime,
	client clikit.TransferBatchRelayClient,
	req engine.BatchSCPUploadRequest,
	parsed scpArgs,
	jsonOut bool,
) (engine.BatchSCPUploadReport, error) {
	renderer := newTransferProgressRenderer(rt, parsed.isQuiet(), parsed.noProgress, jsonOut, parsed.dstRaw)
	if !renderer.Active() {
		return client.BatchSCPUpload(ctx, req)
	}
	nodeStreams, streams := allocBatchNodeStreams(ctx, client, req.Targets)
	if len(streams) == 0 {
		return client.BatchSCPUpload(ctx, req)
	}
	req.NodeStreams = nodeStreams
	var rep engine.BatchSCPUploadReport
	var batchErr error
	waitErr := renderer.RunWithStreams(ctx, streams, func(runCtx context.Context) error {
		rep, batchErr = client.BatchSCPUpload(runCtx, req)
		return nil
	})
	if batchErr == nil {
		batchErr = waitErr
	}
	return rep, batchErr
}

func allocBatchNodeStreams(
	ctx context.Context,
	client clikit.TransferBatchRelayClient,
	targets []engine.BatchSCPTarget,
) (map[inventory.NodeID]*events.OperationStream, []*events.OperationStream) {
	nodeStreams := make(map[inventory.NodeID]*events.OperationStream, len(targets))
	streams := make([]*events.OperationStream, 0, len(targets))
	for _, t := range targets {
		nid := t.SlotNodeID
		if !nid.IsValid() {
			var err error
			nid, err = engine.SynthesizeTargetNodeID(t.Target.NodeID(), t.Target.OriginKind(), t.Target.Plan())
			if err != nil {
				continue
			}
		}
		if _, exists := nodeStreams[nid]; exists {
			continue
		}
		s, err := client.NewOperationStream(ctx, transferProgressStreamBuffer)
		if err != nil || s == nil {
			continue
		}
		nodeStreams[nid] = s
		streams = append(streams, s)
	}
	return nodeStreams, streams
}

func renderBatchSCPResult(
	rt *clikit.Runtime,
	remotePath pathalg.RemotePath,
	rep engine.BatchSCPUploadReport,
	runErr error,
	jsonOut bool,
) int {
	if runErr != nil && len(rep.Results) == 0 {
		return rt.Fail(clikit.ExitSSHError, jsonOut, runErr)
	}
	loc := rt.Loc()
	view := scpBatchView{
		OK:             runErr == nil && rep.FailedCount == 0,
		Direction:      "batch_upload",
		RemotePath:     remotePath,
		SucceededCount: rep.SucceededCount,
		FailedCount:    rep.FailedCount,
		Duration:       rep.Duration,
		Results:        make([]scpBatchNodeView, 0, len(rep.Results)),
	}
	for _, r := range rep.Results {
		nv := scpBatchNodeView{
			NodeID:           r.NodeID,
			OK:               r.Err == nil && r.ErrMsg == "",
			RemotePath:       r.Result.RemotePath,
			FilesUploaded:    r.Result.FilesUploaded,
			DirsCreated:      r.Result.DirsCreated,
			BytesTransferred: r.Result.BytesTransferred,
			Duration:         r.Duration,
		}
		if r.Result.Digest.IsValid() {
			nv.Digest = r.Result.Digest.String()
		}
		if r.Err != nil {
			nv.Error = loc.RenderError(r.Err)
		} else if r.ErrMsg != "" {
			nv.Error = r.ErrMsg
		}
		view.Results = append(view.Results, nv)
	}
	if rt.WriteResult(jsonOut, view, func(w io.Writer) {
		writeBatchSCPText(loc, w, view)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	if !view.OK {
		return clikit.ExitSSHError
	}
	return clikit.ExitOK
}

func writeBatchSCPText(loc *i18n.Localizer, w io.Writer, view scpBatchView) {
	for _, item := range view.Results {
		if item.OK {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLISCPBatchNodeOK,
				i18n.BoundStr("node", item.NodeID.String()),
				i18n.Int("files", item.FilesUploaded),
				i18n.Int64("bytes", item.BytesTransferred),
				i18n.BoundStr("path", item.RemotePath.String()),
			))
			continue
		}
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLISCPBatchNodeFail,
			i18n.BoundStr("node", item.NodeID.String()),
			i18n.BoundStr("err", item.Error),
		))
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLISCPBatchSummary,
		i18n.Int("succeeded", view.SucceededCount),
		i18n.Int("failed", view.FailedCount),
		i18n.Dur("duration", view.Duration.Std()),
	))
}
