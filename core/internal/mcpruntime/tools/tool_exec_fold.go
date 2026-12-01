package tools

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
)

type preparedExecFold struct {
	maxInline   uint64
	reqMode     string
	effMode     string
	artRoot     algebraic.Option[pathalg.LocalDir]
	foldEnabled bool
	stdout      *toolutil.ExecCaptureBuffer
	stderr      *toolutil.ExecCaptureBuffer
}

func (r *Registry) prepareExecFold(args terminalExecArgs) (preparedExecFold, error) {
	maxInline, reqMode, err := toolutil.ParseExecFoldOptions(args.MaxInlineBytes, args.SpillMode)
	if err != nil {
		return preparedExecFold{}, err
	}
	foldEnabled := args.MaxOutputBytes == 0 || args.MaxInlineBytes.IsSome() || args.SpillMode != ""
	effMode, artRoot := toolutil.EffectiveLocalSpillMode(reqMode, r.scopedFS, r.artifactRoot)
	limit := toolutil.ResolveExecCaptureLimit(args.MaxOutputBytes, effMode, foldEnabled)
	return preparedExecFold{
		maxInline:   maxInline,
		reqMode:     reqMode,
		effMode:     effMode,
		artRoot:     artRoot,
		foldEnabled: foldEnabled,
		stdout:      toolutil.NewExecCaptureBuffer(limit),
		stderr:      toolutil.NewExecCaptureBuffer(limit),
	}, nil
}

func (r *Registry) runExecSingleWithFold(
	ctx context.Context,
	args terminalExecArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	p, err := r.prepareExecFold(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	execReq, err := r.buildExecSingleRequest(ctx, args, risk, approval, p.stdout, p.stderr)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if p.reqMode == toolutil.SpillModeRemoteCache {
		spillRes, execErr := r.session.ExecWithSpill(ctx, execReq, ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: p.maxInline})
		if err := r.checkExecOutcomeError(spillRes.Outcome, execErr); err != nil {
			return protocol.CallToolResult{}, err
		}
		return toolutil.FinalizeRemoteSpillResult(execReq.NodeID, spillRes, p.stdout, p.stderr, p.maxInline)
	}
	out, execErr := r.session.Exec(ctx, execReq)
	if err := r.checkExecOutcomeError(out, execErr); err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: execReq.NodeID, Outcome: out, Stdout: p.stdout, Stderr: p.stderr,
		MaxInline: p.maxInline, FoldEnabled: p.foldEnabled, EffMode: p.effMode,
		ArtRoot: p.artRoot, ScopedFS: r.scopedFS, NextSeq: func() uint64 { return r.artifactSeq.Add(1) },
	})
}

func (r *Registry) runExecPrivilegedWithFold(
	ctx context.Context,
	args terminalExecArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	p, err := r.prepareExecFold(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	privReq, err := r.buildExecPrivilegedRequest(ctx, args, risk, approval, p.stdout, p.stderr)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if p.reqMode == toolutil.SpillModeRemoteCache {
		spillRes, execErr := r.session.ExecPrivilegedWithSpill(ctx, privReq, ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: p.maxInline})
		if err := r.checkExecOutcomeError(spillRes.Outcome, execErr); err != nil {
			return protocol.CallToolResult{}, err
		}
		return toolutil.FinalizeRemoteSpillResult(privReq.NodeID, spillRes, p.stdout, p.stderr, p.maxInline)
	}
	out, execErr := r.session.ExecPrivileged(ctx, privReq)
	if err := r.checkExecOutcomeError(out, execErr); err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: privReq.NodeID, Outcome: out, Stdout: p.stdout, Stderr: p.stderr,
		MaxInline: p.maxInline, FoldEnabled: p.foldEnabled, EffMode: p.effMode,
		ArtRoot: p.artRoot, ScopedFS: r.scopedFS, NextSeq: func() uint64 { return r.artifactSeq.Add(1) },
	})
}
