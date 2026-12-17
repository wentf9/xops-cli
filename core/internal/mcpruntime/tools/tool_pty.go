package tools

import (
	"context"
	"encoding/json/jsontext"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type terminalSessionArgs struct {
	Action         string                                             `json:"action"`
	Target         string                                             `json:"target,omitzero"`
	Handle         algebraic.Option[plan.ManagedHandle[plan.KindPTY]] `json:"handle,omitzero"`
	HandleToken    string                                             `json:"handle_token,omitzero"`
	Term           string                                             `json:"term,omitzero"`
	Cols           uint16                                             `json:"cols,omitzero"`
	Rows           uint16                                             `json:"rows,omitzero"`
	MaxBufferBytes int                                                `json:"max_buffer_bytes,omitzero"`
	MaxBytes       int                                                `json:"max_bytes,omitzero"`
	Wait           bool                                               `json:"wait,omitzero"`
	WaitMS         algebraic.Option[int]                              `json:"wait_ms,omitzero"`
	IdleMS         algebraic.Option[int]                              `json:"idle_ms,omitzero"`
	StripANSI      bool                                               `json:"strip_ansi,omitzero"`
	IncludeB64     bool                                               `json:"include_b64,omitzero"`
	Data           algebraic.Option[string]                           `json:"data,omitzero"`
	DataB64        algebraic.Option[string]                           `json:"data_b64,omitzero"`
	Signal         string                                             `json:"signal,omitzero"`
	Risk           algebraic.Option[security.RiskLevel]               `json:"risk,omitzero"`
}

func (r *Registry) callTerminalSession(ctx context.Context, rawArgs jsontext.Value, approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	args, err := toolutil.DecodeToolArgs[terminalSessionArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if r.ptyOps == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: SessionService is required", ErrServiceUnavailable)
	}
	risk, err := toolutil.ValidateRisk(args.Risk)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "open":
		return r.ptyOpen(ctx, args, risk, approver)
	case "list":
		return r.ptyList(ctx)
	}
	h, err := toolutil.ResolveHandleArg(&r.mu, r.ptyHandles, args.Handle, args.HandleToken, ErrHandleNotFound)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return r.dispatchPTYHandleOp(ctx, h, args)
}

func (r *Registry) dispatchPTYHandleOp(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], args terminalSessionArgs) (protocol.CallToolResult, error) {
	switch args.Action {
	case "read":
		return r.ptyRead(ctx, h, args)
	case "write":
		return r.ptyWrite(ctx, h, args)
	case "resize":
		return r.ptyResize(ctx, h, args)
	case "signal":
		if args.Signal == "" {
			return protocol.CallToolResult{}, fmt.Errorf("%w: signal must not be empty", protocol.ErrInvalidParams)
		}
		if err := r.ptyOps.SignalPTY(ctx, h, args.Signal); err != nil {
			return protocol.CallToolResult{}, err
		}
		return wirecodec.EncodePTYSignalResult(args.Signal)
	case "inspect":
		st, err := r.ptyOps.InspectPTY(ctx, h)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return wirecodec.EncodePTYInspectResult(h.String(), st)
	case "close":
		return r.ptyClose(ctx, h)
	default:
		return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, args.Action, protocol.ToolNameTerminalSession)
	}
}

func (r *Registry) ptyClose(ctx context.Context, h plan.ManagedHandle[plan.KindPTY]) (protocol.CallToolResult, error) {
	err := r.ptyOps.ClosePTY(ctx, h)
	if err == nil || wirecodec.IsStalePTYErr(err) {
		r.mu.Lock()
		delete(r.ptyHandles, h.String())
		delete(r.ptyMeta, h.String())
		r.mu.Unlock()
	}
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodePTYCloseResult(h.String())
}

func (r *Registry) ptyOpen(
	ctx context.Context,
	args terminalSessionArgs,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	var szOpt algebraic.Option[ports.TerminalSize]
	if args.Cols > 0 || args.Rows > 0 {
		sz, sErr := ports.NewTerminalSize(args.Cols, args.Rows)
		if sErr != nil {
			return protocol.CallToolResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, sErr)
		}
		szOpt = algebraic.Some(sz)
	}
	h, err := r.ptyOps.OpenPTY(ctx, ucsess.OpenPTYRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), Term: args.Term,
		Size: szOpt, MaxBufferBytes: args.MaxBufferBytes, Risk: risk, Approver: approver,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	meta, mErr := wirecodec.BuildPTYMeta(ctx, r.ptyOps.InspectPTY, r.clock, h, args.Target, resolved.NodeID(), args.Term, args.Cols, args.Rows)
	if mErr != nil {
		_ = r.ptyOps.ClosePTY(context.WithoutCancel(ctx), h)
		return protocol.CallToolResult{}, r.handleClosedOrHalted(mErr)
	}
	tok, regErr := r.registerPTYHandle(ctx, h, meta)
	if regErr != nil {
		_ = r.ptyOps.ClosePTY(context.WithoutCancel(ctx), h)
		return protocol.CallToolResult{}, r.handleClosedOrHalted(regErr)
	}
	return wirecodec.EncodePTYOpenResult(h, tok, resolved.NodeID())
}

func (r *Registry) registerPTYHandle(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], meta toolutil.PTYMeta) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.closedOrHaltedErrLocked(ctx); err != nil {
		return "", err
	}
	tok, evKey, evicted := toolutil.StoreHandleMapWithEvict(r.ptyHandles, r.maxHandles, h)
	if evicted {
		delete(r.ptyMeta, evKey)
	}
	meta.HandleToken = tok
	r.ptyMeta[tok] = meta
	return tok, nil
}

func (r *Registry) ptyList(ctx context.Context) (protocol.CallToolResult, error) {
	r.mu.Lock()
	if err := r.closedOrHaltedErrLocked(ctx); err != nil {
		r.mu.Unlock()
		return protocol.CallToolResult{}, r.handleClosedOrHalted(err)
	}
	snaps := make([]wirecodec.PTYListEntry, 0, len(r.ptyHandles))
	for tok, h := range r.ptyHandles {
		snaps = append(snaps, wirecodec.PTYListEntry{Token: tok, Handle: h, Meta: r.ptyMeta[tok]})
	}
	r.mu.Unlock()
	live, stale, err := wirecodec.InspectLivePTYSessions(ctx, r.ptyOps.InspectPTY, snaps)
	if err != nil {
		return protocol.CallToolResult{}, r.handleClosedOrHalted(err)
	}
	if len(stale) > 0 {
		r.mu.Lock()
		for _, s := range stale {
			if cur, ok := r.ptyHandles[s.Token]; ok && cur.Equal(s.Handle) {
				delete(r.ptyHandles, s.Token)
				delete(r.ptyMeta, s.Token)
			}
		}
		r.mu.Unlock()
	}
	return wirecodec.EncodePTYListResult(live)
}

func (r *Registry) ptyRead(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], args terminalSessionArgs) (protocol.CallToolResult, error) {
	waitMS, hasWaitMS, err := wirecodec.ValidatePTYWaitMS(args.WaitMS)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	idleMS, err := wirecodec.ValidatePTYIdleMS(args.IdleMS, hasWaitMS, false, waitMS)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if args.MaxBytes < 0 {
		return protocol.CallToolResult{}, fmt.Errorf("%w: max_bytes cannot be negative", protocol.ErrInvalidParams)
	}
	res, timedOut, err := wirecodec.ReadPTYBounded(ctx, r.ptyOps.ReadPTY, h, args.MaxBytes, args.Wait, waitMS, hasWaitMS, idleMS)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if timedOut {
		return wirecodec.EncodePTYReadTimeoutResult()
	}
	return wirecodec.EncodePTYReadResult(res.Data, res.EOF, res.DroppedBytes, args.StripANSI, args.IncludeB64)
}

func (r *Registry) ptyWrite(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], args terminalSessionArgs) (protocol.CallToolResult, error) {
	waitMS, hasWaitMS, err := wirecodec.ValidatePTYWaitMS(args.WaitMS)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	idleMS, err := wirecodec.ValidatePTYIdleMS(args.IdleMS, hasWaitMS, true, waitMS)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if hasWaitMS && args.MaxBytes < 0 {
		return protocol.CallToolResult{}, fmt.Errorf("%w: max_bytes cannot be negative", protocol.ErrInvalidParams)
	}
	payload, err := toolutil.DecodeTextOrBase64(args.Data, args.DataB64)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	n, err := r.ptyOps.WritePTY(ctx, h, payload)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if !hasWaitMS {
		return wirecodec.EncodePTYWriteOnlyResult(n)
	}
	res, timedOut, err := wirecodec.ReadPTYBounded(ctx, r.ptyOps.ReadPTY, h, args.MaxBytes, true, waitMS, true, idleMS)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if timedOut {
		return wirecodec.EncodePTYWriteTimeoutResult(n)
	}
	return wirecodec.EncodePTYWriteReadResult(n, res.Data, res.EOF, res.DroppedBytes, args.StripANSI, args.IncludeB64)
}

func (r *Registry) ptyResize(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], args terminalSessionArgs) (protocol.CallToolResult, error) {
	sz, err := ports.NewTerminalSize(args.Cols, args.Rows)
	if err != nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	if err := r.ptyOps.ResizePTY(ctx, h, sz); err != nil {
		return protocol.CallToolResult{}, err
	}
	r.mu.Lock()
	if m, ok := r.ptyMeta[h.String()]; ok {
		m.Cols, m.Rows = sz.Cols(), sz.Rows()
		r.ptyMeta[h.String()] = m
	}
	r.mu.Unlock()
	return wirecodec.EncodePTYResizeResult(sz)
}
