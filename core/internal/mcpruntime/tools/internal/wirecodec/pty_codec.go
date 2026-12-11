package wirecodec

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type PTYReadSnap struct {
	Data         []byte
	EOF          bool
	DroppedBytes uint64
}

type PTYStatusSnap struct {
	Active        bool
	EOF           bool
	Term          string
	Size          ports.TerminalSize
	BufferedBytes int
	DroppedBytes  uint64
}

type PTYBackend interface {
	OpenPTY(ctx context.Context, req ucsess.OpenPTYRequest) (plan.ManagedHandle[plan.KindPTY], error)
	ReadPTY(ctx context.Context, req ucsess.PTYReadRequest) (PTYReadSnap, error)
	WritePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], data []byte) (int, error)
	ResizePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], size ports.TerminalSize) error
	SignalPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY], sig string) error
	InspectPTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) (PTYStatusSnap, error)
	ClosePTY(ctx context.Context, handle plan.ManagedHandle[plan.KindPTY]) error
}

type sessionPTYAdapter struct{ svc *ucsess.Service }

func NewSessionPTYBackend(svc *ucsess.Service) PTYBackend {
	if svc == nil {
		return nil
	}
	return sessionPTYAdapter{svc: svc}
}

func (a sessionPTYAdapter) OpenPTY(ctx context.Context, req ucsess.OpenPTYRequest) (plan.ManagedHandle[plan.KindPTY], error) {
	return a.svc.OpenPTY(ctx, req)
}
func (a sessionPTYAdapter) ReadPTY(ctx context.Context, req ucsess.PTYReadRequest) (PTYReadSnap, error) {
	res, err := a.svc.ReadPTY(ctx, req)
	if err != nil {
		return PTYReadSnap{}, err
	}
	return PTYReadSnap{Data: res.Data(), EOF: res.EOF(), DroppedBytes: res.DroppedBytes()}, nil
}
func (a sessionPTYAdapter) WritePTY(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], data []byte) (int, error) {
	return a.svc.WritePTY(ctx, h, data)
}
func (a sessionPTYAdapter) ResizePTY(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], sz ports.TerminalSize) error {
	return a.svc.ResizePTY(ctx, h, sz)
}
func (a sessionPTYAdapter) SignalPTY(ctx context.Context, h plan.ManagedHandle[plan.KindPTY], sig string) error {
	return a.svc.SignalPTY(ctx, h, sig)
}
func (a sessionPTYAdapter) InspectPTY(ctx context.Context, h plan.ManagedHandle[plan.KindPTY]) (PTYStatusSnap, error) {
	st, err := a.svc.InspectPTY(ctx, h)
	if err != nil {
		return PTYStatusSnap{}, err
	}
	return PTYStatusSnap{
		Active: st.Active(), EOF: st.EOF(), Term: st.Term(), Size: st.Size(),
		BufferedBytes: st.BufferedBytes(), DroppedBytes: st.DroppedBytes(),
	}, nil
}
func (a sessionPTYAdapter) ClosePTY(ctx context.Context, h plan.ManagedHandle[plan.KindPTY]) error {
	return a.svc.ClosePTY(ctx, h)
}

type PTYListEntry struct {
	Token  string
	Handle plan.ManagedHandle[plan.KindPTY]
	Meta   PTYMeta
}

func IsStaleHandleErr(err error) bool {
	return errors.Is(err, ucsess.ErrHandleNotFound) ||
		errors.Is(err, ucsess.ErrHandleRevoked) ||
		errors.Is(err, ucsess.ErrHandleGenerationMismatch)
}

func IsStalePTYErr(err error) bool {
	return IsStaleHandleErr(err) || errors.Is(err, ucsess.ErrPTYClosed)
}

func InspectLivePTYSessions(
	ctx context.Context,
	inspectFn func(context.Context, plan.ManagedHandle[plan.KindPTY]) (PTYStatusSnap, error),
	snaps []PTYListEntry,
) (live []PTYMeta, stale []PTYListEntry, err error) {
	live = make([]PTYMeta, 0, len(snaps))
	for _, s := range snaps {
		st, iErr := inspectFn(ctx, s.Handle)
		if iErr != nil {
			if IsStalePTYErr(iErr) {
				stale = append(stale, s)
				continue
			}
			return nil, nil, iErr
		}
		if !st.Active {
			stale = append(stale, s)
			continue
		}
		m := s.Meta
		m.HandleToken = s.Token
		if st.Term != "" {
			m.Term = st.Term
		}
		if st.Size.IsValid() {
			m.Cols, m.Rows = st.Size.Cols(), st.Size.Rows()
		}
		live = append(live, m)
	}
	return live, stale, nil
}

func BuildPTYMeta(
	ctx context.Context,
	inspectFn func(context.Context, plan.ManagedHandle[plan.KindPTY]) (PTYStatusSnap, error),
	clk ports.Clock,
	h plan.ManagedHandle[plan.KindPTY],
	target, nodeID, term string,
	cols, rows uint16,
) (PTYMeta, error) {
	createdStr := ""
	if clk != nil {
		createdStr = clk.Now().UTC().Round(0).Format(time.RFC3339Nano)
	}
	meta := PTYMeta{Target: target, NodeID: nodeID, Term: term, Cols: cols, Rows: rows, CreatedAt: createdStr}
	if inspectFn == nil {
		return meta, nil
	}
	st, err := inspectFn(ctx, h)
	if err != nil {
		if errors.Is(err, gate.ErrGateHalted) {
			return PTYMeta{}, err
		}
		return meta, nil
	}
	if st.Term != "" {
		meta.Term = st.Term
	}
	if st.Size.IsValid() {
		meta.Cols, meta.Rows = st.Size.Cols(), st.Size.Rows()
	}
	return meta, nil
}

const defaultCoalesceMaxBytes = 1 << 20

func ReadPTYBounded(
	ctx context.Context,
	readFn func(context.Context, ucsess.PTYReadRequest) (PTYReadSnap, error),
	h plan.ManagedHandle[plan.KindPTY],
	maxBytes int,
	wait bool,
	waitMS int,
	hasWaitMS bool,
	idleMS int,
) (PTYReadSnap, bool, error) {
	if !hasWaitMS || idleMS <= 0 {
		return readPTYSingleBounded(ctx, readFn, h, maxBytes, wait, waitMS, hasWaitMS)
	}
	return readPTYCoalesced(ctx, readFn, h, maxBytes, waitMS, idleMS)
}

func readPTYSingleBounded(
	ctx context.Context,
	readFn func(context.Context, ucsess.PTYReadRequest) (PTYReadSnap, error),
	h plan.ManagedHandle[plan.KindPTY],
	maxBytes int,
	wait bool,
	waitMS int,
	hasWaitMS bool,
) (PTYReadSnap, bool, error) {
	readCtx := ctx
	if hasWaitMS {
		var cancel context.CancelFunc
		readCtx, cancel = context.WithTimeout(ctx, time.Duration(waitMS)*time.Millisecond)
		defer cancel()
		wait = true
	}
	res, err := readFn(readCtx, ucsess.PTYReadRequest{Handle: h, MaxBytes: maxBytes, Wait: wait})
	if err != nil {
		if hasWaitMS && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return PTYReadSnap{}, true, nil
		}
		return PTYReadSnap{}, false, err
	}
	return res, false, nil
}

func readPTYCoalesced(
	ctx context.Context,
	readFn func(context.Context, ucsess.PTYReadRequest) (PTYReadSnap, error),
	h plan.ManagedHandle[plan.KindPTY],
	maxBytes int,
	waitMS int,
	idleMS int,
) (PTYReadSnap, bool, error) {
	if maxBytes < 0 {
		return PTYReadSnap{}, false, fmt.Errorf("%w: max_bytes cannot be negative", protocol.ErrInvalidParams)
	}
	totalCtx, cancelTotal := context.WithTimeout(ctx, time.Duration(waitMS)*time.Millisecond)
	defer cancelTotal()

	capBytes := maxBytes
	if capBytes == 0 {
		capBytes = defaultCoalesceMaxBytes
	}
	first, err := readFn(totalCtx, ucsess.PTYReadRequest{Handle: h, MaxBytes: capBytes, Wait: true})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return PTYReadSnap{}, true, nil
		}
		return PTYReadSnap{}, false, err
	}

	acc := append([]byte(nil), first.Data...)
	eof := first.EOF
	dropped := first.DroppedBytes
	idleDur := time.Duration(idleMS) * time.Millisecond

	for !eof && len(acc) < capBytes {
		next, settled, rErr := readPTYSettleStep(ctx, totalCtx, readFn, h, capBytes-len(acc), idleDur)
		if rErr != nil {
			return PTYReadSnap{}, false, rErr
		}
		if settled {
			break
		}
		acc = append(acc, next.Data...)
		dropped = max(dropped, next.DroppedBytes)
		eof = next.EOF
		if len(next.Data) == 0 && !eof {
			break
		}
	}
	return PTYReadSnap{Data: acc, EOF: eof, DroppedBytes: dropped}, false, nil
}

func readPTYSettleStep(
	parentCtx, totalCtx context.Context,
	readFn func(context.Context, ucsess.PTYReadRequest) (PTYReadSnap, error),
	h plan.ManagedHandle[plan.KindPTY],
	remBytes int,
	idleDur time.Duration,
) (PTYReadSnap, bool, error) {
	idleCtx, cancelIdle := context.WithTimeout(totalCtx, idleDur)
	defer cancelIdle()
	next, err := readFn(idleCtx, ucsess.PTYReadRequest{Handle: h, MaxBytes: remBytes, Wait: true})
	if err == nil {
		return next, false, nil
	}
	if errors.Is(err, context.DeadlineExceeded) && parentCtx.Err() == nil {
		return PTYReadSnap{}, true, nil
	}
	return PTYReadSnap{}, false, err
}

type PTYMeta struct {
	HandleToken string `json:"handle_token"`
	Target      string `json:"target"`
	NodeID      string `json:"node_id"`
	Term        string `json:"term,omitzero"`
	Cols        uint16 `json:"cols,omitzero"`
	Rows        uint16 `json:"rows,omitzero"`
	CreatedAt   string `json:"created_at,omitzero"`
}

type ptyWriteReadResponseDTO struct {
	BytesWritten int                      `json:"bytes_written"`
	Data         string                   `json:"data"`
	DataB64      algebraic.Option[string] `json:"data_b64,omitzero"`
	IsUTF8       bool                     `json:"is_utf8"`
	Encoding     string                   `json:"encoding,omitzero"`
	Lossy        bool                     `json:"lossy,omitzero"`
	EOF          bool                     `json:"eof"`
	TimedOut     bool                     `json:"timed_out,omitzero"`
	DroppedBytes uint64                   `json:"dropped_bytes"`
}

func EncodePTYOpenResult(h plan.ManagedHandle[plan.KindPTY], tok, nodeID string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Handle      plan.ManagedHandle[plan.KindPTY] `json:"handle"`
		HandleToken string                           `json:"handle_token"`
		NodeID      string                           `json:"node_id"`
	}{h, tok, nodeID})
}

func EncodePTYListResult(items []PTYMeta) (protocol.CallToolResult, error) {
	slices.SortFunc(items, func(a, b PTYMeta) int {
		return cmp.Compare(a.HandleToken, b.HandleToken)
	})
	if items == nil {
		items = []PTYMeta{}
	}
	return protocol.NewToolSuccessResult(struct {
		Sessions []PTYMeta `json:"sessions"`
	}{Sessions: items})
}

func EncodePTYWriteOnlyResult(bytesWritten int) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		BytesWritten int `json:"bytes_written"`
	}{bytesWritten})
}

func EncodePTYWriteReadResult(
	bytesWritten int,
	raw []byte,
	eof bool,
	dropped uint64,
	stripANSI, includeB64 bool,
) (protocol.CallToolResult, error) {
	rd := buildPTYReadDTO(raw, eof, dropped, stripANSI, includeB64)
	return protocol.NewToolSuccessResult(ptyWriteReadResponseDTO{
		BytesWritten: bytesWritten,
		Data:         rd.Data,
		DataB64:      rd.DataB64,
		IsUTF8:       rd.IsUTF8,
		Encoding:     rd.Encoding,
		Lossy:        rd.Lossy,
		EOF:          rd.EOF,
		DroppedBytes: rd.DroppedBytes,
	})
}

func EncodePTYWriteTimeoutResult(bytesWritten int) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(ptyWriteReadResponseDTO{
		BytesWritten: bytesWritten,
		Data:         "",
		IsUTF8:       true,
		EOF:          false,
		TimedOut:     true,
		DroppedBytes: 0,
	})
}

func EncodePTYResizeResult(sz ports.TerminalSize) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Resized bool               `json:"resized"`
		Size    ports.TerminalSize `json:"size"`
	}{true, sz})
}

func EncodePTYSignalResult(sig string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Signaled bool   `json:"signaled"`
		Signal   string `json:"signal"`
	}{true, sig})
}

func EncodePTYCloseResult(tok string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Closed      bool   `json:"closed"`
		HandleToken string `json:"handle_token"`
	}{true, tok})
}

func EncodePTYInspectResult(tok string, st PTYStatusSnap) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		HandleToken   string             `json:"handle_token"`
		Active        bool               `json:"active"`
		EOF           bool               `json:"eof"`
		Term          string             `json:"term"`
		Size          ports.TerminalSize `json:"size"`
		BufferedBytes int                `json:"buffered_bytes"`
		DroppedBytes  uint64             `json:"dropped_bytes"`
	}{
		HandleToken:   tok,
		Active:        st.Active,
		EOF:           st.EOF,
		Term:          st.Term,
		Size:          st.Size,
		BufferedBytes: st.BufferedBytes,
		DroppedBytes:  st.DroppedBytes,
	})
}
