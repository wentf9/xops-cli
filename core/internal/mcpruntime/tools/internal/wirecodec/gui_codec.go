package wirecodec

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
)

type GUISessionOpenSnap struct {
	Handle       plan.ManagedHandle[plan.KindTunnel]
	Kind         ucobs.GUISessionKind
	DisplayNum   int
	BoundAddr    string
	RemoteTarget string
}

type GUISessionStatusSnap struct {
	Active       bool
	Kind         ucobs.GUISessionKind
	DisplayNum   int
	BoundAddr    string
	RemoteTarget string
}

type GUISessionBackend interface {
	OpenGUISession(ctx context.Context, req ucobs.OpenGUISessionRequest) (GUISessionOpenSnap, error)
	InspectGUISession(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) (GUISessionStatusSnap, error)
	CloseGUISession(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) error
}

type obsGUISessionAdapter struct{ svc *ucobs.Service }

func NewObsGUISessionBackend(svc *ucobs.Service) GUISessionBackend {
	if svc == nil {
		return nil
	}
	return obsGUISessionAdapter{svc: svc}
}

func (a obsGUISessionAdapter) OpenGUISession(ctx context.Context, req ucobs.OpenGUISessionRequest) (GUISessionOpenSnap, error) {
	info, err := a.svc.OpenGUISession(ctx, req)
	if err != nil {
		return GUISessionOpenSnap{}, err
	}
	return GUISessionOpenSnap{
		Handle: info.Handle(), Kind: info.Kind(), DisplayNum: info.DisplayNum(),
		BoundAddr: info.BoundAddr(), RemoteTarget: info.RemoteTarget(),
	}, nil
}

func (a obsGUISessionAdapter) InspectGUISession(ctx context.Context, h plan.ManagedHandle[plan.KindTunnel]) (GUISessionStatusSnap, error) {
	st, err := a.svc.InspectGUISession(ctx, h)
	if err != nil {
		return GUISessionStatusSnap{}, err
	}
	return GUISessionStatusSnap{
		Active: st.Active(), Kind: st.Kind(), DisplayNum: st.DisplayNum(),
		BoundAddr: st.BoundAddr(), RemoteTarget: st.RemoteTarget(),
	}, nil
}

func (a obsGUISessionAdapter) CloseGUISession(ctx context.Context, h plan.ManagedHandle[plan.KindTunnel]) error {
	return a.svc.CloseGUISession(ctx, h)
}

type OutcomeJSON struct {
	Outcome execution.ExecutionOutcome
}

func (o OutcomeJSON) IsZero() bool { return o.Outcome == nil || !o.Outcome.IsValid() }

func (o OutcomeJSON) MarshalJSONTo(enc *jsontext.Encoder) error {
	return execution.MarshalOutcomeTo(enc, o.Outcome)
}

type GUISessionItem struct {
	HandleToken  string `json:"handle_token"`
	Target       string `json:"target"`
	SessionKind  string `json:"session_kind"`
	DisplayNum   int    `json:"display_num"`
	BoundAddr    string `json:"bound_addr"`
	RemoteTarget string `json:"remote_target"`
	CreatedAt    string `json:"created_at,omitzero"`
	ExpiresAt    string `json:"expires_at,omitzero"`
	RequestID    string `json:"request_id,omitzero"`
}

// 先对 stdout/stderr 做 UTF-8/GB18030 安全解码，阻断非 UTF-8 报错击穿 json/v2 MarshalCanonical。
func EncodeGUIExecResult(
	action ucobs.GUIActionKind,
	outcome execution.ExecutionOutcome,
	stdout, stderr string,
	duration algebraic.Duration,
	artifact algebraic.Option[pathalg.LocalRootedDest],
	screenshot algebraic.Option[ucobs.ProcessedScreenshot],
) (protocol.CallToolResult, error) {
	var extra []protocol.ContentBlock
	if shot, hasShot := screenshot.Get(); hasShot && len(shot.Data) > 0 {
		extra = append(extra, protocol.NewImageContent(shot.MIMEType, base64.StdEncoding.EncodeToString(shot.Data)))
	}
	outDec := DecodeWirePrefix([]byte(stdout))
	errDec := DecodeWirePrefix([]byte(stderr))
	return protocol.NewToolSuccessResult(struct {
		Action         ucobs.GUIActionKind                         `json:"gui_action"`
		Outcome        OutcomeJSON                                 `json:"outcome"`
		Stdout         string                                      `json:"stdout,omitzero"`
		Stderr         string                                      `json:"stderr,omitzero"`
		StdoutEncoding string                                      `json:"stdout_encoding,omitzero"`
		StderrEncoding string                                      `json:"stderr_encoding,omitzero"`
		StdoutLossy    bool                                        `json:"stdout_lossy,omitzero"`
		StderrLossy    bool                                        `json:"stderr_lossy,omitzero"`
		Duration       algebraic.Duration                          `json:"duration"`
		Artifact       algebraic.Option[pathalg.LocalRootedDest]   `json:"artifact,omitzero"`
		Screenshot     algebraic.Option[ucobs.ProcessedScreenshot] `json:"screenshot,omitzero"`
	}{
		Action: action, Outcome: OutcomeJSON{Outcome: outcome},
		Stdout: outDec.Text, Stderr: errDec.Text,
		StdoutEncoding: outDec.Encoding, StderrEncoding: errDec.Encoding,
		StdoutLossy: outDec.Lossy, StderrLossy: errDec.Lossy,
		Duration: duration, Artifact: artifact, Screenshot: screenshot,
	}, extra...)
}

func EncodeGUISessionOpenResult(tok string, info GUISessionOpenSnap, reqID, expiresStr string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Handle       plan.ManagedHandle[plan.KindTunnel] `json:"handle"`
		HandleToken  string                              `json:"handle_token"`
		Kind         ucobs.GUISessionKind                `json:"session_kind"`
		DisplayNum   int                                 `json:"display_num"`
		BoundAddr    string                              `json:"bound_addr"`
		RemoteTarget string                              `json:"remote_target"`
		RequestID    string                              `json:"request_id,omitzero"`
		ExpiresAt    string                              `json:"expires_at,omitzero"`
	}{info.Handle, tok, info.Kind, info.DisplayNum, info.BoundAddr, info.RemoteTarget, reqID, expiresStr})
}

func EncodeGUISessionCloseResult(tok string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Closed      bool   `json:"closed"`
		HandleToken string `json:"handle_token"`
	}{true, tok})
}

func EncodeGUISessionInspectResult(tok string, st GUISessionStatusSnap) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		HandleToken  string               `json:"handle_token"`
		Active       bool                 `json:"active"`
		Kind         ucobs.GUISessionKind `json:"session_kind"`
		DisplayNum   int                  `json:"display_num"`
		BoundAddr    string               `json:"bound_addr"`
		RemoteTarget string               `json:"remote_target"`
	}{tok, st.Active, st.Kind, st.DisplayNum, st.BoundAddr, st.RemoteTarget})
}

func EncodeGUISessionListResult(items []GUISessionItem) (protocol.CallToolResult, error) {
	slices.SortFunc(items, func(a, b GUISessionItem) int {
		return cmp.Compare(a.HandleToken, b.HandleToken)
	})
	if items == nil {
		items = []GUISessionItem{}
	}
	return protocol.NewToolSuccessResult(struct {
		Sessions []GUISessionItem `json:"sessions"`
	}{Sessions: items})
}
