package wirecodec

import (
	"cmp"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type TunnelListItem struct {
	Kind           string             `json:"kind"`
	HandleToken    string             `json:"handle_token"`
	Target         string             `json:"target"`
	Spec           *ports.ForwardSpec `json:"spec,omitzero"`
	BoundAddr      string             `json:"bound_addr,omitzero"`
	SocketPath     string             `json:"socket_path,omitzero"`
	ReusedExisting bool               `json:"reused_existing,omitzero"`
	CreatedAt      string             `json:"created_at,omitzero"`
	ExpiresAt      string             `json:"expires_at,omitzero"`
	RequestID      string             `json:"request_id,omitzero"`
}

func SortTunnelListItems(items []TunnelListItem) {
	slices.SortFunc(items, func(a, b TunnelListItem) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.HandleToken, b.HandleToken); c != 0 {
			return c
		}
		return cmp.Compare(a.Target, b.Target)
	})
}

func EncodeForwardStartResult(info ucsess.ForwardInfo, reqID, expiresStr string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Handle      plan.ManagedHandle[plan.KindTunnel] `json:"handle"`
		HandleToken string                              `json:"handle_token"`
		BoundAddr   string                              `json:"bound_addr"`
		Spec        ports.ForwardSpec                   `json:"spec"`
		RequestID   string                              `json:"request_id,omitzero"`
		ExpiresAt   string                              `json:"expires_at,omitzero"`
	}{info.Handle(), info.Handle().String(), info.BoundAddr(), info.Spec(), reqID, expiresStr})
}

func EncodeTunnelStopResult(handleToken string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Stopped     bool   `json:"stopped"`
		HandleToken string `json:"handle_token"`
	}{true, handleToken})
}

func EncodeForwardInspectResult(handleToken string, st ucsess.ForwardStatus) (protocol.CallToolResult, error) {
	errMsg := ""
	if st.Err() != nil {
		errMsg = security.SanitizePromptText(st.Err().Error())
	}
	return protocol.NewToolSuccessResult(struct {
		HandleToken string            `json:"handle_token"`
		Active      bool              `json:"active"`
		BoundAddr   string            `json:"bound_addr"`
		Spec        ports.ForwardSpec `json:"spec"`
		Error       string            `json:"error,omitzero"`
	}{handleToken, st.Active(), st.BoundAddr(), st.Spec(), errMsg})
}

func EncodeMuxStartResult(info ucsess.ControlMasterInfo, tok, reqID, expiresStr string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Handle           algebraic.Option[plan.ManagedHandle[plan.KindMux]] `json:"handle,omitzero"`
		HandleToken      string                                             `json:"handle_token,omitzero"`
		SocketPath       pathalg.LocalSourcePath                            `json:"socket_path"`
		MasterPID        uint32                                             `json:"master_pid,omitzero"`
		ReusedExisting   bool                                               `json:"reused_existing"`
		EffectiveMaster  option.ControlMasterMode                           `json:"effective_master"`
		EffectivePersist option.ControlPersistSpec                          `json:"effective_persist"`
		RequestID        string                                             `json:"request_id,omitzero"`
		ExpiresAt        string                                             `json:"expires_at,omitzero"`
	}{info.Handle(), tok, info.SocketPath(), info.MasterPID(), info.ReusedExisting(), info.EffectiveMaster(), info.EffectivePersist(), reqID, expiresStr})
}

func EncodeMuxInspectResult(handleToken string, st ucsess.ControlMasterStatus) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		HandleToken      string                    `json:"handle_token"`
		Active           bool                      `json:"active"`
		SocketPath       pathalg.LocalSourcePath   `json:"socket_path"`
		EffectiveMaster  option.ControlMasterMode  `json:"effective_master"`
		EffectivePersist option.ControlPersistSpec `json:"effective_persist"`
	}{handleToken, st.Active(), st.SocketPath(), st.EffectiveMaster(), st.EffectivePersist()})
}

func EncodeTunnelListResult(items []TunnelListItem) (protocol.CallToolResult, error) {
	SortTunnelListItems(items)
	return protocol.NewToolSuccessResult(struct {
		Tunnels []TunnelListItem `json:"tunnels"`
	}{Tunnels: items})
}
