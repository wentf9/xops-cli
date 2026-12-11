package protocol

import (
	"encoding/json/jsontext"
	"fmt"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol/internal/toolschemas"
)

const (
	ToolNameNodes           = "nodes"
	ToolNameTerminalExec    = "terminal_exec"
	ToolNameTerminalSession = "terminal_session"
	ToolNameFile            = "file"
	ToolNameTransfer        = "transfer"
	ToolNameTunnel          = "tunnel"
	ToolNameGUI             = "gui"
)

type rawToolSchema struct {
	name string
	desc string
	raw  string
}

func ToolDescriptors() ([]ToolDescriptor, error) {
	specs := []rawToolSchema{
		{
			name: ToolNameNodes,
			desc: "Inventory CRUD, query, DAG validate, doctor, resolve, stream import/sync",
			raw:  toolschemas.Nodes,
		},
		{
			name: ToolNameTerminalExec,
			desc: "Remote exec, privilege escalation, shell probe, batch exec, artifact read",
			raw:  toolschemas.TerminalExec,
		},
		{
			name: ToolNameTerminalSession,
			desc: "Persistent remote PTY lifecycle (incl. list)",
			raw:  toolschemas.TerminalSession,
		},
		{
			name: ToolNameFile,
			desc: "Remote SFTP read/write/patch/stat/rename/list/mkdir/remove",
			raw:  toolschemas.File,
		},
		{
			name: ToolNameTransfer,
			desc: "Resumable streaming (<=10GiB) and one-shot upload/download",
			raw:  toolschemas.Transfer,
		},
		{
			name: ToolNameTunnel,
			desc: "SSH port forward (-L/-R/-D/unix/TUN), ControlMaster mux, list",
			raw:  toolschemas.Tunnel,
		},
		{
			name: ToolNameGUI,
			desc: "POSIX GUI automation and X11/VNC tunnel sessions",
			raw:  toolschemas.GUI,
		},
	}
	out := make([]ToolDescriptor, 0, len(specs))
	for _, sp := range specs {
		val := jsontext.Value(sp.raw)
		if err := val.Canonicalize(); err != nil {
			return nil, fmt.Errorf("%w: failed to canonicalize tool schema for %s: %w", ErrInvalidSchema, sp.name, err)
		}
		out = append(out, ToolDescriptor{
			Name:        sp.name,
			Description: sp.desc,
			InputSchema: val,
		})
	}
	return out, nil
}
