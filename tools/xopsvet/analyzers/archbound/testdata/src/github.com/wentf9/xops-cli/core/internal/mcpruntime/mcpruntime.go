package mcpruntime

import (
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type Server struct {
	FS       ports.ScopedRootFS
	Approver ports.ApprovalPort
	G        *gate.Gate
	S        *session.Service
}

func NewServer(s *session.Service, ap ports.ApprovalPort) *Server {
	return &Server{S: s, Approver: ap}
}

func (s *Server) CheckApprover(ap ports.ApprovalPort) (ports.ApprovalPort, bool) {
	if ap == nil {
		return s.Approver, s.Approver != nil && s.Approver.CanApprove()
	}
	return ap, ap.CanApprove()
}
