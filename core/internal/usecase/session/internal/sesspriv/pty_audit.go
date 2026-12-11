package sesspriv

import (
	"context"
	"fmt"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func NormalizePTYReadMaxBytes(raw int) (int, error) {
	if raw < 0 {
		return 0, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "MaxBytes"))
	}
	if raw == 0 {
		return sessplan.DefaultPTYReadBytes, nil
	}
	return raw, nil
}

func BuildOpenPTYGateReq(
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	ptyReq ports.PTYRequest,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	stream *events.OperationStream,
) (gate.GateRequest[security.CapExecute], error) {
	return sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: connPlan, TargetHop: targetHop, NodeID: nodeID, Action: "pty_open",
		Summary: "open persistent PTY on " + nodeID + " (" + ptyReq.Term() + ")",
		Risk:    security.RiskModerate.Join(risk.OrElse(security.RiskSafe)),
		Params: map[string]string{
			"user": targetHop.Username().String(), "term": ptyReq.Term(),
			"cols": strconv.FormatUint(uint64(ptyReq.Size().Cols()), 10),
			"rows": strconv.FormatUint(uint64(ptyReq.Size().Rows()), 10),
		},
		Approver: approver, Stream: stream,
	})
}

func BuildPTYWriteSubAuditSpec(openBinding security.OperationBinding, handleStr string, data []byte) (gate.SubAuditSpec, error) {
	params := map[string]string{
		"handle": handleStr,
		"bytes":  strconv.Itoa(len(data)),
	}
	if user, ok := openBinding.Param("user"); ok && user != "" {
		params["user"] = user
	}
	subBind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:    security.CapabilityExecute,
		Tool:          "ssh",
		Action:        "pty_write",
		NodeID:        openBinding.NodeID(),
		NodeIDs:       openBinding.NodeIDs(),
		Endpoint:      openBinding.Endpoint(),
		CommandDigest: algebraic.Some(security.DigestBytes(data)),
		PlanDigest:    openBinding.PlanDigest(),
		Parameters:    params,
	})
	if err != nil {
		return gate.SubAuditSpec{}, err
	}
	rawStr := string(data)
	nodeLabel := openBinding.NodeID()
	if nodeLabel == "" {
		nodeLabel = "unknown"
	}
	return gate.SubAuditSpec{
		Binding:      subBind,
		Summary:      fmt.Sprintf("pty write on %s (%d bytes)", nodeLabel, len(data)),
		AuditCommand: rawStr,
		CommandTexts: cmdtexts.FromRawScript(rawStr),
		Reason:       "pty_write",
	}, nil
}

//xops:syncclosure
func RunAuditedPTYWrite(
	ctx context.Context,
	g gate.Authorizer,
	base gate.AuthorizedBaseline,
	handleStr string,
	data []byte,
	writeFn func(context.Context) (int, error),
) (int, error) {
	spec, err := BuildPTYWriteSubAuditSpec(base.Binding(), handleStr, data)
	if err != nil {
		return 0, err
	}
	var n int
	err = gate.WithBaselineSubAudit(ctx, g, base, spec, func(subCtx context.Context) error {
		var wErr error
		n, wErr = writeFn(subCtx)
		return wErr
	})
	return n, err
}
