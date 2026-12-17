package wirecodec

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MaxArtifactIDLen            = 64
	MaxLocalArtifactBytes       = 16 << 20
	DefaultArtifactReadMaxBytes = 1 << 20
	MaxArtifactReadMaxBytes     = 8 << 20
)

func IsSafeArtifactID(id string) bool {
	if len(id) == 0 || len(id) > MaxArtifactIDLen {
		return false
	}
	for i := range len(id) {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

type ReadLocalExecArtifactInput struct {
	Gate         gate.Authorizer
	ScopedFS     ports.ScopedRootFS
	ArtifactRoot algebraic.Option[pathalg.LocalDir]
	ArtifactID   string
	StartLine    algebraic.Option[int]
	EndLine      algebraic.Option[int]
	LineNumbers  bool
	MaxBytes     algebraic.Option[int64]
	Risk         algebraic.Option[security.RiskLevel]
	Approver     ports.ApprovalPort
}

type preparedArtifactRead struct {
	artRoot          pathalg.LocalDir
	dest             pathalg.LocalRootedDest
	diskLimits       ports.ReadLimits
	responseMaxBytes int
	gateReq          gate.GateRequest[security.CapInspect]
	startLine        int
	endLine          int
	hasRange         bool
}

func ReadLocalExecArtifact(ctx context.Context, in ReadLocalExecArtifactInput) (protocol.CallToolResult, error) {
	if ctx == nil {
		return protocol.CallToolResult{}, ports.ErrNilContext
	}
	prep, err := prepareArtifactRead(ctx, in)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	var raw []byte
	if err := gate.WithAuthorized[security.CapInspect](ctx, in.Gate, prep.gateReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return in.ScopedFS.WithRoot(prep.artRoot, func(root ports.RootHandle) error {
			var rErr error
			raw, rErr = root.ReadAllBounded(prep.dest, prep.diskLimits)
			return rErr
		})
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	dec := DecodeWirePrefix(raw)
	sliced := SliceUTF8Lines(dec.Text, prep.startLine, prep.endLine, prep.hasRange, in.LineNumbers)
	capped := CapUTF8LinesResult(sliced, prep.responseMaxBytes)
	return protocol.NewToolSuccessResult(struct {
		ArtifactID        string `json:"artifact_id"`
		ArtifactPath      string `json:"artifact_path"`
		Content           string `json:"content"`
		Encoding          string `json:"encoding,omitzero"`
		Lossy             bool   `json:"lossy,omitzero"`
		TotalBytes        int    `json:"total_bytes"`
		TotalLines        int    `json:"total_lines"`
		ReturnedStartLine int    `json:"returned_start_line"`
		ReturnedEndLine   int    `json:"returned_end_line"`
		Truncated         bool   `json:"truncated"`
	}{
		ArtifactID:        in.ArtifactID,
		ArtifactPath:      prep.dest.String(),
		Content:           capped.Content,
		Encoding:          dec.Encoding,
		Lossy:             dec.Lossy,
		TotalBytes:        len(raw),
		TotalLines:        capped.TotalLines,
		ReturnedStartLine: capped.ReturnedStartLine,
		ReturnedEndLine:   capped.ReturnedEndLine,
		Truncated:         capped.Truncated,
	})
}

func prepareArtifactRead(ctx context.Context, in ReadLocalExecArtifactInput) (preparedArtifactRead, error) {
	if in.Gate == nil {
		return preparedArtifactRead{}, fmt.Errorf("%w: Gate must not be nil", protocol.ErrInvalidParams)
	}
	if in.Gate.IsHalted() {
		return preparedArtifactRead{}, session.GateHaltedOrClientCancelErr(ctx)
	}
	dest, err := parseArtifactDest(in.ArtifactID)
	if err != nil {
		return preparedArtifactRead{}, err
	}
	startLine, endLine, hasRange, err := ValidateFileReadLines(in.StartLine, in.EndLine)
	if err != nil {
		return preparedArtifactRead{}, err
	}
	responseMaxBytes, err := resolveArtifactResponseMaxBytes(in.MaxBytes)
	if err != nil {
		return preparedArtifactRead{}, err
	}
	diskLimits, err := ports.NewReadLimits(MaxLocalArtifactBytes)
	if err != nil {
		return preparedArtifactRead{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	artRoot, err := requireArtifactSandbox(in.ScopedFS, in.ArtifactRoot)
	if err != nil {
		return preparedArtifactRead{}, err
	}
	gateReq, err := buildArtifactGateRequest(in.ArtifactID, in.Risk, in.Approver)
	if err != nil {
		return preparedArtifactRead{}, err
	}
	return preparedArtifactRead{
		artRoot:          artRoot,
		dest:             dest,
		diskLimits:       diskLimits,
		responseMaxBytes: responseMaxBytes,
		gateReq:          gateReq,
		startLine:        startLine,
		endLine:          endLine,
		hasRange:         hasRange,
	}, nil
}

func parseArtifactDest(artifactID string) (pathalg.LocalRootedDest, error) {
	if artifactID == "" {
		return algebraic.Zero[pathalg.LocalRootedDest](), fmt.Errorf("%w: artifact_id must not be empty", protocol.ErrInvalidParams)
	}
	if !IsSafeArtifactID(artifactID) {
		return algebraic.Zero[pathalg.LocalRootedDest](), fmt.Errorf("%w: artifact_id is invalid", protocol.ErrInvalidParams)
	}
	dest, err := pathalg.ParseLocalRootedDest("exec-" + artifactID + ".log")
	if err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), fmt.Errorf("%w: artifact_id is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return dest, nil
}

func resolveArtifactResponseMaxBytes(maxBytesOpt algebraic.Option[int64]) (int, error) {
	v, ok := maxBytesOpt.Get()
	if !ok {
		return DefaultArtifactReadMaxBytes, nil
	}
	if v < 1 || v > MaxArtifactReadMaxBytes {
		return 0, fmt.Errorf("%w: max_bytes value %d is out of range [%d, %d]", protocol.ErrInvalidParams, v, 1, MaxArtifactReadMaxBytes)
	}
	return int(v), nil
}

func requireArtifactSandbox(
	scopedFS ports.ScopedRootFS,
	artifactRoot algebraic.Option[pathalg.LocalDir],
) (pathalg.LocalDir, error) {
	if scopedFS == nil {
		return algebraic.Zero[pathalg.LocalDir](), fmt.Errorf("%w: ScopedFS is required", protocol.ErrSandboxNotConfigured)
	}
	artRoot, ok := artifactRoot.Get()
	if !ok || !artRoot.IsValid() {
		return algebraic.Zero[pathalg.LocalDir](), fmt.Errorf("%w: ArtifactRoot is required", protocol.ErrSandboxNotConfigured)
	}
	return artRoot, nil
}

func buildArtifactGateRequest(
	artifactID string,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (gate.GateRequest[security.CapInspect], error) {
	effRisk := security.RiskSafe
	if reqRisk, ok := risk.Get(); ok {
		effRisk = effRisk.Join(reqRisk)
		if !effRisk.IsValid() {
			return algebraic.Zero[gate.GateRequest[security.CapInspect]](), fmt.Errorf("%w: risk is invalid", protocol.ErrInvalidParams)
		}
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](),
		Tool:       protocol.ToolNameTerminalExec,
		Action:     "read_artifact",
		Parameters: map[string]string{"artifact_id": artifactID},
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapInspect]](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	gReq, err := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding:      binding,
		Risk:         effRisk,
		ScopeSummary: "read local exec artifact " + artifactID,
		Approver:     approver,
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapInspect]](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return gReq, nil
}
