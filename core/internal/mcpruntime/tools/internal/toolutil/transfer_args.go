package toolutil

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type TransferArgs struct {
	Action          string                                                  `json:"action"`
	Target          string                                                  `json:"target,omitzero"`
	Direction       string                                                  `json:"direction,omitzero"`
	TransferID      string                                                  `json:"transfer_id,omitzero"`
	Handle          algebraic.Option[plan.ManagedHandle[plan.KindTransfer]] `json:"handle,omitzero"`
	HandleToken     string                                                  `json:"handle_token,omitzero"`
	RemotePath      string                                                  `json:"remote_path,omitzero"`
	LocalDest       string                                                  `json:"local_dest,omitzero"`
	LocalPath       string                                                  `json:"local_path,omitzero"`
	Recursive       bool                                                    `json:"recursive,omitzero"`
	ExpandIntoDir   bool                                                    `json:"expand_into_dir,omitzero"`
	PreserveMode    bool                                                    `json:"preserve_mode,omitzero"`
	Resume          bool                                                    `json:"resume,omitzero"`
	MaxFiles        algebraic.Option[int]                                   `json:"max_files,omitzero"`
	MaxBytes        algebraic.Option[uint64]                                `json:"max_bytes,omitzero"`
	TotalBytes      uint64                                                  `json:"total_bytes,omitzero"`
	ExpectedDigest  string                                                  `json:"expected_digest,omitzero"`
	Offset          uint64                                                  `json:"offset,omitzero"`
	DataB64         string                                                  `json:"data_b64,omitzero"`
	MaxChunkBytes   uint64                                                  `json:"max_chunk_bytes,omitzero"`
	Reason          string                                                  `json:"reason,omitzero"`
	StartNextGen    bool                                                    `json:"start_next_gen,omitzero"`
	PruneSuperseded bool                                                    `json:"prune_superseded,omitzero"`
	All             bool                                                    `json:"all,omitzero"`
	ActiveOnly      bool                                                    `json:"active_only,omitzero"`
	Overwrite       bool                                                    `json:"overwrite,omitzero"`
	NoClobber       bool                                                    `json:"no_clobber,omitzero"`
	PreserveTimes   bool                                                    `json:"preserve_times,omitzero"`
	Perm            algebraic.Option[uint32]                                `json:"perm,omitzero"`
	PermOctal       algebraic.Option[string]                                `json:"perm_octal,omitzero"`
	ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]                `json:"expected_anchor,omitzero"`
	Risk            algebraic.Option[security.RiskLevel]                    `json:"risk,omitzero"`
}

type ParsedTransferIDs struct {
	TransferID  algebraic.Option[security.OperationID]
	HandleToken string
	Handle      algebraic.Option[plan.ManagedHandle[plan.KindTransfer]]
}

func (p ParsedTransferIDs) HasAny() bool {
	return p.TransferID.IsSome() || p.HandleToken != "" || p.Handle.IsSome()
}

func IsHandleBoundTransferAction(action string) bool {
	switch action {
	case "chunk", "pull", "commit", "abort", "inspect":
		return true
	default:
		return false
	}
}

func ParseTransferIdentifiers(args TransferArgs) (ParsedTransferIDs, error) {
	tidOpt, err := ParseOptionalOpID(args.TransferID)
	if err != nil {
		return ParsedTransferIDs{}, err
	}
	expH, hasH := args.Handle.Get()
	if hasH && !expH.IsValid() {
		return ParsedTransferIDs{}, fmt.Errorf("%w: handle is invalid", protocol.ErrInvalidParams)
	}
	tok := strings.TrimSpace(args.HandleToken)
	if tok != "" && hasH && expH.String() != tok {
		return ParsedTransferIDs{}, TransferHandleMismatchErr("handle/handle_token")
	}
	if tid, hasTID := tidOpt.Get(); hasTID && hasH {
		if hTID := expH.Binding().Parameters()["transfer_id"]; hTID != "" && hTID != tid.String() {
			return ParsedTransferIDs{}, TransferHandleMismatchErr("transfer_id/handle")
		}
	}
	return ParsedTransferIDs{TransferID: tidOpt, HandleToken: tok, Handle: args.Handle}, nil
}

func ResolveMCPOverwritePolicy(overwrite, noClobber, hasExpectedAnchor bool) (uctrans.OverwritePolicy, bool, error) {
	if overwrite && noClobber {
		return uctrans.OverwriteNoClobber, true, fmt.Errorf("%w: overwrite and no_clobber are mutually exclusive", protocol.ErrInvalidParams)
	}
	if noClobber && hasExpectedAnchor {
		return uctrans.OverwriteNoClobber, true, fmt.Errorf("%w: no_clobber and expected_anchor are mutually exclusive", protocol.ErrInvalidParams)
	}
	if overwrite {
		return uctrans.OverwriteForce, false, nil
	}
	if hasExpectedAnchor {
		return uctrans.OverwriteUnset, false, nil
	}
	return uctrans.OverwriteNoClobber, true, nil
}

func BuildResumeSessionOptions(args TransferArgs, transferRoot algebraic.Option[pathalg.LocalDir]) (uctrans.TransferSessionOptions, error) {
	permOpt, err := wirecodec.ParsePermOrOctal(args.Perm, args.PermOctal)
	if err != nil {
		return uctrans.TransferSessionOptions{}, err
	}
	ovPol, effNoClobber, err := ResolveMCPOverwritePolicy(args.Overwrite, args.NoClobber, args.ExpectedAnchor.IsSome())
	if err != nil {
		return uctrans.TransferSessionOptions{}, err
	}
	var remoteSrc algebraic.Option[pathalg.RemotePath]
	if args.RemotePath != "" {
		rp, pErr := ParseRemotePathParam("remote_path", args.RemotePath)
		if pErr != nil {
			return uctrans.TransferSessionOptions{}, pErr
		}
		remoteSrc = algebraic.Some(rp)
	}
	return uctrans.TransferSessionOptions{
		LocalRoot: transferRoot, RemoteSource: remoteSrc,
		OverwritePolicy: ovPol, NoClobber: effNoClobber,
		PreserveTimes: args.PreserveTimes, ExpectedAnchor: args.ExpectedAnchor, Perm: permOpt,
	}, nil
}

func BuildRecoverAllGateRequest(
	riskOpt algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	pruneSuperseded bool,
) (gate.GateRequest[security.CapTransfer], error) {
	effRisk := security.RiskSafe
	summary := "recover all transfer journals"
	if pruneSuperseded {
		effRisk = security.RiskModerate
		summary = "recover and prune superseded transfer journals"
	}
	if rv, ok := riskOpt.Get(); ok {
		effRisk = security.FoldRisks(effRisk, rv)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTransfer](),
		Tool:       protocol.ToolNameTransfer,
		Action:     "recover_all",
		Parameters: map[string]string{"prune_superseded": strconv.FormatBool(pruneSuperseded)},
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapTransfer]](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	gReq, err := gate.NewGateRequest[security.CapTransfer](gate.GateRequestSpec[security.CapTransfer]{
		Binding: binding, Risk: effRisk, ScopeSummary: summary, Approver: approver,
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapTransfer]](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return gReq, nil
}

func EncodeTransferHandleResult(info uctrans.TransferHandleInfo, includeHTTPStreamPath bool) (protocol.CallToolResult, error) {
	return wirecodec.EncodeTransferHandleResult(info, includeHTTPStreamPath)
}

const (
	DefaultSandboxMaxFiles int    = 1000
	MaxSandboxFilesCap     int    = 10000
	DefaultSandboxMaxBytes uint64 = 256 << 20
	MaxSandboxBytesCap     uint64 = 2 << 30
)

func ValidateSandboxTransferLimits(
	maxFilesOpt algebraic.Option[int],
	maxBytesOpt algebraic.Option[uint64],
) (int, uint64, error) {
	maxFiles := DefaultSandboxMaxFiles
	if v, ok := maxFilesOpt.Get(); ok {
		if v < 1 || v > MaxSandboxFilesCap {
			return 0, 0, fmt.Errorf("%w: max_files value %d is out of range [%d, %d]", protocol.ErrInvalidParams, v, 1, MaxSandboxFilesCap)
		}
		maxFiles = v
	}
	maxBytes := DefaultSandboxMaxBytes
	if v, ok := maxBytesOpt.Get(); ok {
		if v < 1 || v > MaxSandboxBytesCap {
			return 0, 0, fmt.Errorf("%w: max_bytes value %d is out of range [%d, %d]", protocol.ErrInvalidParams, v, 1, MaxSandboxBytesCap)
		}
		maxBytes = v
	}
	return maxFiles, maxBytes, nil
}

func RequireSandboxTransferRoot(rootOpt algebraic.Option[pathalg.LocalDir]) (pathalg.LocalDir, error) {
	localRoot, ok := rootOpt.Get()
	if !ok || !localRoot.IsValid() {
		return algebraic.Zero[pathalg.LocalDir](), fmt.Errorf("%w: TransferRoot is required", protocol.ErrSandboxNotConfigured)
	}
	return localRoot, nil
}

func ResolveLocalDestParam(localDest, localPath string) (string, error) {
	d := strings.TrimSpace(localDest)
	p := strings.TrimSpace(localPath)
	if d != "" && p != "" && d != p {
		return "", fmt.Errorf("%w: local_dest/local_path mismatch: expected %s, got %s", protocol.ErrInvalidParams, d, p)
	}
	if d != "" {
		return d, nil
	}
	return p, nil
}

func BuildSandboxUploadRequest(
	rootOpt algebraic.Option[pathalg.LocalDir],
	base uctrans.CallBase,
	args TransferArgs,
) (uctrans.SCPUploadRequest, error) {
	localRoot, err := RequireSandboxTransferRoot(rootOpt)
	if err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	rawLocal, err := ResolveLocalDestParam(args.LocalDest, args.LocalPath)
	if err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	relLocal, err := pathalg.ParseLocalRootedDest(rawLocal)
	if err != nil {
		return uctrans.SCPUploadRequest{}, fmt.Errorf("%w: local_path is invalid: %w", protocol.ErrInvalidParams, err)
	}
	rp, err := ParseRemotePathParam("remote_path", args.RemotePath)
	if err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	maxFiles, maxBytes, err := ValidateSandboxTransferLimits(args.MaxFiles, args.MaxBytes)
	if err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	permOpt, err := wirecodec.ParsePermOrOctal(args.Perm, args.PermOctal)
	if err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	expDig, err := ParseOptionalDigest(args.ExpectedDigest)
	if err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	if err := rejectSandboxExpectedAnchor(args.ExpectedAnchor); err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	ovPol, effNoClobber, err := ResolveMCPOverwritePolicy(args.Overwrite, args.NoClobber, false)
	if err != nil {
		return uctrans.SCPUploadRequest{}, err
	}
	src, err := uctrans.NewScopedUploadSource(localRoot, relLocal)
	if err != nil {
		return uctrans.SCPUploadRequest{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return uctrans.SCPUploadRequest{
		CallBase: base, Source: src, RemoteDest: rp,
		Recursive: args.Recursive, ExpandIntoDir: args.ExpandIntoDir,
		OverwritePolicy: ovPol, NoClobber: effNoClobber, Resume: args.Resume,
		PreserveMode: args.PreserveMode, PreserveTimes: args.PreserveTimes,
		SymlinkPolicy: pathalg.SymlinkReject, Perm: permOpt,
		MaxFiles: maxFiles, MaxTotalBytes: maxBytes, ExpectedDigest: expDig,
	}, nil
}

func BuildSandboxDownloadRequest(
	rootOpt algebraic.Option[pathalg.LocalDir],
	base uctrans.CallBase,
	args TransferArgs,
) (uctrans.SCPDownloadRequest, error) {
	localRoot, err := RequireSandboxTransferRoot(rootOpt)
	if err != nil {
		return uctrans.SCPDownloadRequest{}, err
	}
	rawLocal, err := ResolveLocalDestParam(args.LocalDest, args.LocalPath)
	if err != nil {
		return uctrans.SCPDownloadRequest{}, err
	}
	relLocal, err := pathalg.ParseLocalRootedDest(rawLocal)
	if err != nil {
		return uctrans.SCPDownloadRequest{}, fmt.Errorf("%w: local_dest is invalid: %w", protocol.ErrInvalidParams, err)
	}
	rp, err := ParseRemotePathParam("remote_path", args.RemotePath)
	if err != nil {
		return uctrans.SCPDownloadRequest{}, err
	}
	maxFiles, maxBytes, err := ValidateSandboxTransferLimits(args.MaxFiles, args.MaxBytes)
	if err != nil {
		return uctrans.SCPDownloadRequest{}, err
	}
	expDig, err := ParseOptionalDigest(args.ExpectedDigest)
	if err != nil {
		return uctrans.SCPDownloadRequest{}, err
	}
	if err := rejectSandboxExpectedAnchor(args.ExpectedAnchor); err != nil {
		return uctrans.SCPDownloadRequest{}, err
	}
	ovPol, effNoClobber, err := ResolveMCPOverwritePolicy(args.Overwrite, args.NoClobber, false)
	if err != nil {
		return uctrans.SCPDownloadRequest{}, err
	}
	return uctrans.SCPDownloadRequest{
		CallBase: base, RemoteSource: rp, LocalRoot: localRoot, LocalDest: relLocal,
		Recursive: args.Recursive, OverwritePolicy: ovPol, NoClobber: effNoClobber,
		Resume: args.Resume, PreserveTimes: args.PreserveTimes,
		SymlinkPolicy: pathalg.SymlinkReject,
		MaxFiles:      maxFiles, MaxTotalBytes: maxBytes, ExpectedDigest: expDig,
	}, nil
}

func rejectSandboxExpectedAnchor(expectedAnchor algebraic.Option[ports.RemoteFileAnchor]) error {
	if expectedAnchor.IsSome() {
		return fmt.Errorf("%w: expected_anchor is not supported", protocol.ErrInvalidParams)
	}
	return nil
}
