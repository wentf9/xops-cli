package toolutil

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type ForwardSpecInput struct {
	Direction     string
	BindKind      string
	BindAddr      string
	TargetKind    string
	TargetAddr    string
	TUNMode       string
	TUNLocalUnit  algebraic.Option[uint32]
	TUNRemoteUnit algebraic.Option[uint32]
}

func ParseForwardSpec(in ForwardSpecInput) (ports.ForwardSpec, error) {
	dir, err := ports.ParseForwardDirection(in.Direction)
	if err != nil {
		return algebraic.Zero[ports.ForwardSpec](), fmt.Errorf("%w: direction is invalid: %w", protocol.ErrInvalidParams, err)
	}
	if dir == ports.ForwardTUN {
		mode, mErr := ports.ParseTUNMode(in.TUNMode)
		if mErr != nil {
			return algebraic.Zero[ports.ForwardSpec](), fmt.Errorf("%w: tun_mode is invalid: %w", protocol.ErrInvalidParams, mErr)
		}
		tunSpec, tErr := ports.NewTUNSpec(mode, in.TUNLocalUnit.OrElse(ports.TUNUnitAny), in.TUNRemoteUnit.OrElse(ports.TUNUnitAny))
		if tErr != nil {
			return algebraic.Zero[ports.ForwardSpec](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, tErr)
		}
		return ports.NewForwardTUNSpec(tunSpec)
	}
	bindKind, targetKind, err := parseForwardEndpointKinds(dir, in)
	if err != nil {
		return algebraic.Zero[ports.ForwardSpec](), err
	}
	spec, err := ports.NewTypedForwardSpec(dir, bindKind, in.BindAddr, targetKind, in.TargetAddr)
	if err != nil {
		return algebraic.Zero[ports.ForwardSpec](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return spec, nil
}

func parseForwardEndpointKinds(dir ports.ForwardDirection, in ForwardSpecInput) (ports.ForwardEndpointKind, ports.ForwardEndpointKind, error) {
	bindKind := ports.ForwardEndpointTCP
	if in.BindKind != "" {
		k, err := ports.ParseForwardEndpointKind(in.BindKind)
		if err != nil {
			return ports.ForwardEndpointInvalid, ports.ForwardEndpointInvalid, fmt.Errorf("%w: bind_kind is invalid: %w", protocol.ErrInvalidParams, err)
		}
		bindKind = k
	}
	if dir == ports.ForwardDynamic || (dir == ports.ForwardRemote && in.TargetKind == "" && strings.TrimSpace(in.TargetAddr) == "") {
		return bindKind, ports.ForwardEndpointInvalid, nil
	}
	targetKind := ports.ForwardEndpointTCP
	if in.TargetKind != "" {
		k, err := ports.ParseForwardEndpointKind(in.TargetKind)
		if err != nil {
			return ports.ForwardEndpointInvalid, ports.ForwardEndpointInvalid, fmt.Errorf("%w: target_kind is invalid: %w", protocol.ErrInvalidParams, err)
		}
		targetKind = k
	}
	return bindKind, targetKind, nil
}

func ParseControlMasterOptions(socketPath, controlMaster, controlPersist string) (option.OptionLayer, error) {
	var directives []string
	if socketPath != "" {
		directives = append(directives, "ControlPath="+socketPath)
	}
	if controlMaster != "" {
		directives = append(directives, "ControlMaster="+controlMaster)
	}
	if controlPersist != "" {
		directives = append(directives, "ControlPersist="+controlPersist)
	}
	if len(directives) == 0 {
		return option.UnsetOptionLayer(), nil
	}
	cliOpts, err := option.ParseOptionLayer(directives...)
	if err != nil {
		return option.UnsetOptionLayer(), fmt.Errorf("%w: control_master_options is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return cliOpts, nil
}

func ValidateStartMuxPolicy(ctrl option.ControlPolicy) error {
	if !ctrl.Path().IsEnabled() {
		return fmt.Errorf("%w: socket_path(ControlPath) is required", protocol.ErrInvalidParams)
	}
	effMaster := ctrl.EffectiveMaster()
	if effMaster == option.ControlMasterNo || effMaster == option.ControlMasterUnset {
		return fmt.Errorf("%w: control_master is required", protocol.ErrInvalidParams)
	}
	return nil
}

func ParseOptionalSocketPath(raw string) (algebraic.Option[pathalg.LocalSourcePath], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[pathalg.LocalSourcePath](), nil
	}
	sp, err := pathalg.ParseLocalSourcePath(raw)
	if err != nil {
		return algebraic.None[pathalg.LocalSourcePath](), fmt.Errorf("%w: socket_path is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(sp), nil
}

func ResolveGUIArtifact(artifactFile string, artifactRoot, transferRoot algebraic.Option[pathalg.LocalDir]) (algebraic.Option[ucobs.GUIArtifactDest], error) {
	if strings.TrimSpace(artifactFile) == "" {
		return algebraic.None[ucobs.GUIArtifactDest](), nil
	}
	rootDir, okRoot := artifactRoot.Get()
	if !okRoot {
		rootDir, okRoot = transferRoot.Get()
	}
	if !okRoot || !rootDir.IsValid() {
		return algebraic.None[ucobs.GUIArtifactDest](), fmt.Errorf("%w: ArtifactRoot/TransferRoot is required", protocol.ErrSandboxNotConfigured)
	}
	dest, err := pathalg.ParseLocalRootedDest(artifactFile)
	if err != nil {
		return algebraic.None[ucobs.GUIArtifactDest](), fmt.Errorf("%w: artifact_file is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(ucobs.GUIArtifactDest{RootDir: rootDir, File: dest}), nil
}

func ParseOptionalScrollDir(raw string) (ucobs.ScrollDirection, error) {
	if raw == "" {
		return ucobs.ScrollDirectionInvalid, nil
	}
	dir, err := ucobs.ParseScrollDirection(raw)
	if err != nil {
		return ucobs.ScrollDirectionInvalid, fmt.Errorf("%w: direction is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return dir, nil
}

type TransferDestInput struct {
	Direction      fsm.TransferDirection
	RemotePath     string
	LocalDest      string
	LocalPath      string
	Perm           algebraic.Option[uint32]
	PermOctal      algebraic.Option[string]
	Overwrite      bool
	NoClobber      bool
	PreserveTimes  bool
	ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
	TransferRoot   algebraic.Option[pathalg.LocalDir]
}

func BuildTransferDestAndOpts(in TransferDestInput) (fsm.TransferDest, uctrans.TransferSessionOptions, error) {
	zeroDest := algebraic.Zero[fsm.TransferDest]()
	permOpt, err := wirecodec.ParsePermOrOctal(in.Perm, in.PermOctal)
	if err != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, err
	}
	rp, err := ParseRemotePathParam("remote_path", in.RemotePath)
	if err != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, err
	}
	hasAnchor := in.Direction == fsm.TransferDirectionUpload && in.ExpectedAnchor.IsSome()
	ovPol, effNoClobber, err := ResolveMCPOverwritePolicy(in.Overwrite, in.NoClobber, hasAnchor)
	if err != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, err
	}
	opts := uctrans.TransferSessionOptions{
		OverwritePolicy: ovPol, NoClobber: effNoClobber, PreserveTimes: in.PreserveTimes, ExpectedAnchor: in.ExpectedAnchor, Perm: permOpt,
	}
	if in.Direction == fsm.TransferDirectionUpload {
		dest, dErr := fsm.NewUploadDest(rp)
		return dest, opts, dErr
	}
	localRoot, err := RequireSandboxTransferRoot(in.TransferRoot)
	if err != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, err
	}
	rawLocal, err := ResolveLocalDestParam(in.LocalDest, in.LocalPath)
	if err != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, err
	}
	localDest, lErr := pathalg.ParseLocalRootedDest(rawLocal)
	if lErr != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, fmt.Errorf("%w: local_dest is invalid: %w", protocol.ErrInvalidParams, lErr)
	}
	dest, dErr := fsm.NewDownloadDest(localDest)
	if dErr != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, dErr
	}
	opts.LocalRoot, opts.RemoteSource = algebraic.Some(localRoot), algebraic.Some(rp)
	return dest, opts, nil
}

type TransferRecoveryEntryDTO struct {
	TransferID        security.OperationID     `json:"transfer_id"`
	StateKind         fsm.TransferStateKind    `json:"state_kind,omitzero"`
	Direction         fsm.TransferDirection    `json:"direction,omitzero"`
	Target            string                   `json:"target,omitzero"`
	TotalBytes        algebraic.Option[uint64] `json:"total_bytes,omitzero"`
	Offset            algebraic.Option[uint64] `json:"offset,omitzero"`
	SelectedGen       uint64                   `json:"selected_gen"`
	PrunedGenerations []uint64                 `json:"pruned_generations,omitzero"`
	UncertainCommit   bool                     `json:"uncertain_commit,omitzero"`
	Error             string                   `json:"error,omitzero"`
}

func transferOffsetOf(st fsm.TransferState) uint64 {
	if st == nil || !st.IsValid() {
		return 0
	}
	switch v := st.(type) {
	case *fsm.TransferStreaming:
		return v.Offset()
	case *fsm.TransferVerifying, *fsm.TransferCommitting, *fsm.TransferCommitted:
		return fsm.TransferMetaOf(st).TotalBytes()
	case *fsm.TransferInitialized, *fsm.TransferAborted, *fsm.TransferUncertainCommit:
		return 0
	default:
		return 0
	}
}

func projectTransferRecovery(tid security.OperationID, res uctrans.TransferRecoveryResult, entryErr error) TransferRecoveryEntryDTO {
	item := TransferRecoveryEntryDTO{
		TransferID:        tid,
		SelectedGen:       res.SelectedGen,
		PrunedGenerations: res.PrunedGenerations,
		UncertainCommit:   res.UncertainCommit,
	}
	if res.State != nil && res.State.IsValid() {
		item.StateKind = res.State.Kind()
		meta := fsm.TransferMetaOf(res.State)
		if meta.IsValid() {
			item.Direction = meta.Direction()
			item.Target = meta.Dest().String()
			item.TotalBytes = algebraic.Some(meta.TotalBytes())
			item.Offset = algebraic.Some(transferOffsetOf(res.State))
		}
	}
	if entryErr != nil {
		item.Error = security.SanitizePromptText(entryErr.Error())
	}
	return item
}

func isCleanTerminalTransferEntry(e uctrans.TransferRecoveryEntry) bool {
	return e.Err == nil &&
		!e.Result.UncertainCommit &&
		e.Result.State != nil &&
		e.Result.State.IsValid() &&
		e.Result.State.IsTerminal() &&
		e.Result.State.Kind() != fsm.TransferKindUncertainCommit
}

func EncodeRecoverAllResult(res uctrans.RecoverAllResult, activeOnly bool) (protocol.CallToolResult, error) {
	items := make([]TransferRecoveryEntryDTO, 0, len(res.Entries))
	omitted := 0
	for _, e := range res.Entries {
		if activeOnly && isCleanTerminalTransferEntry(e) {
			omitted++
			continue
		}
		items = append(items, projectTransferRecovery(e.TransferID, e.Result, e.Err))
	}
	var omittedOpt algebraic.Option[int]
	if activeOnly {
		omittedOpt = algebraic.Some(omitted)
	}
	return protocol.NewToolSuccessResult(struct {
		Entries              []TransferRecoveryEntryDTO `json:"entries"`
		OmittedTerminalCount algebraic.Option[int]      `json:"omitted_terminal_count,omitzero"`
	}{
		Entries:              items,
		OmittedTerminalCount: omittedOpt,
	})
}

func TransferRecoveryDTO(res uctrans.TransferRecoveryResult) TransferRecoveryEntryDTO {
	return projectTransferRecovery(res.TransferID, res, nil)
}

func TransferHandleMismatchErr(field string) error {
	return fmt.Errorf("%w: %s is invalid", uctrans.ErrTransferHandleMismatch, field)
}
