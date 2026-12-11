package observability

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability/internal/obsprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

func ValidateX11Display(raw string) error { return obsprobe.ValidateX11Display(raw) }

func ValidateWaylandDisplay(raw string) error { return obsprobe.ValidateWaylandDisplay(raw) }

func ValidateGUIKeySpec(raw string) error { return obsprobe.ValidateGUIKeySpec(raw) }

func ValidateGUIAction(spec GUIActionSpec) error { return obsprobe.ValidateGUIAction(spec) }

func BuildGUIScript(spec GUIActionSpec) (string, error) { return obsprobe.BuildGUIScript(spec) }

func ExtractAndProcessScreenshot(rawStdout []byte) (ProcessedScreenshot, error) {
	return obsprobe.ExtractAndProcessScreenshot(rawStdout)
}

func ProcessScreenshotBytes(raw []byte) (ProcessedScreenshot, error) {
	return obsprobe.ProcessScreenshotBytes(raw)
}

func (s *Service) ExecuteGUI(ctx context.Context, req GUIExecRequest) (GUIExecResult, error) {
	defer closeStream(req.OperationStream)
	prep, err := s.validateGUIExecRequest(ctx, req)
	if err != nil {
		return GUIExecResult{}, err
	}
	nodeID := resolveNodeID(prep.hop, req.NodeID)
	gateReq, err := buildGUIGateRequest(req, nodeID, prep.script)
	if err != nil {
		return GUIExecResult{}, err
	}
	startedAt := s.clock.Now().UTC().Round(0)
	hasShot := req.Spec.Action == GUIActionScreenshot || req.Spec.IncludeShot
	var stdoutClean string
	var stderrRaw []byte
	var shotOpt algebraic.Option[ProcessedScreenshot]
	var savedArt algebraic.Option[pathalg.LocalRootedDest]

	out, gateErr := runAuthorized[security.CapExecute](ctx, s, req.Plan.PlanDigest(), nodeID, "gui_"+req.Spec.Action.String(), gateReq, req.OperationStream,
		func(authCtx context.Context, _ security.OperationBinding, emitter *obsEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := applyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			var outEmitter *obsEmitter
			if !hasShot {
				outEmitter = emitter
			}
			outTee := &boundedOutputTee{ctx: runCtx, emitter: outEmitter, kind: events.OutputStreamStdout, limit: maxGUIScriptCaptureBytes}
			errTee := &boundedOutputTee{ctx: runCtx, emitter: emitter, kind: events.OutputStreamStderr, limit: defaultLogMaxBytes}
			buildCmd := func(prof execution.LaunchProfile) (execution.CommandPlan, error) {
				return execution.NewCommandPlan(execution.CommandPlanSpec{
					Kind: execution.PlanKindCommand, Profile: prof, Command: prep.script,
					MaxOutputBytes: algebraic.Some(min(uint64(maxGUIScriptCaptureBytes), execution.MaxAllowedOutputBytes)),
				})
			}
			execOut, execErr := s.execPOSIXInLease(runCtx, req.Plan, prep.hop, prep.prof, prep.hasProf, nil, buildCmd, outTee, errTee)
			stdoutRaw, _ := outTee.snapshot()
			stderrRaw, _ = errTee.snapshot()
			stdoutStr := string(stdoutRaw)
			if hasShot {
				stdoutClean = obsprobe.StripMarkedPayload(stdoutStr)
			} else {
				stdoutClean = stdoutStr
			}
			if execErr != nil || !isOutcomeSucceeded(execOut) {
				return execOut, execErr
			}
			shotOpt, savedArt, execErr = s.maybeProcessGUIShot(req, stdoutRaw)
			return execOut, execErr
		})
	if gateErr != nil && (out == nil || !out.IsValid()) {
		return GUIExecResult{}, gateErr
	}
	return GUIExecResult{
		action: req.Spec.Action, outcome: out, screenshot: shotOpt, artifact: savedArt,
		stdout: stdoutClean, stderr: string(stderrRaw), duration: s.elapsed(startedAt), valid: out != nil && out.IsValid(),
	}, gateErr
}

func (s *Service) maybeProcessGUIShot(req GUIExecRequest, stdoutRaw []byte) (algebraic.Option[ProcessedScreenshot], algebraic.Option[pathalg.LocalRootedDest], error) {
	noneShot, noneArt := algebraic.None[ProcessedScreenshot](), algebraic.None[pathalg.LocalRootedDest]()
	if req.Spec.Action != GUIActionScreenshot && !req.Spec.IncludeShot {
		return noneShot, noneArt, nil
	}
	shot, err := ExtractAndProcessScreenshot(stdoutRaw)
	if err != nil {
		return noneShot, noneArt, err
	}
	if art, hasArt := req.Artifact.Get(); hasArt {
		if wErr := s.saveGUIArtifact(art, shot.Data); wErr != nil {
			return algebraic.Some(shot), noneArt, wErr
		}
		return algebraic.Some(shot), algebraic.Some(art.File), nil
	}
	return algebraic.Some(shot), noneArt, nil
}

type guiExecPrepared struct {
	posixCallBase
	script string
}

func (s *Service) validateGUIExecRequest(ctx context.Context, req GUIExecRequest) (guiExecPrepared, error) {
	base, err := s.validatePOSIXCall(ctx, req.Plan, req.Risk, req.Profile, req.Timeout)
	if err != nil {
		return guiExecPrepared{}, err
	}
	if art, hasArt := req.Artifact.Get(); hasArt {
		if !art.RootDir.IsValid() || !art.File.IsValid() {
			return guiExecPrepared{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Artifact"))
		}
		if s.scopedFS == nil {
			return guiExecPrepared{}, ErrScopedFSUnavailable
		}
	}
	script, err := BuildGUIScript(req.Spec)
	if err != nil {
		return guiExecPrepared{}, err
	}
	return guiExecPrepared{posixCallBase: base, script: script}, nil
}

func defaultGUIRisk(spec GUIActionSpec) security.RiskLevel {
	switch spec.Action {
	case GUIActionScreenshot, GUIActionMove:
		return security.RiskSafe
	case GUIActionType, GUIActionKey:
		return security.RiskDangerous
	default:
		return security.RiskModerate
	}
}
func buildGUIGateRequest(req GUIExecRequest, nodeID, script string) (gate.GateRequest[security.CapExecute], error) {
	cmdDigest := security.DigestFromSHA256(sha256.Sum256([]byte("xops.observability.gui_script.v1\x00" + script)))
	return newObsGateReq[security.CapExecute](req.Plan, nodeID, security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: toolObservability, Action: "gui_" + req.Spec.Action.String(),
		CommandDigest: algebraic.Some(cmdDigest), Parameters: buildGUIBindingParams(req),
	}, defaultGUIRisk(req.Spec).Join(req.Risk.OrElse(security.RiskSafe)), buildGUIScopeSummary(req, nodeID), "", nil, cmdtexts.FromRawScript(script), nil, req.Approver, req.OperationStream)
}
func buildGUIBindingParams(req GUIExecRequest) map[string]string {
	params := map[string]string{
		"action":       req.Spec.Action.String(),
		"display":      cmp.Or(req.Spec.Display, ":0"),
		"include_shot": strconv.FormatBool(req.Spec.IncludeShot),
	}
	if req.Spec.WaylandDisplay != "" {
		params["wayland_display"] = req.Spec.WaylandDisplay
	}
	if art, ok := req.Artifact.Get(); ok {
		params["artifact_root"], params["artifact_file"] = art.RootDir.String(), art.File.String()
	}
	switch req.Spec.Action {
	case GUIActionClick, GUIActionDoubleClick, GUIActionRightClick, GUIActionMove:
		params["x"], params["y"] = strconv.Itoa(req.Spec.X), strconv.Itoa(req.Spec.Y)
	case GUIActionDrag:
		params["start_x"], params["start_y"], params["end_x"], params["end_y"] = strconv.Itoa(req.Spec.StartX),
			strconv.Itoa(req.Spec.StartY),
			strconv.Itoa(req.Spec.EndX),
			strconv.Itoa(req.Spec.EndY)
	case GUIActionScroll:
		params["x"], params["y"], params["direction"], params["clicks"] = strconv.Itoa(req.Spec.X), strconv.Itoa(req.Spec.Y), req.Spec.Direction.String(), strconv.Itoa(cmp.Or(req.Spec.Clicks, 3))
	case GUIActionType:
		params["text"] = req.Spec.Text
	case GUIActionKey:
		params["key"] = req.Spec.Key
	}
	return params
}
func buildGUIScopeSummary(req GUIExecRequest, nodeID string) string {
	summary := fmt.Sprintf("gui %s on %s", req.Spec.Action, nodeID)
	switch req.Spec.Action {
	case GUIActionType:
		summary = fmt.Sprintf("gui type %q on %s", security.SanitizePromptText(req.Spec.Text), nodeID)
	case GUIActionKey:
		summary = fmt.Sprintf("gui key %s on %s", req.Spec.Key, nodeID)
	}
	if art, ok := req.Artifact.Get(); ok {
		summary += " -> " + art.File.String()
	}
	return summary
}
func (s *Service) saveGUIArtifact(art GUIArtifactDest, data []byte) error {
	if err := s.scopedFS.EnsureRoot(art.RootDir, 0o700); err != nil {
		return err
	}
	return s.scopedFS.WithRoot(art.RootDir, func(root ports.RootHandle) error {
		return root.AtomicReplace(art.File, 0o600, func(w io.Writer) error { _, err := w.Write(data); return err })
	})
}
func isOutcomeSucceeded(out execution.ExecutionOutcome) bool {
	c, ok := out.(*execution.OutcomeCompleted)
	return ok && c.Succeeded()
}
