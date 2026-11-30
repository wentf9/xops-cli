package observability

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability/internal/obsprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

// ValidateX11Display 严格校验 X11 DISPLAY 格式（仅允许 ":N" 或 ":N.S"），阻断环境变量与命令注入。
func ValidateX11Display(raw string) error { return obsprobe.ValidateX11Display(raw) }

// ValidateWaylandDisplay 严格校验 WAYLAND_DISPLAY 格式（仅允许 "wayland-N"）。
func ValidateWaylandDisplay(raw string) error { return obsprobe.ValidateWaylandDisplay(raw) }

// ValidateGUIKeySpec 严格校验按键或组合和弦名称（如 "Return"、"ctrl+c"），拒绝前导 "-"、空白与 Shell 元字符。
func ValidateGUIKeySpec(raw string) error { return obsprobe.ValidateGUIKeySpec(raw) }

// ValidateGUIAction 对 GUIActionSpec 执行全量失败关闭校验（归一化坐标 [0,1000]、Display、键位、滚轮与文本边界）。
func ValidateGUIAction(spec GUIActionSpec) error { return obsprobe.ValidateGUIAction(spec) }

// BuildGUIScript 为校验通过的 GUIActionSpec 生成硬化 POSIX Bourne 脚本：
// mktemp -d 0700 + trap、分辨率感知归一化坐标换算 [0,1000]->像素、Wayland(ydotool)/X11(xdotool) 双分支与全量 QuotePOSIX。
func BuildGUIScript(spec GUIActionSpec) (string, error) { return obsprobe.BuildGUIScript(spec) }

// ExtractAndProcessScreenshot 从远端 GUI 捕获输出中提取显式标记包裹的 Base64 图像载荷，
// 在解码像素前严格实施魔数分派（PNG/JPEG/WebP 零空导入）与解压炸弹尺寸守卫，并按最长边 1280px 等比双线性压缩为 JPEG。
func ExtractAndProcessScreenshot(rawStdout []byte) (ProcessedScreenshot, error) {
	return obsprobe.ExtractAndProcessScreenshot(rawStdout)
}

// ProcessScreenshotBytes 对原始图像字节执行纯 Go 零 CGO 魔数校验、防解压炸弹校验与最长边 1280px 等比 JPEG 压缩；
// 合法 WebP 在完整校验 RIFF/VP8/VP8L/VP8X 尺寸头后有界透传，不支持或受损图像严格失败关闭返回 ErrScreenshotInvalid。
func ProcessScreenshotBytes(raw []byte) (ProcessedScreenshot, error) {
	return obsprobe.ProcessScreenshotBytes(raw)
}

// ExecuteGUI 执行经强 POSIX 校验与能力门控（CapExecute）的远端 GUI 动作，
// 支持纯 Go 截图压缩与可选 ScopedRootFS 产物落盘（物理 0 OperatorReadFS 依赖，供 MCP gui 安全复用）。
func (s *Service) ExecuteGUI(ctx context.Context, req GUIExecRequest) (GUIExecResult, error) {
	defer closeStream(req.OperationStream)
	prep, err := s.validateGUIExecRequest(ctx, req)
	if err != nil {
		return GUIExecResult{}, err
	}
	nodeID := resolveNodeID(prep.hop, req.NodeID)
	gateReq, err := buildGUIGateRequest(req, prep.hop, nodeID, prep.script)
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
			// 含截图采集时静默 stdout 分片发射，避免数十 MB 原始 Base64 灌爆 OperationStream 通道。
			outTee := &boundedOutputTee{ctx: runCtx, emitter: pickIf[*obsEmitter](hasShot, nil, emitter), kind: events.OutputStreamStdout, limit: maxGUIScriptCaptureBytes}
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
			stdoutClean = pickIf(hasShot, obsprobe.StripMarkedPayload(string(stdoutRaw)), string(stdoutRaw))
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
func buildGUIGateRequest(req GUIExecRequest, hop plan.HopSpec, nodeID, script string) (gate.GateRequest[security.CapExecute], error) {
	cmdDigest := security.DigestFromSHA256(sha256.Sum256([]byte("xops.observability.gui_script.v1\x00" + script)))
	return newObsGateReq[security.CapExecute](security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: toolObservability, Action: "gui_" + req.Spec.Action.String(),
		NodeID: nodeID, Endpoint: algebraic.Some(hop.Endpoint()), CommandDigest: algebraic.Some(cmdDigest),
		PlanDigest: algebraic.Some(req.Plan.PlanDigest().SecurityDigest()), Parameters: buildGUIBindingParams(req),
	}, req.Risk.OrElse(defaultGUIRisk(req.Spec)), buildGUIScopeSummary(req, nodeID), nil, cmdtexts.FromRawScript(script), nil, req.Approval, req.OperationStream)
}
func buildGUIBindingParams(req GUIExecRequest) map[string]string {
	params := map[string]string{"action": req.Spec.Action.String(), "display": pickIf(req.Spec.Display != "", req.Spec.Display, ":0"), "include_shot": strconv.FormatBool(req.Spec.IncludeShot)}
	if req.Spec.WaylandDisplay != "" {
		params["wayland_display"] = req.Spec.WaylandDisplay
	}
	if art, ok := req.Artifact.Get(); ok {
		params["artifact_root"], params["artifact_file"] = art.RootDir.String(), art.File.String()
	}
	// 全部动作坐标、按键、文本与落盘目标均纳入操作绑定，彻底杜绝两步审批参数篡改。
	switch req.Spec.Action {
	case GUIActionClick, GUIActionDoubleClick, GUIActionRightClick, GUIActionMove:
		params["x"], params["y"] = strconv.Itoa(req.Spec.X), strconv.Itoa(req.Spec.Y)
	case GUIActionDrag:
		params["start_x"], params["start_y"], params["end_x"], params["end_y"] = strconv.Itoa(req.Spec.StartX), strconv.Itoa(req.Spec.StartY), strconv.Itoa(req.Spec.EndX), strconv.Itoa(req.Spec.EndY)
	case GUIActionScroll:
		params["x"], params["y"], params["direction"], params["clicks"] = strconv.Itoa(req.Spec.X), strconv.Itoa(req.Spec.Y), req.Spec.Direction.String(), strconv.Itoa(pickIf(req.Spec.Clicks == 0, 3, req.Spec.Clicks))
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
