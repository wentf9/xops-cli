package automation

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type playbookPrepared struct {
	targets              []TargetNode
	concurrency          int
	vars                 map[string]string
	varsDigest           security.Digest
	paths                autoplan.PlaybookPathInventory
	cliProfile           algebraic.Option[execution.LaunchProfile]
	settingsProfile      algebraic.Option[execution.LaunchProfile]
	globalProfile        algebraic.Option[execution.LaunchProfile]
	cliPrivilege         algebraic.Option[inventory.PrivilegePolicy]
	settingsPrivilege    algebraic.Option[inventory.PrivilegePolicy]
	privilegeTargetUser  algebraic.Option[option.Username]
	privilegePasswordRef algebraic.Option[secret.Ref]
	privilegePromptMode  ports.PrivilegePromptMode
	hasPrivilege         bool
	scriptSources        map[string][]byte
	commandTexts         []string
	scopedSourceRoot     algebraic.Option[pathalg.LocalDir]
	timeout              algebraic.Option[algebraic.Duration]
}

// RunPlaybook 执行声明式 Playbook vNext 不可变 AST（P3-T4 / M1-T4）：
//   - 全程遵守 gate.WithAuthorized[security.CapExecute] 外包 pool.WithLease；
//   - 合并 Playbook settings（concurrency/timeout/execution/privilege）与请求级 CLI 覆写；
//   - 提取 StepShell/StepScript/StepEnsure 命令与脚本文本经 GateRequestSpec.CommandTexts 执行黑名单拦截（0 审计泄漏）；
//   - 两步审批绑定 100% 由显式 Playbook 规范摘要、排序目标集合、合并变量摘要与远端路径集合确定（零门控前抽熵漂移）；
//   - 非 DirectOperator 配置档下对全部 copy/template 远端写目标（含 ensure.action 内嵌写步骤）执行 Round-2 软链规范化探测；
//   - 按双模态本地 FS 隔离原则加载 script/copy/template 源内容（MCP 缺席 OperatorReadFS 即 Fail-Closed）；
//   - 穷尽执行 5 类封闭 StepAction、支持 StepShell/StepScript 提权与普通步骤确定性安全重试、驱动 EnsureFSM 并经 FoldPlaybookReport 折叠报表。
func (s *Service) RunPlaybook(ctx context.Context, req PlaybookRequest) (PlaybookRunResult, error) {
	defer autoplan.CloseAllStreams(req.OperationStream, req.NodeStreams)
	prep, err := s.validateAndPreparePlaybook(ctx, req)
	if err != nil {
		return PlaybookRunResult{}, err
	}
	gateReq, err := s.buildPlaybookGateRequest(req, prep)
	if err != nil {
		return PlaybookRunResult{}, err
	}
	return s.executeAuthorizedPlaybook(ctx, req, prep, gateReq)
}

func (s *Service) validateAndPreparePlaybook(ctx context.Context, req PlaybookRequest) (playbookPrepared, error) {
	if err := s.checkReady(ctx); err != nil {
		return playbookPrepared{}, err
	}
	if !req.Playbook.IsValid() {
		return playbookPrepared{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Playbook"))
	}
	if err := validatePlaybookOptionals(req); err != nil {
		return playbookPrepared{}, err
	}
	settingsOpt := req.Playbook.Settings()
	concurrency, err := s.resolveConcurrency(autoplan.ResolvePlaybookConcurrency(req.Concurrency, settingsOpt, s.defaultConcurrency))
	if err != nil {
		return playbookPrepared{}, err
	}
	if err := s.sourceLoader().ValidatePlaybookLocalSourceAccess(req.Playbook, req.ScopedSourceRoot); err != nil {
		return playbookPrepared{}, err
	}
	targets, err := s.resolvePlaybookTargets(ctx, req)
	if err != nil {
		return playbookPrepared{}, err
	}
	return s.buildPlaybookPrepared(ctx, req, settingsOpt, targets, concurrency)
}

func (s *Service) buildPlaybookPrepared(
	ctx context.Context,
	req PlaybookRequest,
	settingsOpt algebraic.Option[playbook.PlaybookSettings],
	targets []TargetNode,
	concurrency int,
) (playbookPrepared, error) {
	var settingsExec algebraic.Option[execution.LaunchProfile]
	var settingsPriv algebraic.Option[inventory.PrivilegePolicy]
	if st, ok := settingsOpt.Get(); ok {
		settingsExec, settingsPriv = st.Execution(), st.Privilege()
	}
	metas := toTargetMetas(targets)
	hasPriv := autoplan.PlaybookUsesPrivilege(req.Playbook, metas, req.Privilege, settingsPriv)
	if err := s.validatePlaybookPrivilegePorts(req, metas, settingsPriv, hasPriv); err != nil {
		return playbookPrepared{}, err
	}
	scriptSources, err := s.sourceLoader().PreloadPlaybookScriptSources(ctx, req.Playbook, metas, req.ScopedSourceRoot)
	if err != nil {
		return playbookPrepared{}, err
	}
	cmdTexts, err := autoplan.CollectPlaybookCommandTexts(req.Playbook, metas, scriptSources)
	if err != nil {
		return playbookPrepared{}, err
	}
	vars := autoplan.MergeStringMaps(req.Playbook.Vars(), req.ExtraVars)
	paths, err := autoplan.CollectPlaybookRemotePaths(req.Playbook, metas)
	if err != nil {
		return playbookPrepared{}, err
	}
	return playbookPrepared{
		targets:              targets,
		concurrency:          concurrency,
		vars:                 vars,
		varsDigest:           autoplan.DigestStringMap(autoplan.VarsDigestDomainTag, vars),
		paths:                paths,
		cliProfile:           req.DefaultProfile,
		settingsProfile:      settingsExec,
		globalProfile:        s.defaultExecution,
		cliPrivilege:         req.Privilege,
		settingsPrivilege:    settingsPriv,
		privilegeTargetUser:  req.PrivilegeTargetUser,
		privilegePasswordRef: req.PrivilegePasswordRef,
		privilegePromptMode:  req.PrivilegePromptMode,
		hasPrivilege:         hasPriv,
		scriptSources:        scriptSources,
		commandTexts:         cmdTexts,
		scopedSourceRoot:     req.ScopedSourceRoot,
		timeout:              autoplan.ResolvePlaybookTimeout(req.Timeout, settingsOpt),
	}, nil
}

func validatePlaybookOptionals(req PlaybookRequest) error {
	return autoplan.ValidatePlaybookOptionals(autoplan.PlaybookOptionals{
		DefaultProfile: req.DefaultProfile, Timeout: req.Timeout, Risk: req.Risk, ScopedSourceRoot: req.ScopedSourceRoot,
		Privilege: req.Privilege, PasswordRef: req.PrivilegePasswordRef, TargetUser: req.PrivilegeTargetUser,
		PromptMode: req.PrivilegePromptMode,
	})
}

func (s *Service) buildPlaybookGateRequest(req PlaybookRequest, prep playbookPrepared) (gate.GateRequest[security.CapExecute], error) {
	binding, err := buildPlaybookBinding(req.Playbook, prep, prep.paths.LexicalPaths)
	if err != nil {
		return autoplan.ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	var canonFn gate.CanonicalizeFunc
	if s.enforceStrictPaths() && prep.paths.HasProbePath {
		canonFn = s.makePlaybookCanonicalizer(req.Playbook, prep)
	}
	// 单调风险下界：Playbook 执行固有风险至少为 RiskModerate（含提权时抬升至 RiskDangerous），禁止调用方借 RiskSafe 降级绕过审批。
	effRisk := security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe))
	if prep.hasPrivilege {
		effRisk = security.RiskDangerous.Join(effRisk)
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:         binding,
		Risk:            effRisk,
		ScopeSummary:    fmt.Sprintf("playbook %s (%d steps, %d nodes)", req.Playbook.ID(), req.Playbook.Steps().Len(), len(prep.targets)),
		Paths:           prep.paths.LexicalPaths,
		CommandTexts:    prep.commandTexts,
		Canonicalize:    canonFn,
		Approval:        req.Approval,
		OperationStream: req.OperationStream,
	})
}

// buildPlaybookBinding 将已准备快照投影为显式绑定入参，经 autoplan.BuildPlaybookBinding 编译两步审批操作绑定。
func buildPlaybookBinding(pb playbook.Playbook, prep playbookPrepared, paths []string) (security.OperationBinding, error) {
	return autoplan.BuildPlaybookBinding(autoplan.PlaybookBindingInput{
		Playbook: pb, Targets: toTargetMetas(prep.targets), VarsDigest: prep.varsDigest,
		HasFileWrite: prep.paths.HasFileWrite, HasPrivilege: prep.hasPrivilege, Concurrency: prep.concurrency,
		CLIProfile: prep.cliProfile, SettingsProfile: prep.settingsProfile, GlobalProfile: prep.globalProfile,
		CLIPrivilege: prep.cliPrivilege, SettingsPrivilege: prep.settingsPrivilege, TargetUser: prep.privilegeTargetUser,
		PasswordRef: prep.privilegePasswordRef, PromptMode: prep.privilegePromptMode,
		ScopedSourceRoot: prep.scopedSourceRoot, Timeout: prep.timeout,
	}, paths)
}

// makePlaybookCanonicalizer 为非 DirectOperator 下按节点标签实际命中的 copy/template 写目标与 WorkDir 执行 Round-2 软链规范化探测，
// 仅探测各节点实际匹配的远端路径并取单调并集，避免跨标签误探同时杜绝受保护路径软链绕过。
func (s *Service) makePlaybookCanonicalizer(pb playbook.Playbook, prep playbookPrepared) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
		pathSet := make(map[string]struct{}, len(prep.paths.LexicalPaths))
		for _, p := range prep.paths.LexicalPaths {
			pathSet[p] = struct{}{}
		}
		for _, target := range prep.targets {
			if err := s.canonicalizeNodeRemotePaths(ctx, target.plan, prep.paths.NodePaths[target.nodeID], pathSet); err != nil {
				return gate.CanonicalizeResult{}, err
			}
		}
		allPaths := slices.Sorted(maps.Keys(pathSet))
		canBind, err := buildPlaybookBinding(pb, prep, allPaths)
		if err != nil {
			return gate.CanonicalizeResult{}, err
		}
		return gate.CanonicalizeResult{Binding: canBind, Paths: allPaths}, nil
	}
}

func (s *Service) executeAuthorizedPlaybook(
	ctx context.Context,
	req PlaybookRequest,
	prep playbookPrepared,
	gateReq gate.GateRequest[security.CapExecute],
) (PlaybookRunResult, error) {
	var result PlaybookRunResult
	var emitter *autoplan.StreamEmitter
	var firstUnknown execution.ExecutionOutcome
	var gateErr error
	startedAt, entered, panicked := s.clock.Now().UTC().Round(0), false, true
	defer func() {
		if entered {
			out, ok, code, msg := autoplan.PlaybookCompletedFields(result.IsValid(), result.report.Status(), firstUnknown, gateErr, panicked)
			emitter.EmitCompleted(ctx, startedAt, out, ok, code, msg)
		}
	}()
	gateErr = gate.WithAuthorized[security.CapExecute](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapExecute]) error {
		entered, startedAt = true, s.clock.Now().UTC().Round(0)
		emitter = autoplan.NewStreamEmitter(req.OperationStream, s.clock, auth.TraceID(), auth.OperationID(), algebraic.None[inventory.NodeID](), security.CapabilityExecute)
		emitter.EmitStarted(authCtx, "playbook", algebraic.None[plan.PlanDigest](), gateReq.ScopeSummary())

		runCtx, cancelTimeout := autoplan.ApplyOptionalTimeout(authCtx, prep.timeout)
		defer cancelTimeout()

		// 授权通过后再加载剩余 copy/template 本地源文件并复用已冻结的脚本快照（杜绝脚本 TOCTOU）。
		sources, err := s.sourceLoader().PreloadPlaybookSources(runCtx, req.Playbook, toTargetMetas(prep.targets), req.ScopedSourceRoot, prep.scriptSources)
		if err != nil {
			return err
		}
		rc := &playbookRunContext{
			svc: s, req: req, prep: prep, sources: sources,
			authBinding: auth.Binding(), traceID: auth.TraceID(), opID: auth.OperationID(),
			batchEmitter: emitter, probedPriv: make(map[inventory.NodeID]probedNodePrivilege),
			promptMu: conc.NewCtxMutex(), valid: true,
		}
		records, aborted, runErr := rc.runAllNodes(runCtx)
		rep, foldErr := playbook.FoldPlaybookReport(req.Playbook, records)
		if foldErr != nil {
			return autoplan.FirstErr(runErr, foldErr)
		}
		result = PlaybookRunResult{
			report: rep, aborted: aborted, hasUnknownOutcome: rep.HasUnknownOutcome(),
			duration: algebraic.FromStdDuration(max(s.clock.Since(startedAt), 0)), valid: true,
		}
		firstUnknown = autoplan.FindFirstUnknownPlaybookOutcome(records)
		if firstUnknown != nil {
			_ = auth.ReportOutcome(firstUnknown)
		}
		return autoplan.ClassifyPlaybookRunError(result.report.Status(), result.aborted, firstUnknown, runErr, s.gate.IsHalted())
	})
	panicked = false
	return result, gateErr
}
