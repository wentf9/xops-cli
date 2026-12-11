package automation

import (
	"cmp"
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
	targets                                                  []TargetNode
	concurrency                                              int
	vars                                                     map[string]string
	varsDigest                                               security.Digest
	paths                                                    autoplan.PlaybookPathInventory
	cliProfile                                               algebraic.Option[execution.LaunchProfile]
	settingsProfile                                          algebraic.Option[execution.LaunchProfile]
	globalProfile                                            algebraic.Option[execution.LaunchProfile]
	cliPrivilege                                             algebraic.Option[inventory.PrivilegePolicy]
	settingsPrivilege                                        algebraic.Option[inventory.PrivilegePolicy]
	privilegeTargetUser                                      algebraic.Option[option.Username]
	privilegePasswordRef                                     algebraic.Option[secret.Ref]
	privilegePromptMode                                      ports.PrivilegePromptMode
	hasPrivilege, hasOperatorReadFS, forcePrivNonInteractive bool
	scriptSources                                            map[string][]byte
	commandTexts                                             []string
	scopedSourceRoot                                         algebraic.Option[pathalg.LocalDir]
	timeout                                                  algebraic.Option[algebraic.Duration]
}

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
	targets, cliPriv, forceNI := normalizePlaybookTargetPrivileges(targets, req)
	metas := toTargetMetas(targets)
	hasPriv := autoplan.PlaybookUsesPrivilege(req.Playbook, metas, cliPriv, settingsPriv)
	if !hasPriv && (req.PrivilegeTargetUser.IsSome() || req.PrivilegePasswordRef.IsSome() || req.PrivilegePromptMode == ports.PrivilegePromptForce) {
		return playbookPrepared{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Privilege"))
	}
	if err := s.validatePlaybookPrivilegePorts(req, metas, cliPriv, settingsPriv, hasPriv, forceNI); err != nil {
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
		targets:                 targets,
		concurrency:             concurrency,
		vars:                    vars,
		varsDigest:              autoplan.DigestStringMap(autoplan.VarsDigestDomainTag, vars),
		paths:                   paths,
		cliProfile:              req.DefaultProfile,
		settingsProfile:         settingsExec,
		globalProfile:           s.defaultExecution,
		cliPrivilege:            cliPriv,
		settingsPrivilege:       settingsPriv,
		privilegeTargetUser:     req.PrivilegeTargetUser,
		privilegePasswordRef:    req.PrivilegePasswordRef,
		privilegePromptMode:     req.PrivilegePromptMode,
		hasPrivilege:            hasPriv,
		hasOperatorReadFS:       s.operatorReadFS != nil,
		forcePrivNonInteractive: forceNI,
		scriptSources:           scriptSources,
		commandTexts:            cmdTexts,
		scopedSourceRoot:        req.ScopedSourceRoot,
		timeout:                 autoplan.ResolvePlaybookTimeout(req.Timeout, settingsOpt),
	}, nil
}

func normalizePlaybookTargetPrivileges(targets []TargetNode, req PlaybookRequest) ([]TargetNode, algebraic.Option[inventory.PrivilegePolicy], bool) {
	normalized := slices.Clone(targets)
	if !req.UseNodePrivilegeFallback || req.DisableNodePrivilegeFallback {
		for i := range normalized {
			normalized[i].privilege = algebraic.None[inventory.PrivilegePolicy]()
		}
		if req.UseNodePrivilegeFallback {
			return normalized, algebraic.None[inventory.PrivilegePolicy](), false
		}
		return normalized, req.Privilege, false
	}
	for i := range normalized {
		normalized[i].privilege = inventory.ResolveNodeOrAutoPrivilegePolicy(req.Privilege, true, normalized[i].privilege)
	}
	cp, ok := req.Privilege.Get()
	return normalized, algebraic.None[inventory.PrivilegePolicy](), ok && cp.IsValid() && cp.NonInteractive()
}

func validatePlaybookOptionals(req PlaybookRequest) error {
	return autoplan.ValidatePlaybookOptionals(autoplan.PlaybookOptionals{
		DefaultProfile: req.DefaultProfile, Timeout: req.Timeout, Risk: req.Risk, ScopedSourceRoot: req.ScopedSourceRoot,
		Privilege: req.Privilege, UseNodePrivilegeFallback: req.UseNodePrivilegeFallback,
		PasswordRef: req.PrivilegePasswordRef, TargetUser: req.PrivilegeTargetUser,
		PromptMode: req.PrivilegePromptMode,
	})
}

func (s *Service) buildPlaybookGateRequest(req PlaybookRequest, prep playbookPrepared) (gate.GateRequest[security.CapExecute], error) {
	binding, err := buildPlaybookBinding(req.Playbook, prep, prep.paths.LexicalPaths)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), err
	}
	var canonFn gate.CanonicalizeFunc
	if s.enforceStrictPaths() && prep.paths.HasProbePath {
		canonFn = s.makePlaybookCanonicalizer(req.Playbook, prep, req.Approver)
	}
	effRisk := security.EnforceMinRisk(security.RiskModerate, req.Risk)
	if prep.hasPrivilege {
		effRisk = security.RiskDangerous.Join(effRisk)
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:         binding,
		Risk:            effRisk,
		ScopeSummary:    fmt.Sprintf("playbook %s (%d steps, %d nodes)", req.Playbook.ID(), req.Playbook.Steps().Len(), len(prep.targets)),
		AuditCommand:    autoplan.FormatPlaybookAuditCommand(req.Playbook, toTargetMetas(prep.targets), prep.scriptSources),
		Paths:           prep.paths.LexicalPaths,
		CommandTexts:    prep.commandTexts,
		Canonicalize:    canonFn,
		Approver:        req.Approver,
		OperationStream: req.OperationStream,
	})
}

func buildPlaybookBinding(pb playbook.Playbook, prep playbookPrepared, paths []string) (security.OperationBinding, error) {
	return autoplan.BuildPlaybookBinding(autoplan.PlaybookBindingInput{
		Playbook: pb, Targets: toTargetMetas(prep.targets), VarsDigest: prep.varsDigest,
		HasFileWrite: prep.paths.HasFileWrite, HasPrivilege: prep.hasPrivilege, HasOperatorReadFS: prep.hasOperatorReadFS, Concurrency: prep.concurrency,
		CLIProfile: prep.cliProfile, SettingsProfile: prep.settingsProfile, GlobalProfile: prep.globalProfile,
		CLIPrivilege: prep.cliPrivilege, SettingsPrivilege: prep.settingsPrivilege,
		ForcePrivilegeNonInteractive: prep.forcePrivNonInteractive, TargetUser: prep.privilegeTargetUser,
		PasswordRef: prep.privilegePasswordRef, PromptMode: prep.privilegePromptMode,
		ScopedSourceRoot: prep.scopedSourceRoot, Timeout: prep.timeout,
	}, paths)
}

func (s *Service) makePlaybookCanonicalizer(pb playbook.Playbook, prep playbookPrepared, approver ports.ApprovalPort) gate.CanonicalizeFunc {
	return func(ctx context.Context) (gate.CanonicalizeResult, error) {
		if err := s.preUnlockTargetStores(ctx, prep.targets, prep.privilegePasswordRef, approver); err != nil {
			return gate.CanonicalizeResult{}, err
		}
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
		if uErr := s.preUnlockTargetStores(authCtx, prep.targets, prep.privilegePasswordRef, req.Approver); uErr != nil {
			return uErr
		}

		runCtx, cancelTimeout := autoplan.ApplyOptionalTimeout(authCtx, prep.timeout)
		defer cancelTimeout()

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
			return cmp.Or(runErr, foldErr)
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
