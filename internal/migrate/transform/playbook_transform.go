package transform

import (
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

// TransformPlaybook 执行旧版 Playbook 到 XOps v2（version: 2）判别式 Playbook AST 的纯函数转换与静态防损扫描：
//   - 补齐 version: 2、确定性 PlaybookID 与唯一 StepID；
//   - 映射 on_error（stop -> fail_fast、continue -> continue、abort_all -> abort）、step.ignore_error -> step on_error: continue、
//     settings.{concurrency, timeout, execution, sudo -> privilege} 与步骤 retries/retry_delay/privilege；
//   - 基于 opts.HostToNodeIDs 展开 targets.hosts 为 targets.nodes（缺失配置或未匹配时发射 Blocking）；
//   - 静态扫描全部非 StepTemplate 源内容字段中的 "{{"（默认 Blocking，ExpandPlaybookVars 仅展开纯静态 {{ .VarName }}）；
//   - 拦截 copy/template 上显式或继承自 settings.sudo 的 sudo: true（恒发射 Blocking，绝不静默丢弃）。
func TransformPlaybook(
	legacy legacyschema.LegacyPlaybook,
	opts PlaybookTransformOptions,
) (PlaybookMigrationPlan, error) {
	rep := &reportBuilder{}
	var remaps []IDRemapRecord
	recordUnknownFields(legacy.UnknownFields, rep)

	pbID, pbName, err := xformutil.DerivePlaybookIdentity(legacy.Name, opts.SourceName)
	if err != nil {
		return PlaybookMigrationPlan{}, domi18n.WrapSentinel(ErrTransformFailed, err)
	}
	onErr := mapPlaybookOnError(legacy.Settings.OnError, rep)
	targetOpt := buildPlaybookTargets(legacy.Targets, opts, &remaps, rep)
	settingsOpt := buildPlaybookSettings(legacy.Settings, rep)
	steps := buildPlaybookSteps(legacy, opts, rep)
	vars := sanitizePlaybookVars(legacy.Vars, rep)

	plan := PlaybookMigrationPlan{Remaps: remaps, Report: rep.build()}
	if plan.Report.HasBlocking() {
		return plan, nil
	}
	target, okT := targetOpt.Get()
	if !okT || len(steps) == 0 {
		return plan, nil
	}
	neSteps, neErr := algebraic.NonEmptyFromSlice(steps)
	if neErr != nil {
		return PlaybookMigrationPlan{}, domi18n.WrapSentinel(ErrTransformFailed, neErr)
	}
	pb, pbErr := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version:     playbook.VersionV2,
		ID:          pbID,
		Name:        pbName,
		Description: legacy.Description,
		OnError:     onErr,
		Target:      target,
		Settings:    settingsOpt,
		Vars:        vars,
		Steps:       neSteps,
	})
	if pbErr != nil {
		return PlaybookMigrationPlan{}, domi18n.WrapSentinel(ErrTransformFailed, pbErr)
	}
	plan.Playbook = algebraic.Some(pb)
	plan.yamlDoc = xformutil.BuildPlaybookV2YAMLFromAST(pb)
	plan.hasDoc = true
	return plan, nil
}

func mapPlaybookOnError(raw legacyschema.LegacyPlaybookOnError, rep *reportBuilder) playbook.OnErrorPolicy {
	switch raw {
	case legacyschema.PlaybookOnErrorInvalid, legacyschema.PlaybookOnErrorStop:
		return playbook.OnErrorFailFast
	case legacyschema.PlaybookOnErrorContinue:
		return playbook.OnErrorContinue
	case legacyschema.PlaybookOnErrorAbortAll:
		return playbook.OnErrorAbort
	default:
		rep.add(SeverityBlocking, IncompatInvalidReference, "settings.on_error", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidFieldValue,
			i18n.BoundStr("value", string(raw)),
			i18n.Str("field", "on_error"),
			i18n.Str("section", "settings"),
		))
		return playbook.OnErrorFailFast
	}
}

func buildPlaybookTargets(
	legacy legacyschema.LegacyPlaybookTargets,
	opts PlaybookTransformOptions,
	remaps *[]IDRemapRecord,
	rep *reportBuilder,
) algebraic.Option[playbook.TargetSelector] {
	rawNodes := collectRemappedNodes(legacy.Nodes, opts.NodeIDRemaps, remaps)
	rawNodes = appendExpandedHostTargets(rawNodes, legacy.Hosts, opts.HostToNodeIDs, rep)
	nodeIDs := parseTargetNodeIDs(rawNodes, rep)
	tags := parseTargetTags(legacy.Tags, opts.TagRemaps, remaps, rep)

	if len(nodeIDs) == 0 && len(tags) == 0 {
		if !rep.build().HasBlocking() {
			rep.add(SeverityBlocking, IncompatInvalidReference, "targets", i18n.NewMessage(
				i18n.KeyMigrateSchemaPlaybookNoTargets,
			))
		}
		return algebraic.None[playbook.TargetSelector]()
	}
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: nodeIDs, Tags: tags})
	if err != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "targets", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "targets"),
			i18n.Str("section", "playbook"),
		))
		return algebraic.None[playbook.TargetSelector]()
	}
	return algebraic.Some(sel)
}

func collectRemappedNodes(raw []string, nodeRemaps map[string]string, remaps *[]IDRemapRecord) []string {
	out := make([]string, 0, len(raw))
	for _, n := range raw {
		mapped := n
		if target := nodeRemaps[n]; target != "" {
			mapped = target
			if mapped != n {
				*remaps = append(*remaps, IDRemapRecord{Kind: RemapKindNode, OldValue: n, NewValue: mapped})
			}
		}
		out = append(out, mapped)
	}
	return out
}

func appendExpandedHostTargets(dst, hosts []string, hostToNodeIDs map[string][]string, rep *reportBuilder) []string {
	if len(hosts) == 0 {
		return dst
	}
	if hostToNodeIDs == nil {
		rep.add(SeverityBlocking, IncompatPlaybookHostsTarget, "targets.hosts", i18n.NewMessage(
			i18n.KeyMigrateTransformPlaybookHostsNeedCfg,
		))
		return dst
	}
	for _, h := range hosts {
		matched := hostToNodeIDs[h]
		if len(matched) == 0 {
			rep.add(SeverityBlocking, IncompatPlaybookHostsTarget, "targets.hosts", i18n.NewMessage(
				i18n.KeyMigrateTransformPlaybookHostUnmatched,
				i18n.BoundStr("host", h),
			))
			continue
		}
		dst = append(dst, matched...)
	}
	return dst
}

func parseTargetNodeIDs(raw []string, rep *reportBuilder) []inventory.NodeID {
	var out []inventory.NodeID
	for _, s := range raw {
		nid, err := inventory.ParseNodeID(s)
		if err != nil {
			rep.add(SeverityBlocking, IncompatIdentifierRemap, "targets.nodes", i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", s),
				i18n.Str("field", "nodes"),
				i18n.Str("section", "targets"),
			))
			continue
		}
		out = append(out, nid)
	}
	return out
}

func parseTargetTags(raw []string, tagRemaps map[string]string, remaps *[]IDRemapRecord, rep *reportBuilder) []inventory.Tag {
	var out []inventory.Tag
	for _, s := range raw {
		mapped := s
		if target := tagRemaps[s]; target != "" {
			mapped = target
			if mapped != s {
				*remaps = append(*remaps, IDRemapRecord{Kind: RemapKindTag, OldValue: s, NewValue: mapped})
			}
		}
		tag, err := inventory.ParseTag(mapped)
		if err != nil {
			rep.add(SeverityBlocking, IncompatIdentifierRemap, "targets.tags", i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", mapped),
				i18n.Str("field", "tags"),
				i18n.Str("section", "targets"),
			))
			continue
		}
		out = append(out, tag)
	}
	return out
}

func buildPlaybookSettings(legacy legacyschema.LegacyPlaybookSettings, rep *reportBuilder) algebraic.Option[playbook.PlaybookSettings] {
	var spec playbook.PlaybookSettingsSpec
	hasAny := false

	if legacy.Concurrency > 0 {
		if legacy.Concurrency > uint(playbook.MaxPlaybookConcurrency) {
			rep.add(SeverityBlocking, IncompatInvalidReference, "settings.concurrency", i18n.NewMessage(
				domi18n.KeyCommonFieldMaxExceeded,
				i18n.Str("field", "concurrency"),
				i18n.Uint64("value", uint64(legacy.Concurrency)),
				i18n.Uint64("max", uint64(playbook.MaxPlaybookConcurrency)),
			))
		} else {
			spec.Concurrency = algebraic.Some(uint32(legacy.Concurrency))
			hasAny = true
		}
	}
	if d, ok := legacy.Timeout.Get(); ok && d.IsPositive() {
		spec.Timeout = algebraic.Some(d)
		hasAny = true
	}
	if execOpt := buildLaunchProfile("settings.execution", legacy.Execution, rep); execOpt.IsSome() {
		spec.Execution = execOpt
		hasAny = true
	}
	if legacy.Sudo {
		if priv, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo}); err == nil {
			spec.Privilege = algebraic.Some(priv)
			hasAny = true
		}
	}
	if !hasAny {
		return algebraic.None[playbook.PlaybookSettings]()
	}
	st, err := playbook.NewPlaybookSettings(spec)
	if err != nil {
		rep.add(SeverityBlocking, IncompatInvalidReference, "settings", i18n.NewMessage(
			i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "settings"),
			i18n.Str("section", "playbook"),
		))
		return algebraic.None[playbook.PlaybookSettings]()
	}
	return algebraic.Some(st)
}

func sanitizePlaybookVars(raw map[string]string, rep *reportBuilder) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if !xformutil.IsValidPlaybookVarKey(k) {
			rep.add(SeverityBlocking, IncompatIdentifierRemap, "vars."+k, i18n.NewMessage(
				i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", k),
				i18n.Str("field", "vars"),
				i18n.Str("section", "playbook"),
			))
			continue
		}
		out[k] = raw[k]
	}
	return out
}
