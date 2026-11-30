package cmdops

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxPlaybookFileBytes int64 = 4 << 20

// RunPlaybook 执行 `xops playbook`（别名 `play`）：支持 `validate`（纯离线 AST 校验，零引擎初始化）与 `run`。
func RunPlaybook(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("playbook", args, PlaybookHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	parsed, err := parsePlaybookArgs(sub, rest)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("playbook", rest)), err)
	}
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, PlaybookHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.common.JSON)
	raw, sourceName, err := rt.ReadLocalInput(ctx, parsed.filePath, parsed.symlinkPolicy, maxPlaybookFileBytes)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	pb, err := DecodePlaybookDocument(raw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIPlaybookDecodeFailed, i18n.BoundStr("source", sourceName)))
	}
	if parsed.sub == "validate" {
		return renderPlaybookValidate(rt, pb, sourceName, jsonOut)
	}
	return executePlaybookRun(ctx, rt, parsed, pb, jsonOut)
}

func renderPlaybookValidate(rt *clikit.Runtime, pb playbook.Playbook, sourceName string, jsonOut bool) int {
	type view struct {
		OK      bool                `json:"ok"`
		Source  string              `json:"source"`
		Version uint32              `json:"version"`
		ID      playbook.PlaybookID `json:"id"`
		Name    string              `json:"name"`
		Steps   int                 `json:"steps"`
		Digest  security.Digest     `json:"digest"`
	}
	v := view{
		OK: true, Source: sourceName, Version: pb.Version(), ID: pb.ID(),
		Name: pb.Name(), Steps: pb.Steps().Len(), Digest: pb.Digest(),
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIPlaybookValid,
			i18n.Str("id", v.ID.String()),
			i18n.BoundStr("name", v.Name),
			i18n.Uint64("version", uint64(v.Version)),
			i18n.Int("steps", v.Steps),
			i18n.Str("digest", v.Digest.String()),
		))
	})
}

func executePlaybookRun(ctx context.Context, rt *clikit.Runtime, parsed playbookArgs, pb playbook.Playbook, jsonOut bool) int {
	profOpt, err := buildPlaybookDefaultProfile(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	privOpt, privUserOpt, err := buildPlaybookPrivilegeOptions(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := requireAutomationClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		targets, err := resolvePlaybookTargets(ctx, client, parsed.targets, parsed.cliOpts)
		if err != nil {
			return rt.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		res, runErr := client.RunPlaybook(ctx, engine.PlaybookRequest{
			Playbook:                pb,
			Targets:                 targets,
			CLIOptions:              parsed.cliOpts,
			AllowDNSResolve:         true,
			AllowFullAdHocTier4:     true,
			DefaultProfile:          profOpt,
			Privilege:               privOpt,
			PrivilegePasswordRef:    parsed.privPassRef,
			PrivilegeTargetUser:     privUserOpt,
			PromptPrivilegePassword: parsed.promptPrivPass,
			ScopedSourceRoot:        parsed.scopedRoot,
			Concurrency:             parsed.concurrency,
			Timeout:                 parsed.timeout,
			ExtraVars:               parsed.extraVars,
		})
		return renderPlaybookRunResult(rt, res, runErr, jsonOut)
	})
}

func resolvePlaybookTargets(ctx context.Context, client clikit.AutomationClient, specs []string, cliOpts option.OptionLayer) ([]engine.ResolvedTarget, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make([]engine.ResolvedTarget, 0, len(specs))
	for _, spec := range specs {
		res, err := client.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target:              spec,
			CLIOptions:          cliOpts,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type playbookRunJSONEnvelope struct {
	OK        bool                     `json:"ok"`
	Error     string                   `json:"error,omitzero"`
	ErrorCode string                   `json:"error_code,omitzero"`
	Result    engine.PlaybookRunResult `json:"result"`
}

func renderPlaybookRunResult(rt *clikit.Runtime, res engine.PlaybookRunResult, runErr error, jsonOut bool) int {
	if !res.IsValid() {
		return rt.Fail(clikit.ExitGeneral, jsonOut, runErr)
	}
	loc := rt.Loc()
	rep := res.Report()
	code := clikit.ExitOK
	if runErr != nil || res.Aborted() || res.HasUnknownOutcome() ||
		rep.Status() == playbook.NodeStatusFailed || rep.Status() == playbook.NodeStatusAborted || rep.Status() == playbook.NodeStatusOutcomeUnknown {
		code = clikit.ExitGeneral
	}
	if jsonOut {
		env := playbookRunJSONEnvelope{OK: code == clikit.ExitOK, Result: res}
		if runErr != nil {
			env.Error = loc.RenderError(runErr)
			env.ErrorCode = clikit.ClassifyErrorCode(runErr)
		}
		if err := clikit.WriteJSON(rt.Stdout, env); err != nil {
			rt.WriteErr(loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(err))))
			return clikit.ExitGeneral
		}
		return code
	}
	counts := rep.StepCounts()
	_, _ = fmt.Fprintln(rt.Stdout, loc.T(i18n.KeyCLIPlaybookSummary,
		i18n.Str("id", rep.PlaybookID().String()),
		i18n.Str("status", rep.Status().String()),
		i18n.Str("duration", res.Duration().String()),
		i18n.Int("succeeded", counts.Succeeded),
		i18n.Int("changed", counts.Changed),
		i18n.Int("skipped", counts.Skipped),
		i18n.Int("failed", counts.Failed),
		i18n.Int("unknown", counts.Unknown),
		i18n.Int("aborted", counts.Aborted),
	))
	for _, nr := range rep.Nodes() {
		_, _ = fmt.Fprintf(rt.Stdout, "  node=%-20s status=%-15s duration=%s\n", nr.NodeID(), nr.Status(), nr.TotalDuration())
	}
	if res.HasUnknownOutcome() {
		rt.WriteErr(loc.T(i18n.KeyCLIPlaybookUnknownWarning))
	}
	if runErr != nil {
		rt.WriteErr(loc.RenderError(runErr))
	}
	return code
}

// DecodePlaybookDocument 支持严格解码 JSON 或 YAML vNext v2 格式的 Playbook 文档，
// 最终统一收敛至 core/domain/playbook 的 json/v2 判别式校验器（拒绝未知字段、重复键与非 v2 版本）。
func DecodePlaybookDocument(raw []byte) (pb playbook.Playbook, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return pb, i18n.E(i18n.KeyCLIPlaybookEmpty)
	}
	if trimmed[0] == '[' {
		return pb, i18n.E(i18n.KeyCLIPlaybookMustBeObject)
	}
	if trimmed[0] == '{' {
		var decoded playbook.Playbook
		if uErr := jsonv2.Unmarshal(trimmed, &decoded); uErr != nil {
			return pb, uErr
		}
		return decoded, nil
	}
	var doc yaml.Node
	if yErr := yaml.Unmarshal(trimmed, &doc); yErr != nil {
		return pb, i18n.Wrap(yErr, i18n.KeyCLIPlaybookYAMLFailed)
	}
	val, vErr := yamlNodeToJSONValue(&doc)
	if vErr != nil {
		return pb, vErr
	}
	jsonBytes, mErr := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if mErr != nil {
		return pb, i18n.Wrap(mErr, i18n.KeyCLIPlaybookYAMLFailed)
	}
	var decoded playbook.Playbook
	if uErr := jsonv2.Unmarshal(jsonBytes, &decoded); uErr != nil {
		return pb, uErr
	}
	return decoded, nil
}

func yamlNodeToJSONValue(n *yaml.Node) (any, error) {
	if n == nil {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
		}
		return yamlNodeToJSONValue(n.Content[0])
	case yaml.AliasNode:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLNoAlias)
	case yaml.MappingNode:
		return yamlMappingToMap(n)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, item := range n.Content {
			v, err := yamlNodeToJSONValue(item)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.ScalarNode:
		if n.Tag == "!!timestamp" {
			return n.Value, nil
		}
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
		}
		return v, nil
	default:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
}

func yamlMappingToMap(n *yaml.Node) (map[string]any, error) {
	if len(n.Content)%2 != 0 {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	out := make(map[string]any, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		kNode, vNode := n.Content[i], n.Content[i+1]
		if kNode.Kind != yaml.ScalarNode {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
		}
		key := kNode.Value
		if _, dup := out[key]; dup {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLDupKey, i18n.BoundStr("key", key))
		}
		val, err := yamlNodeToJSONValue(vNode)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}
