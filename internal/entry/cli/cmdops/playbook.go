package cmdops

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops/internal/opsfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/playbookcodec"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const maxPlaybookFileBytes int64 = 4 << 20

func RunPlaybook(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("playbook", args, PlaybookHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	parsed, err := parsePlaybookArgs(sub, rest)
	if err != nil {
		errSpec := clispec.Playbook()
		if leafSpec, ok := cliflag.FindSubcommand(errSpec, sub); ok {
			errSpec = leafSpec
		}
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(errSpec, rest), err)
	}
	rt = rt.WithCommon(parsed.common)
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, PlaybookHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.common)
	switch parsed.sub {
	case "init":
		return runPlaybookInit(ctx, rt, parsed.filePath, jsonOut)
	case "schema":
		return runPlaybookSchema(rt, jsonOut)
	}
	if parsed.sub == "validate" && parsed.priv.HasAnyInput() {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "playbook validate"), i18n.Str("flag_b", "--privilege")))
	}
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

func runPlaybookInit(ctx context.Context, rt *clikit.Runtime, filePath string, jsonOut bool) int {
	tmpl := opsfmt.PlaybookInitTemplate()
	if filePath == "" || filePath == "-" {
		type stdoutView struct {
			OK      bool   `json:"ok"`
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		return rt.WriteResult(jsonOut, stdoutView{OK: true, Path: "<stdout>", Content: tmpl}, func(w io.Writer) {
			_, _ = io.WriteString(w, tmpl)
		})
	}
	if rt.Hooks.WriteOperatorFile == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "WriteOperatorFile")))
	}
	if err := rt.Hooks.WriteOperatorFile(ctx, filePath, []byte(tmpl)); err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	type fileView struct {
		OK    bool   `json:"ok"`
		Path  string `json:"path"`
		Bytes int    `json:"bytes"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, fileView{OK: true, Path: filePath, Bytes: len(tmpl)}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		rendered := loc.T(i18n.KeyCLIPlaybookInitWritten, i18n.BoundStr("path", termkit.SanitizeDisplay(filePath)))
		if line1, line2, ok := strings.Cut(rendered, "\n"); ok {
			_, _ = fmt.Fprintln(w, st.Success(line1))
			_, _ = fmt.Fprintln(w, st.Hint(line2))
			return
		}
		_, _ = fmt.Fprintln(w, st.Success(rendered))
	})
}

func runPlaybookSchema(rt *clikit.Runtime, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, opsfmt.PlaybookJSONSchema(), func(w io.Writer) {
		_, _ = io.WriteString(w, opsfmt.StylePlaybookSchemaText(loc.T(i18n.KeyCLIPlaybookSchemaText), rt.StdoutStyle(false)))
	})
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
		st := rt.StdoutStyle(false)
		line := loc.T(i18n.KeyCLIPlaybookValid,
			i18n.BoundStr("id", opsfmt.PaintParam(st, termstyle.RoleAccent, v.ID.String())),
			i18n.BoundStr("name", termkit.SanitizeDisplay(v.Name)),
			i18n.Uint64("version", uint64(v.Version)),
			i18n.Int("steps", v.Steps),
			i18n.BoundStr("digest", opsfmt.PaintParam(st, termstyle.RoleMuted, v.Digest.String())),
		)
		_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleSuccess))
	})
}

type automationPlaybookClient interface {
	RunPlaybook(ctx context.Context, req engine.PlaybookRequest) (engine.PlaybookRunResult, error)
}

type nodeListClient interface {
	ListNodes(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error)
}

var (
	_ automationPlaybookClient = (*engine.AutomationFacade)(nil)
	_ nodeListClient           = (*engine.InventoryFacade)(nil)
)

func executePlaybookRun(ctx context.Context, rt *clikit.Runtime, parsed playbookArgs, pb playbook.Playbook, jsonOut bool) int {
	profOpt, err := buildPlaybookDefaultProfile(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	privFlags, err := buildPlaybookPrivilegeOptions(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[automationPlaybookClient](clients.Automation, "AutomationClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		selReq := engine.SelectionRequest{
			Targets:         parsed.targets,
			CLIOptions:      parsed.cliOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		}
		pbReq := engine.PlaybookRequest{
			Playbook:                 pb,
			Selection:                algebraic.Some(selReq),
			CLIOptions:               parsed.cliOpts,
			AllowDNSResolve:          true,
			AllowAdHocRules:          true,
			DefaultProfile:           profOpt,
			Privilege:                privFlags.Policy,
			UseNodePrivilegeFallback: privFlags.UseNodeDefault,
			PrivilegePasswordRef:     privFlags.PasswordRef,
			PrivilegeTargetUser:      privFlags.TargetUser,
			PrivilegePromptMode:      privFlags.PromptMode(),
			ScopedSourceRoot:         parsed.scopedRoot,
			Concurrency:              parsed.concurrency,
			Timeout:                  parsed.timeout,
			ExtraVars:                parsed.extraVars,
		}
		var res engine.PlaybookRunResult
		trace, runErr := clikit.RunWithOperationStream(ctx, clients.Streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
			pbReq.OperationStream = stream
			var pErr error
			res, pErr = client.RunPlaybook(runCtx, pbReq)
			return pErr
		})
		preferredTargets := make([]string, 0, len(parsed.targets)+len(pb.Target().Nodes()))
		preferredTargets = append(preferredTargets, parsed.targets...)
		for _, id := range pb.Target().Nodes() {
			preferredTargets = append(preferredTargets, id.String())
		}
		nodeList, _ := clikit.OptionalCap[nodeListClient](clients.Inventory)
		aliases := resolvePlaybookNodeAliases(ctx, nodeList, preferredTargets)
		return renderPlaybookRunResult(rt, pb, parsed, aliases, res, runErr, jsonOut, trace)
	})
}

func resolvePlaybookNodeAliases(ctx context.Context, invClient nodeListClient, userTargets []string) map[inventory.NodeID]string {
	if invClient == nil {
		return nil
	}
	nodes, _, err := invClient.ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil || len(nodes) == 0 {
		return nil
	}
	preferred := make(map[string]bool, len(userTargets))
	for _, t := range userTargets {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			preferred[strings.ToLower(trimmed)] = true
		}
	}
	out := make(map[inventory.NodeID]string, len(nodes))
	for _, node := range nodes {
		if chosen := pickNodeAlias(node, preferred); chosen != "" {
			out[node.ID()] = chosen
		}
	}
	return out
}

func pickNodeAlias(node inventory.Node, preferred map[string]bool) string {
	aliases := node.Aliases()
	if len(aliases) == 0 {
		return ""
	}
	chosen := aliases[0].String()
	for _, a := range aliases {
		if preferred[strings.ToLower(a.String())] {
			chosen = a.String()
			break
		}
	}
	if chosen == node.ID().String() {
		return ""
	}
	return chosen
}

func DecodePlaybookDocument(raw []byte) (playbook.Playbook, error) {
	return playbookcodec.DecodeDocument(raw)
}
