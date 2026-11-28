package xformutil

import (
	"bytes"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"go.yaml.in/yaml/v3"
)

// 以下 DTO 严格对齐 core/domain/playbook/playbook_codec.go 与 internal/entry/cli/cmdops/playbook.go
// （DecodePlaybookDocument）的 YAML vNext version: 2 Playbook 契约（零裸 time.Duration，省略易变 digest）。
type (
	//xops:dto
	PlaybookV2YAML struct {
		Version     uint32                  `yaml:"version"`
		ID          string                  `yaml:"id"`
		Name        string                  `yaml:"name"`
		Description string                  `yaml:"description,omitempty"`
		OnError     string                  `yaml:"on_error"`
		Target      TargetSelectorV2YAML    `yaml:"target"`
		Settings    *PlaybookSettingsV2YAML `yaml:"settings,omitempty"`
		Vars        map[string]string       `yaml:"vars,omitempty"`
		Steps       []StepV2YAML            `yaml:"steps"`
	}
	//xops:dto
	TargetSelectorV2YAML struct {
		All          bool     `yaml:"all,omitempty"`
		Nodes        []string `yaml:"nodes,omitempty"`
		Tags         []string `yaml:"tags,omitempty"`
		ExcludeNodes []string `yaml:"exclude_nodes,omitempty"`
		ExcludeTags  []string `yaml:"exclude_tags,omitempty"`
	}
	//xops:dto
	PlaybookSettingsV2YAML struct {
		Concurrency *uint32              `yaml:"concurrency,omitempty"`
		Timeout     *algebraic.Duration  `yaml:"timeout,omitempty"`
		Execution   *LaunchProfileV2YAML `yaml:"execution,omitempty"`
		Privilege   *PrivilegePolicyYAML `yaml:"privilege,omitempty"`
	}
	//xops:dto
	LaunchProfileV2YAML struct {
		LaunchDialect string `yaml:"launch_dialect,omitempty"`
		Interpreter   string `yaml:"interpreter"`
		Login         string `yaml:"login"`
	}
	//xops:dto
	PrivilegePolicyYAML struct {
		Method         string `yaml:"method"`
		NonInteractive bool   `yaml:"non_interactive,omitempty"`
		PromptPattern  string `yaml:"prompt_pattern,omitempty"`
	}
	//xops:dto
	StepV2YAML struct {
		ID         string              `yaml:"id"`
		Name       string              `yaml:"name,omitempty"`
		Action     StepActionV2YAML    `yaml:"action"`
		OnError    string              `yaml:"on_error,omitempty"`
		WhenTags   []string            `yaml:"when_tags,omitempty"`
		Retries    *uint8              `yaml:"retries,omitempty"`
		RetryDelay *algebraic.Duration `yaml:"retry_delay,omitempty"`
	}
	//xops:dto
	StepActionV2YAML struct {
		Kind          string               `yaml:"kind"`
		Command       string               `yaml:"command,omitempty"`
		Source        string               `yaml:"source,omitempty"`
		SymlinkPolicy string               `yaml:"symlink_policy,omitempty"`
		Dest          string               `yaml:"dest,omitempty"`
		Args          []string             `yaml:"args,omitempty"`
		Profile       *LaunchProfileV2YAML `yaml:"profile,omitempty"`
		WorkDir       string               `yaml:"work_dir,omitempty"`
		Env           map[string]string    `yaml:"env,omitempty"`
		Timeout       *algebraic.Duration  `yaml:"timeout,omitempty"`
		Privilege     *PrivilegePolicyYAML `yaml:"privilege,omitempty"`
		Vars          map[string]string    `yaml:"vars,omitempty"`
		Mode          string               `yaml:"mode,omitempty"`
		Overwrite     *bool                `yaml:"overwrite,omitempty"`
		Atomic        *bool                `yaml:"atomic,omitempty"`
		Check         *StepActionV2YAML    `yaml:"check,omitempty"`
		Action        *StepActionV2YAML    `yaml:"action,omitempty"`
		MaxRetries    *uint8               `yaml:"max_retries,omitempty"`
	}
)

// EncodePlaybookV2YAML 将 PlaybookV2YAML 确定性编码为规范 2 空格缩进 YAML 字节流。
func EncodePlaybookV2YAML(doc PlaybookV2YAML) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	encErr := enc.Encode(&doc)
	closeErr := enc.Close()
	if err := errors.Join(encErr, closeErr); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildPlaybookV2YAMLFromAST 将已校验不可变 playbook.Playbook 投影为无 digest 的可编辑 YAML DTO。
func BuildPlaybookV2YAMLFromAST(pb playbook.Playbook) PlaybookV2YAML {
	steps := pb.StepSlice()
	stepDTOs := make([]StepV2YAML, len(steps))
	for i, st := range steps {
		stepDTOs[i] = buildStepYAML(st)
	}
	return PlaybookV2YAML{
		Version:     pb.Version(),
		ID:          pb.ID().String(),
		Name:        pb.Name(),
		Description: pb.Description(),
		OnError:     pb.OnError().String(),
		Target:      buildTargetYAML(pb.Target()),
		Settings:    buildSettingsYAML(pb.Settings()),
		Vars:        pb.Vars(),
		Steps:       stepDTOs,
	}
}

func buildTargetYAML(t playbook.TargetSelector) TargetSelectorV2YAML {
	return TargetSelectorV2YAML{
		All:          t.All(),
		Nodes:        stringSlice(t.Nodes()),
		Tags:         stringSlice(t.Tags()),
		ExcludeNodes: stringSlice(t.ExcludeNodes()),
		ExcludeTags:  stringSlice(t.ExcludeTags()),
	}
}

func buildSettingsYAML(opt algebraic.Option[playbook.PlaybookSettings]) *PlaybookSettingsV2YAML {
	s, ok := opt.Get()
	if !ok || s.IsEmpty() {
		return nil
	}
	out := &PlaybookSettingsV2YAML{
		Execution: buildLaunchProfileYAML(s.Execution()),
		Privilege: buildPrivilegePolicyYAML(s.Privilege()),
	}
	if c, hasC := s.Concurrency().Get(); hasC {
		v := c
		out.Concurrency = &v
	}
	if d, hasD := s.Timeout().Get(); hasD {
		v := d
		out.Timeout = &v
	}
	return out
}

func buildStepYAML(st playbook.Step) StepV2YAML {
	out := StepV2YAML{
		ID:       st.ID().String(),
		Name:     st.Name(),
		Action:   buildActionYAML(st.Action()),
		WhenTags: stringSlice(st.WhenTags()),
	}
	if oe, ok := st.OnError().Get(); ok {
		out.OnError = oe.String()
	}
	if r := st.Retries(); r > 0 {
		v := r
		out.Retries = &v
	}
	if d, ok := st.RetryDelay().Get(); ok {
		v := d
		out.RetryDelay = &v
	}
	return out
}

func buildActionYAML(a playbook.StepAction) StepActionV2YAML {
	switch v := a.(type) {
	case *playbook.StepShell:
		out := StepActionV2YAML{
			Kind:      playbook.StepActionKindShell.String(),
			Command:   v.Command(),
			Profile:   buildLaunchProfileYAML(v.Profile()),
			Env:       v.Env(),
			Privilege: buildPrivilegePolicyYAML(v.Privilege()),
		}
		if wd, ok := v.WorkDir().Get(); ok {
			out.WorkDir = wd.String()
		}
		if d, ok := v.Timeout().Get(); ok {
			cp := d
			out.Timeout = &cp
		}
		return out
	case *playbook.StepScript:
		out := StepActionV2YAML{
			Kind:          playbook.StepActionKindScript.String(),
			Source:        v.Source().String(),
			SymlinkPolicy: v.SymlinkPolicy().String(),
			Args:          v.Args(),
			Profile:       buildLaunchProfileYAML(v.Profile()),
			Env:           v.Env(),
			Privilege:     buildPrivilegePolicyYAML(v.Privilege()),
		}
		if wd, ok := v.WorkDir().Get(); ok {
			out.WorkDir = wd.String()
		}
		if d, ok := v.Timeout().Get(); ok {
			cp := d
			out.Timeout = &cp
		}
		return out
	case *playbook.StepCopy:
		return buildTransferActionYAML(playbook.StepActionKindCopy.String(), v.Source().String(), v.SymlinkPolicy().String(), v.Dest().String(), v.Mode(), v.Overwrite(), v.Atomic(), nil)
	case *playbook.StepTemplate:
		return buildTransferActionYAML(playbook.StepActionKindTemplate.String(), v.Source().String(), v.SymlinkPolicy().String(), v.Dest().String(), v.Mode(), v.Overwrite(), v.Atomic(), v.Vars())
	case *playbook.StepEnsure:
		chk := buildActionYAML(v.Check())
		act := buildActionYAML(v.Action())
		out := StepActionV2YAML{
			Kind:   playbook.StepActionKindEnsure.String(),
			Check:  &chk,
			Action: &act,
		}
		if mr := v.MaxRetries(); mr > 0 {
			cp := mr
			out.MaxRetries = &cp
		}
		return out
	default:
		return StepActionV2YAML{}
	}
}

func buildTransferActionYAML(kind, src, symlinkPol, dest string, mode algebraic.Option[playbook.FileMode], overwrite, atomic bool, vars map[string]string) StepActionV2YAML {
	out := StepActionV2YAML{
		Kind:          kind,
		Source:        src,
		SymlinkPolicy: symlinkPol,
		Dest:          dest,
		Vars:          vars,
	}
	if m, ok := mode.Get(); ok {
		out.Mode = m.String()
	}
	if overwrite {
		t := true
		out.Overwrite = &t
	}
	if atomic {
		t := true
		out.Atomic = &t
	}
	return out
}

func buildLaunchProfileYAML(opt algebraic.Option[execution.LaunchProfile]) *LaunchProfileV2YAML {
	lp, ok := opt.Get()
	if !ok {
		return nil
	}
	out := &LaunchProfileV2YAML{
		Interpreter: lp.Interpreter().String(),
		Login:       lp.LoginMode().String(),
	}
	if d, hasD := lp.DialectOption().Get(); hasD {
		out.LaunchDialect = d.String()
	}
	return out
}

func buildPrivilegePolicyYAML(opt algebraic.Option[inventory.PrivilegePolicy]) *PrivilegePolicyYAML {
	p, ok := opt.Get()
	if !ok {
		return nil
	}
	return &PrivilegePolicyYAML{
		Method:         p.Method().String(),
		NonInteractive: p.NonInteractive(),
		PromptPattern:  p.PromptPattern().OrElse(""),
	}
}

func stringSlice[T interface{ String() string }](in []T) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, item := range in {
		out[i] = item.String()
	}
	return out
}
