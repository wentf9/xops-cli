package legacyschema

import (
	"strconv"

	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// DecodeLegacyPlaybookYAML 严格解码旧版 Playbook YAML 文档，保留全部原始未展开的 {{ ... }}
// 模板字符串与步骤提权标记，供下游 transform 进行静态模板扫描、hosts 展开与 v2 AST 转换。
//   - 允许省略 version 字段（旧版常规格式）或显式声明 version: 1；
//   - 若声明其他版本（如已是 v2 的 version: 2）则 fail-closed 报错；
//   - 严格校验 targets 至少指定 tags/nodes/hosts 之一、steps 非空且每步恰好含一种有效动作；
//   - 非法 YAML、多文档、锚点/别名与重复键均 fail-closed 返回包装 ErrInvalidLegacyPlaybook 的错误。
func DecodeLegacyPlaybookYAML(raw []byte) (LegacyPlaybook, error) {
	root, err := decodeSingleRootMapping(raw, ErrInvalidLegacyPlaybook, "playbook")
	if err != nil {
		return LegacyPlaybook{}, err
	}
	var pb LegacyPlaybook
	var unknowns []UnknownField

	err = iterMapping(root, "playbook", ErrInvalidLegacyPlaybook, func(key string, val *yaml.Node, line int) error {
		return decodePlaybookTopField(&pb, &unknowns, key, val, line)
	})
	if err != nil {
		return LegacyPlaybook{}, err
	}
	if err := validateLegacyPlaybook(pb); err != nil {
		return LegacyPlaybook{}, err
	}
	pb.UnknownFields = sortUnknownFields(unknowns)
	return pb, nil
}

func validateLegacyPlaybook(pb LegacyPlaybook) error {
	if pb.HasVersion && pb.Version != 1 {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidPlaybookVersion, i18n.Int("version", pb.Version))
	}
	if !pb.Targets.HasAny() {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaPlaybookNoTargets)
	}
	if len(pb.Steps) == 0 {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaPlaybookNoSteps)
	}
	return nil
}

func decodePlaybookTopField(pb *LegacyPlaybook, unknowns *[]UnknownField, key string, val *yaml.Node, line int) error {
	switch key {
	case "version":
		if isNullNode(val) {
			return nil
		}
		v, err := decodeIntScalar(val, "playbook", "version", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		pb.Version = v
		pb.HasVersion = true
	case "name":
		s, err := decodeStringScalar(val, "playbook", "name", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		pb.Name = s
	case "description":
		s, err := decodeStringScalar(val, "playbook", "description", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		pb.Description = s
	default:
		return decodePlaybookBodyField(pb, unknowns, key, val, line)
	}
	return nil
}

func decodePlaybookBodyField(pb *LegacyPlaybook, unknowns *[]UnknownField, key string, val *yaml.Node, line int) error {
	switch key {
	case "targets":
		targets, err := decodePlaybookTargets(val, unknowns)
		if err != nil {
			return err
		}
		pb.Targets = targets
	case "settings":
		settings, err := decodePlaybookSettings(val, unknowns)
		if err != nil {
			return err
		}
		pb.Settings = settings
	case "vars":
		vars, err := decodePlaybookVars(val)
		if err != nil {
			return err
		}
		pb.Vars = vars
	case "steps":
		steps, err := decodePlaybookSteps(val, unknowns)
		if err != nil {
			return err
		}
		pb.Steps = steps
	default:
		*unknowns = append(*unknowns, UnknownField{Section: "playbook", Field: key, Line: line})
	}
	return nil
}

func decodePlaybookTargets(val *yaml.Node, unknowns *[]UnknownField) (LegacyPlaybookTargets, error) {
	if isNullNode(val) {
		return LegacyPlaybookTargets{}, nil
	}
	var out LegacyPlaybookTargets
	err := iterMapping(val, "targets", ErrInvalidLegacyPlaybook, func(key string, v *yaml.Node, line int) error {
		switch key {
		case "tags":
			return decodeStringSliceField(v, "targets", "tags", ErrInvalidLegacyPlaybook, &out.Tags)
		case "nodes":
			return decodeStringSliceField(v, "targets", "nodes", ErrInvalidLegacyPlaybook, &out.Nodes)
		case "hosts":
			return decodeStringSliceField(v, "targets", "hosts", ErrInvalidLegacyPlaybook, &out.Hosts)
		default:
			*unknowns = append(*unknowns, UnknownField{Section: "targets", Field: key, Line: line})
			return nil
		}
	})
	if err != nil {
		return LegacyPlaybookTargets{}, err
	}
	return out, nil
}

func decodePlaybookSettings(val *yaml.Node, unknowns *[]UnknownField) (LegacyPlaybookSettings, error) {
	if isNullNode(val) {
		return LegacyPlaybookSettings{}, nil
	}
	var out LegacyPlaybookSettings
	err := iterMapping(val, "settings", ErrInvalidLegacyPlaybook, func(key string, v *yaml.Node, line int) error {
		return applyPlaybookSettingsField(&out, key, v, line, unknowns)
	})
	if err != nil {
		return LegacyPlaybookSettings{}, err
	}
	return out, nil
}

func applyPlaybookSettingsField(out *LegacyPlaybookSettings, key string, v *yaml.Node, line int, unknowns *[]UnknownField) error {
	switch key {
	case "concurrency":
		n, err := decodeUintScalar(v, "settings", "concurrency", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		out.Concurrency = n
	case "sudo":
		b, err := decodeBoolScalar(v, "settings", "sudo", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		out.Sudo = b
	case "on_error":
		s, err := decodeStringScalar(v, "settings", "on_error", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		if s != "" && !LegacyPlaybookOnError(s).IsValid() {
			return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidFieldValue,
				i18n.BoundStr("value", s), i18n.Str("field", "on_error"), i18n.Str("section", "settings"))
		}
		out.OnError = LegacyPlaybookOnError(s)
	case "timeout":
		return decodeDurationField(v, "settings", "timeout", ErrInvalidLegacyPlaybook, false, &out.Timeout)
	case "execution":
		execCfg, err := decodeExecutionNode(v, "settings.execution", ErrInvalidLegacyPlaybook, unknowns)
		if err != nil {
			return err
		}
		out.Execution = execCfg
	default:
		*unknowns = append(*unknowns, UnknownField{Section: "settings", Field: key, Line: line})
	}
	return nil
}

func decodePlaybookVars(val *yaml.Node) (map[string]string, error) {
	if isNullNode(val) {
		return nil, nil
	}
	vars := make(map[string]string)
	err := iterMapping(val, "vars", ErrInvalidLegacyPlaybook, func(key string, v *yaml.Node, _ int) error {
		s, err := decodeAnyScalarAsString(v, "vars", key, ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		vars[key] = s
		return nil
	})
	if err != nil {
		return nil, err
	}
	return vars, nil
}

func decodePlaybookSteps(val *yaml.Node, unknowns *[]UnknownField) ([]LegacyPlaybookStep, error) {
	if isNullNode(val) {
		return nil, nil
	}
	if val.Kind != yaml.SequenceNode {
		return nil, i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "steps"), i18n.Str("section", "playbook"))
	}
	steps := make([]LegacyPlaybookStep, 0, len(val.Content))
	for i, elem := range val.Content {
		step, err := decodePlaybookStep(i, elem, unknowns)
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	return steps, nil
}

func decodePlaybookStep(idx int, node *yaml.Node, unknowns *[]UnknownField) (LegacyPlaybookStep, error) {
	section := "steps[" + strconv.Itoa(idx) + "]"
	var step LegacyPlaybookStep
	err := iterMapping(node, section, ErrInvalidLegacyPlaybook, func(key string, val *yaml.Node, line int) error {
		return applyPlaybookStepField(&step, key, val, line, section, unknowns)
	})
	if err != nil {
		return LegacyPlaybookStep{}, err
	}
	if err := validatePlaybookStep(idx, step, section); err != nil {
		return LegacyPlaybookStep{}, err
	}
	return step, nil
}

func validatePlaybookStep(idx int, step LegacyPlaybookStep, section string) error {
	if step.Name == "" {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "name"), i18n.BoundStr("section", section))
	}
	if !step.ActionKind().IsValid() {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaPlaybookStepAction,
			i18n.Int("index", idx), i18n.BoundStr("step", step.Name))
	}
	if step.Copy != nil && (step.Copy.Src == "" || step.Copy.Dest == "") {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "copy"), i18n.BoundStr("section", section))
	}
	if step.Template != nil && (step.Template.Src == "" || step.Template.Dest == "") {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "template"), i18n.BoundStr("section", section))
	}
	if step.Ensure != nil && (step.Ensure.Check == "" || step.Ensure.Action == "") {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "ensure"), i18n.BoundStr("section", section))
	}
	if step.Retries < 0 {
		return i18n.EF(ErrInvalidLegacyPlaybook, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "retries"), i18n.BoundStr("section", section))
	}
	return nil
}

func applyPlaybookStepField(step *LegacyPlaybookStep, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "name":
		return decodeStringField(val, section, "name", ErrInvalidLegacyPlaybook, &step.Name)
	case "shell":
		return decodeStringField(val, section, "shell", ErrInvalidLegacyPlaybook, &step.Shell)
	case "script":
		return decodeStringField(val, section, "script", ErrInvalidLegacyPlaybook, &step.Script)
	case "args":
		return decodeStringSliceField(val, section, "args", ErrInvalidLegacyPlaybook, &step.Args)
	case "copy":
		spec, err := decodeCopySpecNode(val, section+".copy", unknowns)
		if err != nil {
			return err
		}
		step.Copy = spec
		return nil
	case "template":
		spec, err := decodeCopySpecNode(val, section+".template", unknowns)
		if err != nil {
			return err
		}
		step.Template = spec
		return nil
	case "ensure":
		spec, err := decodeEnsureSpecNode(val, section+".ensure", unknowns)
		if err != nil {
			return err
		}
		step.Ensure = spec
		return nil
	default:
		return applyPlaybookStepControlField(step, key, val, line, section, unknowns)
	}
}

func applyPlaybookStepControlField(step *LegacyPlaybookStep, key string, val *yaml.Node, line int, section string, unknowns *[]UnknownField) error {
	switch key {
	case "sudo":
		if isNullNode(val) {
			return nil
		}
		b, err := decodeBoolScalar(val, section, "sudo", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		step.Sudo = &b
	case "execution":
		execCfg, err := decodeExecutionNode(val, section+".execution", ErrInvalidLegacyPlaybook, unknowns)
		if err != nil {
			return err
		}
		step.Execution = execCfg
	case "retries":
		if isNullNode(val) {
			return nil
		}
		n, err := decodeIntScalar(val, section, "retries", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		step.Retries = n
	case "retry_delay":
		return decodeDurationField(val, section, "retry_delay", ErrInvalidLegacyPlaybook, false, &step.RetryDelay)
	case "ignore_error":
		b, err := decodeBoolScalar(val, section, "ignore_error", ErrInvalidLegacyPlaybook)
		if err != nil {
			return err
		}
		step.IgnoreError = b
	default:
		*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
	}
	return nil
}

func decodeCopySpecNode(val *yaml.Node, section string, unknowns *[]UnknownField) (*LegacyPlaybookCopySpec, error) {
	if isNullNode(val) {
		return nil, nil
	}
	var spec LegacyPlaybookCopySpec
	err := iterMapping(val, section, ErrInvalidLegacyPlaybook, func(key string, v *yaml.Node, line int) error {
		switch key {
		case "src":
			s, err := decodeStringScalar(v, section, "src", ErrInvalidLegacyPlaybook)
			if err != nil {
				return err
			}
			spec.Src = s
		case "dest":
			s, err := decodeStringScalar(v, section, "dest", ErrInvalidLegacyPlaybook)
			if err != nil {
				return err
			}
			spec.Dest = s
		case "mode":
			s, err := decodeAnyScalarAsString(v, section, "mode", ErrInvalidLegacyPlaybook)
			if err != nil {
				return err
			}
			spec.Mode = s
		default:
			*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &spec, nil
}

func decodeEnsureSpecNode(val *yaml.Node, section string, unknowns *[]UnknownField) (*LegacyPlaybookEnsureSpec, error) {
	if isNullNode(val) {
		return nil, nil
	}
	var spec LegacyPlaybookEnsureSpec
	err := iterMapping(val, section, ErrInvalidLegacyPlaybook, func(key string, v *yaml.Node, line int) error {
		switch key {
		case "check":
			s, err := decodeStringScalar(v, section, "check", ErrInvalidLegacyPlaybook)
			if err != nil {
				return err
			}
			spec.Check = s
		case "action":
			s, err := decodeStringScalar(v, section, "action", ErrInvalidLegacyPlaybook)
			if err != nil {
				return err
			}
			spec.Action = s
		default:
			*unknowns = append(*unknowns, UnknownField{Section: section, Field: key, Line: line})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &spec, nil
}
