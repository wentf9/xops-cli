package opsfmt

import "github.com/wentf9/xops-cli/core/domain/playbook"

func PlaybookInitTemplate() string {
	return `# XOps Playbook v2
# Validate: xops playbook validate <this-file>
# Run:      xops playbook run <this-file> [--local-root .]
version: 2
id: sample-playbook
name: Sample Playbook
description: Minimal v2 playbook demonstrating shell, copy, and ensure steps
on_error: fail_fast # fail_fast | continue | abort

target:
  # Match nodes by alias/ID, tags, or all: true
  nodes:
    - ubuntu
  # tags: [prod]
  # all: true
  # exclude_nodes: [canary-1]

# Optional defaults applied across all steps
# settings:
#   concurrency: 4
#   timeout: 5m

vars:
  app_dir: /tmp/xops-demo

steps:
  - id: check-host
    name: Check remote host info
    action:
      kind: shell # shell | script | copy | template | ensure
      command: uname -a

  - id: ensure-dir
    name: Ensure target directory exists
    action:
      kind: ensure
      check:
        kind: shell
        command: test -d /tmp/xops-demo
      action:
        kind: shell
        command: mkdir -p /tmp/xops-demo

  # Uncomment to copy a local file (pass --local-root <dir> if outside current dir):
  # - id: deploy-config
  #   name: Upload configuration file
  #   action:
  #     kind: copy
  #     source: config.env
  #     dest: /tmp/xops-demo/config.env
  #     mode: "0644"
  #     overwrite: true
`
}

func PlaybookJSONSchema() map[string]any {
	onErrorEnum := playbook.AllowedOnErrorPolicies()
	symlinkEnum := []string{"reject", "contained_relative", "follow_operator_source"}

	execProps := map[string]any{
		"profile":   map[string]any{"$ref": "#/$defs/launch_profile"},
		"work_dir":  map[string]any{"type": "string", "description": "Remote working directory"},
		"env":       map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"timeout":   map[string]any{"type": "string", "description": "Go duration string (e.g. 30s, 5m)"},
		"privilege": map[string]any{"$ref": "#/$defs/privilege_policy"},
	}

	shellAction := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"kind", "command"},
		"properties": mergeProps(execProps, map[string]any{
			"kind":    map[string]any{"const": "shell"},
			"command": map[string]any{"type": "string", "minLength": 1},
		}),
	}
	scriptAction := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"kind", "source"},
		"properties": mergeProps(execProps, map[string]any{
			"kind":           map[string]any{"const": "script"},
			"source":         map[string]any{"type": "string", "minLength": 1},
			"symlink_policy": map[string]any{"type": "string", "enum": symlinkEnum},
			"args":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}),
	}
	copyAction := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"kind", "source", "dest"},
		"properties": map[string]any{
			"kind":           map[string]any{"const": "copy"},
			"source":         map[string]any{"type": "string", "minLength": 1},
			"dest":           map[string]any{"type": "string", "minLength": 1},
			"symlink_policy": map[string]any{"type": "string", "enum": symlinkEnum},
			"mode":           map[string]any{"type": "string", "pattern": "^[0-7]{3,4}$"},
			"overwrite":      map[string]any{"type": "boolean"},
			"atomic":         map[string]any{"type": "boolean"},
		},
	}
	templateAction := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"kind", "source", "dest"},
		"properties": map[string]any{
			"kind":           map[string]any{"const": "template"},
			"source":         map[string]any{"type": "string", "minLength": 1},
			"dest":           map[string]any{"type": "string", "minLength": 1},
			"symlink_policy": map[string]any{"type": "string", "enum": symlinkEnum},
			"vars":           map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"mode":           map[string]any{"type": "string", "pattern": "^[0-7]{3,4}$"},
			"overwrite":      map[string]any{"type": "boolean"},
			"atomic":         map[string]any{"type": "boolean"},
		},
	}
	ensureAction := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"kind", "check", "action"},
		"properties": map[string]any{
			"kind":        map[string]any{"const": "ensure"},
			"check":       map[string]any{"oneOf": []any{map[string]any{"$ref": "#/$defs/action_shell"}, map[string]any{"$ref": "#/$defs/action_script"}}},
			"action":      map[string]any{"$ref": "#/$defs/non_ensure_action"},
			"max_retries": map[string]any{"type": "integer", "minimum": 0, "maximum": int(playbook.MaxEnsureRetries)},
		},
	}

	return map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"title":                "XOps Playbook v2",
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"version", "id", "name", "on_error", "target", "steps"},
		"properties": map[string]any{
			"version":     map[string]any{"const": int(playbook.VersionV2)},
			"id":          map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
			"name":        map[string]any{"type": "string", "minLength": 1, "maxLength": 256},
			"description": map[string]any{"type": "string", "maxLength": 1024},
			"on_error":    map[string]any{"type": "string", "enum": onErrorEnum},
			"target":      map[string]any{"$ref": "#/$defs/target_selector"},
			"settings":    map[string]any{"$ref": "#/$defs/playbook_settings"},
			"vars":        map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"steps": map[string]any{
				"type":     "array",
				"minItems": 1,
				"items":    map[string]any{"$ref": "#/$defs/step"},
			},
		},
		"$defs": map[string]any{
			"target_selector": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"all":           map[string]any{"type": "boolean"},
					"nodes":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"tags":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"exclude_nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"exclude_tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
			"launch_profile": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"launch_dialect": map[string]any{"type": "string", "enum": []string{"posix", "fish", "csh", "powershell", "cmd", "raw"}},
					"interpreter":    map[string]any{"type": "string", "enum": []string{"server", "sh", "bash", "zsh", "fish", "csh", "tcsh", "powershell", "pwsh", "cmd"}},
					"login":          map[string]any{"type": "string", "enum": []string{"disabled", "login", "inherit"}},
				},
			},
			"privilege_policy": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"method"},
				"properties": map[string]any{
					"method":          map[string]any{"type": "string", "enum": []string{"none", "sudo", "su", "doas", "auto"}},
					"non_interactive": map[string]any{"type": "boolean"},
					"prompt_pattern":  map[string]any{"type": "string"},
				},
			},
			"playbook_settings": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"concurrency": map[string]any{"type": "integer", "minimum": 1, "maximum": int(playbook.MaxPlaybookConcurrency)},
					"timeout":     map[string]any{"type": "string"},
					"execution":   map[string]any{"$ref": "#/$defs/launch_profile"},
					"privilege":   map[string]any{"$ref": "#/$defs/privilege_policy"},
				},
			},
			"step": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"id", "action"},
				"properties": map[string]any{
					"id":          map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
					"name":        map[string]any{"type": "string", "maxLength": 256},
					"action":      map[string]any{"$ref": "#/$defs/step_action"},
					"on_error":    map[string]any{"type": "string", "enum": onErrorEnum},
					"when_tags":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"retries":     map[string]any{"type": "integer", "minimum": 0, "maximum": int(playbook.MaxStepRetries)},
					"retry_delay": map[string]any{"type": "string"},
				},
			},
			"action_shell":    shellAction,
			"action_script":   scriptAction,
			"action_copy":     copyAction,
			"action_template": templateAction,
			"action_ensure":   ensureAction,
			"non_ensure_action": map[string]any{
				"oneOf": []any{
					map[string]any{"$ref": "#/$defs/action_shell"},
					map[string]any{"$ref": "#/$defs/action_script"},
					map[string]any{"$ref": "#/$defs/action_copy"},
					map[string]any{"$ref": "#/$defs/action_template"},
				},
			},
			"step_action": map[string]any{
				"oneOf": []any{
					map[string]any{"$ref": "#/$defs/action_shell"},
					map[string]any{"$ref": "#/$defs/action_script"},
					map[string]any{"$ref": "#/$defs/action_copy"},
					map[string]any{"$ref": "#/$defs/action_template"},
					map[string]any{"$ref": "#/$defs/action_ensure"},
				},
			},
		},
	}
}

func mergeProps(base, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}
