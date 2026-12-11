package autotmpl_test

import (
	"bytes"
	"errors"
	"testing"
	"text/template"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autotmpl"
)

func TestRenderMatchesStdlibTextTemplate(t *testing.T) {
	t.Parallel()

	sentinel := domi18n.Sentinel(domi18n.KeyUCAutoTemplateRender)
	baseVars := map[string]string{
		"env":   "prod",
		"role":  "web",
		"empty": "",
		"html":  `<a href="x">&'test'</a>` + "\x00",
		"js":    "a'b\"c\\d<e>&=f\n\t\x01中文\u2028",
		"url":   "a b+c/d?e=f&g=中文",
		"word":  "hello",
	}

	cases := []struct {
		name string
		tmpl string
		vars map[string]string
	}{
		{"plain_text", "hello world\n", baseVars},
		{"field_lookup", "env={{.env}} role={{.role}}", baseVars},
		{"trim_markers", "a  {{- .env -}}  b", baseVars},
		{"comment", "x{{/* ignored */}}y", baseVars},
		{"root_dot_print", "{{.}}", map[string]string{"a": "1", "b": "2"}},
		{"nil_map_print", "{{.}}", nil},
		{"nil_map_missing_key", "{{.env}}", nil},
		{"missing_key_error", "{{.missing}}", baseVars},
		{"nested_field_on_string_error", "{{.env.sub}}", baseVars},
		{"field_with_args_error", `{{.env "x"}}`, baseVars},
		{"vars_decl_and_assign", `{{$x := .env}}{{$x = printf "%s-%s" $x .role}}{{$x}}|{{$.env}}`, baseVars},
		{"var_field_lookup", `{{$m := .}}{{$m.env}}`, baseVars},
		{"var_undefined", `{{$nope}}`, baseVars},
		{"pipeline_and_parens", `{{(.env) | printf "[%s]"}}`, baseVars},
		{"chain_node", `{{($).env}}`, baseVars},
		{"chain_explicit_nil", `{{(nil).env}}`, baseVars},
		{"if_true_false_else", `{{if .env}}Y{{else}}N{{end}}|{{if .empty}}Y{{else}}N{{end}}|{{if .}}M{{end}}`, baseVars},
		{"if_nil_map", `{{if .}}Y{{else}}N{{end}}`, nil},
		{"if_else_if", `{{if eq .env "dev"}}D{{else if eq .env "prod"}}P{{else}}O{{end}}`, baseVars},
		{"if_scoping", `{{$a := "1"}}{{if true}}{{$a := "2"}}{{$a}}{{end}}-{{$a}}`, baseVars},
		{"with_branch", `{{with .env}}[{{.}}|{{$.role}}]{{else}}none{{end}}|{{with .empty}}Y{{else}}N({{.role}}){{end}}`, baseVars},
		{"range_map_sorted", `{{range $k, $v := .}}[{{$k}}={{$v}}]{{end}}`, map[string]string{"b": "2", "a": "1", "c": "3"}},
		{"range_map_single_var", `{{range $v := .}}[{{$v}}]{{end}}`, map[string]string{"b": "2", "a": "1"}},
		{"range_map_no_var", `{{range .}}[{{.}}]{{end}}`, map[string]string{"b": "2", "a": "1"}},
		{"range_map_assign_outer", `{{$k := "init"}}{{$v := "init"}}{{range $k, $v = .}}{{$k}}:{{$v}};{{end}}last={{$k}}/{{$v}}`, map[string]string{"b": "2", "a": "1"}},
		{"range_map_empty_else", `{{range .}}X{{else}}EMPTY{{end}}`, map[string]string{}},
		{"range_map_nil_else", `{{range .}}X{{else}}NIL{{end}}`, nil},
		{
			"range_break_continue",
			`{{range $k, $v := .}}{{if eq $k "b"}}{{continue}}{{end}}{{if eq $k "d"}}{{break}}{{end}}{{$k}}={{$v}};{{end}}`,
			map[string]string{"a": "1", "b": "2", "c": "3", "d": "4", "e": "5"},
		},
		{"range_int", `{{range $i := 4}}[{{$i}}]{{end}}|{{range 0}}x{{else}}zero{{end}}`, baseVars},
		{"range_int_two_vars_err", `{{range $i, $j := 3}}{{$i}}{{end}}`, baseVars},
		{"range_string_err", `{{range .env}}{{.}}{{end}}`, baseVars},
		{"define_and_template", `{{define "item"}}<{{.}}>{{end}}{{template "item" .env}}|{{template "item"}}`, baseVars},
		{"block_action", `{{block "b" .role}}R={{.}}{{end}}`, baseVars},
		{"undefined_template_err", `{{template "missing" .}}`, baseVars},
		{"and_or_short_circuit", `{{and false .missing}}|{{or .env .missing}}|{{and .env .role}}|{{or .empty .role}}|{{.role | and true}}|{{.role | or false}}|{{.role | or "first"}}`, baseVars},
		{"and_no_args_err", `{{and}}`, baseVars},
		{"not_builtin", `{{not false}}|{{not true}}|{{not .empty}}|{{not .env}}|{{not nil}}|{{not 0}}|{{not 1}}`, baseVars},
		{"len_builtin", `{{len .word}}|{{len .}}|{{len ""}}`, baseVars},
		{"len_bad_type_err", `{{len 123}}`, baseVars},
		{"index_map_present_and_missing", `{{index . "env"}}|[{{index . "absent"}}]`, baseVars},
		{"index_string_and_compare", `{{index .word 1}}|{{eq (index .word 1) 'e'}}|{{lt (index .word 0) 'z'}}`, baseVars},
		{"index_oob_err", `{{index .word 5}}`, baseVars},
		{"index_nil_err", `{{index nil 0}}`, baseVars},
		{"index_map_bad_key_err", `{{index . 1}}`, baseVars},
		{"slice_string", `{{slice .word}}|{{slice .word 1}}|{{slice .word 1 4}}`, baseVars},
		{"slice_3_idx_err", `{{slice .word 0 1 2}}`, baseVars},
		{"slice_invalid_bounds_err", `{{slice .word 4 2}}`, baseVars},
		{"print_printf_println", `{{print "a" 1 true nil}}|{{printf "%s=%d(%v)" .env 42 nil}}|{{println "x" "y"}}`, baseVars},
		{"printf_bad_fmt_type_err", `{{printf 123 "x"}}`, baseVars},
		{"escapers", `{{html .html}}|{{js .js}}|{{urlquery .url}}|{{html nil}}|{{js "a" 1}}|{{urlquery nil}}`, baseVars},
		{"comparisons_multi_eq", `{{eq .env "dev" "prod"}}|{{eq .env "a" "b"}}|{{ne .env "dev"}}|{{lt "a" "b"}}|{{le 2 2}}|{{gt 3.5 2.5}}|{{ge -1 0}}`, baseVars},
		{"comparisons_nil_and_cross", `{{eq nil nil}}|{{eq . nil}}|{{eq "x" nil}}|{{eq nil "x"}}`, nil},
		{"comparisons_non_nil_map_nil", `{{eq . nil}}`, baseVars},
		{"comparisons_non_comparable_maps_err", `{{eq . .}}`, baseVars},
		{"comparisons_incompatible_err", `{{eq "1" 1}}`, baseVars},
		{"comparisons_lt_bool_err", `{{lt false true}}`, baseVars},
		{"comparisons_signed_unsigned", `{{lt -1 (index .word 0)}}|{{gt (index .word 0) -1}}|{{eq -1 (index .word 0)}}`, baseVars},
		{"number_literals", `{{printf "%T:%v %T:%v %T:%v %T:%v" 42 42 0x10 0x10 1.5 1.5 1+2i 1+2i}}`, baseVars},
		{"char_literal", `{{printf "%T:%v" 'A' 'A'}}`, baseVars},
		{"standalone_nil_err", `{{nil}}`, baseVars},
		{"non_func_with_arg_err", `{{"hi" "there"}}`, baseVars},
		{"call_non_func_err", `{{call .env}}`, baseVars},
		{"parse_syntax_err", `{{if .env}}unclosed`, baseVars},
		{"template_bomb_small", `{{$s := printf "%64s" "x"}}{{$s}}{{$s}}`, baseVars},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stdOut, stdErr := runStdlibTemplate(tc.tmpl, tc.vars)
			var gotBuf bytes.Buffer
			gotErr := autotmpl.Render("playbook", tc.tmpl, tc.vars, &gotBuf, sentinel)

			if (stdErr != nil) != (gotErr != nil) {
				t.Fatalf("error mismatch:\n  tmpl: %q\n  stdlib err: %v (out=%q)\n  autotmpl err: %v (out=%q)",
					tc.tmpl, stdErr, stdOut, gotErr, gotBuf.String())
			}
			if gotErr != nil {
				if !errors.Is(gotErr, sentinel) {
					t.Fatalf("error %v does not wrap render sentinel", gotErr)
				}
				return
			}
			if gotBuf.String() != stdOut {
				t.Fatalf("output mismatch:\n  tmpl: %q\n  stdlib:   %q\n  autotmpl: %q", tc.tmpl, stdOut, gotBuf.String())
			}
		})
	}
}

func TestRenderDepthLimitAndWriterErrorPassthrough(t *testing.T) {
	t.Parallel()

	sentinel := domi18n.Sentinel(domi18n.KeyUCAutoTemplateRender)
	var buf bytes.Buffer
	err := autotmpl.Render("playbook", `{{define "r"}}{{template "r" .}}{{end}}{{template "r" .}}`, map[string]string{}, &buf, sentinel)
	if !errors.Is(err, sentinel) {
		t.Fatalf("recursive template expected sentinel error, got: %v", err)
	}

	writeErr := domi18n.Sentinel(domi18n.KeyCommonInvalidArgument)
	err = autotmpl.Render("playbook", `hello {{.a}}`, map[string]string{"a": "world"}, failingWriter{err: writeErr}, sentinel)
	if !errors.Is(err, writeErr) {
		t.Fatalf("writer error should pass through directly, got: %v", err)
	}
}

func runStdlibTemplate(tmplText string, vars map[string]string) (string, error) {
	parsed, err := template.New("playbook").Option("missingkey=error").Parse(tmplText)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := parsed.Execute(&buf, vars); err != nil {
		return "", err
	}
	return buf.String(), nil
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }
