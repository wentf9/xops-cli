package autotmpl

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"text/template"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func TestRenderBoundedAgainstZeroByteCPUDoS(t *testing.T) {
	t.Parallel()
	sentinel := domi18n.Sentinel(domi18n.KeyUCAutoTemplateRender)

	t.Run("ZeroByteRangeLoop", func(t *testing.T) {
		t.Parallel()
		for _, tmpl := range []string{`{{range 200000}}{{end}}`, `{{range 9223372036854775807}}{{end}}`} {
			var buf bytes.Buffer
			err := Render("playbook", tmpl, map[string]string{}, &buf, sentinel)
			if !errors.Is(err, sentinel) {
				t.Fatalf("expected step-limit sentinel error for %q, got: %v", tmpl, err)
			}
		}
	})

	t.Run("ZeroByteDAGDefineBomb", func(t *testing.T) {
		t.Parallel()
		for _, levels := range []int{20, 35} {
			var b strings.Builder
			b.WriteString(`{{define "t0"}}{{end}}`)
			for i := 1; i <= levels; i++ {
				fmt.Fprintf(&b, `{{define "t%d"}}{{template "t%d"}}{{template "t%d"}}{{end}}`, i, i-1, i-1)
			}
			fmt.Fprintf(&b, `{{template "t%d"}}`, levels)
			var buf bytes.Buffer
			err := Render("playbook", b.String(), map[string]string{}, &buf, sentinel)
			if !errors.Is(err, sentinel) {
				t.Fatalf("expected step-limit sentinel error for 0-byte DAG bomb (2^%d calls), got: %v", levels, err)
			}
		}
	})
}

func TestRenderBoundedAgainstRAMAmplification(t *testing.T) {
	t.Parallel()
	sentinel := domi18n.Sentinel(domi18n.KeyUCAutoTemplateRender)

	cases := []struct {
		name string
		tmpl string
	}{
		{"printf_literal_width", `{{$s := printf "%999999999s" "x"}}`},
		{"printf_star_width", `{{$s := printf "%*s" 999999999 "x"}}`},
		{"printf_neg_star_width", `{{$s := printf "%*s" -999999999 "x"}}`},
		{"printf_literal_prec", `{{$s := printf "%.999999999f" 1.0}}`},
		{"printf_star_prec", `{{$s := printf "%.*f" 999999999 1.0}}`},
		{"printf_arg_reuse_fanout", `{{$s := printf "%600000s" "x"}}{{$x := printf "` + strings.Repeat("%[1]s", 32) + `" $s}}`},
		{"print_exponential_doubling", `{{$s := "0123456789abcdef"}}` + strings.Repeat(`{{$s = print $s $s}}`, 22)},
		{"println_exponential_doubling", `{{$s := "0123456789abcdef"}}` + strings.Repeat(`{{$s = println $s $s}}`, 22)},
		{"js_exponential_doubling", `{{$s := "\\\\\\\\\\\\\\\\"}}` + strings.Repeat(`{{$s = js $s}}`, 23)},
		{"html_multi_arg_amplification", `{{$s := printf "%600000s" "x"}}{{$h := html $s $s $s $s $s $s}}`},
		{"urlquery_multi_arg_amplification", `{{$s := printf "%600000s" "x"}}{{$u := urlquery $s $s $s $s $s $s $s $s $s $s}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			err := Render("playbook", tc.tmpl, map[string]string{}, &buf, sentinel)
			if !errors.Is(err, sentinel) {
				t.Fatalf("%s: expected bounded allocation error wrapping sentinel, got: %v", tc.name, err)
			}
		})
	}

	// Preserve playbook_ext_test.go:404 compatibility (printf "%600000s" "x" <= 1 MiB width cap).
	var okBuf bytes.Buffer
	if err := Render("playbook", `{{$s := printf "%600000s" "x"}}{{len $s}}`, map[string]string{}, &okBuf, sentinel); err != nil {
		t.Fatalf("600KB printf must stay allowed for limitedBufferWriter test, got err=%v", err)
	}
	if okBuf.String() != "600000" {
		t.Fatalf("len = %q, want 600000", okBuf.String())
	}
}

func TestRenderRangePreservesUint8TypeParityWithStdlib(t *testing.T) {
	t.Parallel()
	sentinel := domi18n.Sentinel(domi18n.KeyUCAutoTemplateRender)
	tmplText := `{{$b := index .raw 0}}{{range $i := $b}}{{printf "%T:%v," $i $i}}{{end}}`
	vars := map[string]string{"raw": "\x03"}

	parsed, err := template.New("playbook").Option("missingkey=error").Parse(tmplText)
	if err != nil {
		t.Fatalf("stdlib Parse: %v", err)
	}
	var stdBuf, gotBuf bytes.Buffer
	if err := parsed.Execute(&stdBuf, vars); err != nil {
		t.Fatalf("stdlib Execute: %v", err)
	}
	if err := Render("playbook", tmplText, vars, &gotBuf, sentinel); err != nil {
		t.Fatalf("autotmpl Render: %v", err)
	}
	if gotBuf.String() != stdBuf.String() {
		t.Fatalf("range uint8 mismatch:\n  stdlib:   %q\n  autotmpl: %q", stdBuf.String(), gotBuf.String())
	}
}

func TestIndexArgRejectsOutOfRangeUint64AndNegativeMaxVal(t *testing.T) {
	t.Parallel()
	st := &execState{renderErr: domi18n.Sentinel(domi18n.KeyUCAutoTemplateRender)}
	for _, tc := range []struct {
		name   string
		idx    any
		maxVal int
	}{
		{"uint64_max", uint64(math.MaxUint64), 4},
		{"uint64_above_int32", uint64(1 << 32), 4},
		{"uint64_zero_empty_str", uint64(0), -1},
		{"uint8_zero_empty_str", uint8(0), -1},
		{"int64_above_int32", int64(1 << 32), 4},
		{"int64_negative", int64(-1), 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := st.indexArg(tc.idx, tc.maxVal)
			if err == nil {
				t.Fatalf("indexArg(%T(%v), %d) = %d, want out-of-range error", tc.idx, tc.idx, tc.maxVal, got)
			}
			if strings.Contains(err.Error(), "range: -") && tc.name == "uint64_max" {
				t.Fatalf("uint64 error should not wrap negative: %v", err)
			}
		})
	}
}

func TestJSEscapeDELInvalidUTF8AndNonBMP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"ascii_del_0x7f", "a\x7fb", `a\u007Fb`},
		{"invalid_utf8_ff", "\xff", `\uFFFD`},
		{"invalid_utf8_mid", "a\x80\xc3b", `a\uFFFD\uFFFDb`},
		{"non_bmp_non_printable", "\U000E0001", `\uDB40\uDC01`},
		{"non_bmp_printable_emoji", "hi😀", "hi😀"},
		{"valid_utf8_replacement_rune", "\uFFFD", "\uFFFD"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := jsEscapeString(tc.in)
			if got != tc.want {
				t.Fatalf("jsEscapeString(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
