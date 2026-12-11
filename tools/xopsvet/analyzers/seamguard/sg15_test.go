package seamguard

import (
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func TestContainsANSISGR(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{name: "basic red", in: "\x1b[31m", want: true},
		{name: "reset", in: "\x1b[0m", want: true},
		{name: "bold red", in: "\x1b[1;31m", want: true},
		{name: "ansi256", in: "\x1b[38;5;117m", want: true},
		{name: "truecolor", in: "\x1b[38;2;1;2;3m", want: true},
		{name: "colon subparam", in: "\x1b[1:2m", want: true},
		{name: "colon curly underline", in: "\x1b[4:3m", want: true},
		{name: "colon ansi256", in: "\x1b[38:5:196m", want: true},
		{name: "colon truecolor", in: "\x1b[38:2::255:0:0m", want: true},
		{name: "empty sgr reset", in: "\x1b[m", want: true},
		{name: "octal esc", in: "\033[7m", want: true},
		{name: "unicode esc", in: "\u001b[1;4m", want: true},
		{name: "embedded in text", in: "prefix \x1b[32mOK\x1b[0m suffix", want: true},
		{name: "double esc recovery", in: "\x1b\x1b[31m", want: true},
		{name: "adjacent esc recovery", in: "\x1b[\x1b[31m", want: true},
		{name: "partial then valid sgr", in: "\x1b[31\x1b[0m", want: true},
		{name: "non-sgr followed by sgr", in: "\x1b[?25h\x1b[31m", want: true},

		{name: "show cursor", in: "\x1b[?25h", want: false},
		{name: "hide cursor", in: "\x1b[?25l", want: false},
		{name: "enable bracketed paste", in: "\x1b[?2004h", want: false},
		{name: "disable bracketed paste", in: "\x1b[?2004l", want: false},
		{name: "erase line", in: "\x1b[K", want: false},
		{name: "cr erase line", in: "\r\x1b[K", want: false},
		{name: "erase display", in: "\x1b[J", want: false},
		{name: "clear two lines", in: "\x1b[1A\r\x1b[J", want: false},
		{name: "clear screen and home", in: "\x1b[2J\x1b[H", want: false},
		{name: "cursor forward", in: "\x1b[3C", want: false},
		{name: "plain text", in: "plain text", want: false},
		{name: "empty", in: "", want: false},
		{name: "lone esc", in: "\x1b", want: false},
		{name: "csi prefix only", in: "\x1b[", want: false},
		{name: "unterminated sgr", in: "\x1b[31", want: false},
		{name: "unterminated multi sgr", in: "\x1b[31;1", want: false},
		{name: "private param ending with m", in: "\x1b[?25m", want: false},
		{name: "xterm modifyOtherKeys", in: "\x1b[>4;2m", want: false},
		{name: "osc title", in: "\x1b]0;title\x07", want: false},
		{name: "raw escaped backslash", in: `\x1b[31m`, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := containsANSISGR(tc.in); got != tc.want {
				t.Fatalf("containsANSISGR(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestSG15aRawANSISGR(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/extconst/extconst.go": strings.Join([]string{
			"package extconst",
			`const RawRed = "\x1b[31m"`,
			`const SafeCursor = "\x1b[?25h"`,
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/termstyle/styler.go": strings.Join([]string{
			"package termstyle",
			`const sgrReset = "\x1b[0m"`,
			`func Red(s string) string { return "\x1b[31m" + s + sgrReset }`,
			`func Rev() string { return "\x1b[" + "7m" }`,
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/badstyle/badstyle.go": strings.Join([]string{
			"package badstyle",
			`import "github.com/wentf9/xops-cli/core/extconst"`,
			`const escCSI = "\x1b["`,
			`const rawRed = "\x1b[31m" // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`const octalReset = "\033[0m" // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`const concatSGR = escCSI + "7m" // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`const localAlias = rawRed // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`const importedSGR = extconst.RawRed // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`const importedAlias = extconst.RawRed // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`const importedSafe = extconst.SafeCursor`,
			`const colonSGR = "\x1b[38:2::255:0:0m" // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`const showCursor = "\x1b[?25h"`,
			`const clearLine = "\r\x1b[K"`,
			`const clearTwo = "\x1b[1A\r\x1b[J"`,
			`const clearHome = "\x1b[2J\x1b[H"`,
			`const pasteOn = "\x1b[?2004h"`,
			`const rawBacktick = ` + "`\\x1b[31m`",
			`func retImported() string { return extconst.RawRed } // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`func retImportedSafe() string { return extconst.SafeCursor }`,
			"func use(runtimeVal string) {",
			"\t_ = \"\\x1b[31m\" // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = \"\\x1b[4:3m\" // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = \"\\x1b[\" + \"7m\" // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = \"\\x1b[31m\" + \"hello\" + \"\\x1b[0m\" // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = \"\\x1b[31m\" + runtimeVal // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = \"\\x1b[\" + \"32m\" + runtimeVal // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = string(\"\\x1b[36m\") // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = []byte(\"\\x1b[2m\") // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = max(\"a\", \"\\x1b[33m\") // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\tx := extconst.RawRed // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = x",
			"\t_ = extconst.RawRed + runtimeVal // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = []byte(extconst.RawRed) // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = map[string]string{\"r\": extconst.RawRed} // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = extconst.RawRed + \"hello\" // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = string(extconst.RawRed) // want `seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"\t_ = escCSI + runtimeVal",
			"\t_ = showCursor + clearLine + clearTwo + clearHome + pasteOn + rawBacktick + importedSafe + retImportedSafe()",
			"\t_, _, _, _, _, _, _ = rawRed, octalReset, concatSGR, localAlias, importedSGR, importedAlias, colonSGR",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/badstyle/badstyle_test.go": strings.Join([]string{
			"package badstyle",
			`import "testing"`,
			`func TestSkip(t *testing.T) { _ = "\x1b[31m" + "\033[0m" }`,
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/cmd/xops/main.go": strings.Join([]string{
			"package main",
			`func bad() string { return "\x1b[1;31m" } // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`func badConcat() string { return "\x1b[" + "32m" } // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			`func okCursor() string { return "\x1b[?25h" }`,
			"func main() { _, _, _ = bad(), badConcat(), okCursor() }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/cmd/xops/main_test.go": strings.Join([]string{
			"package main",
			`import "testing"`,
			`func TestMainSkip(t *testing.T) { _ = "\x1b[31m" }`,
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/badhost/badhost.go": strings.Join([]string{
			"package badhost",
			`func Bad() string { return "\x1b[33m" } // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/migrate/badmig/badmig.go": strings.Join([]string{
			"package badmig",
			`func Bad() string { return "\x1b[36m" } // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"",
		}, "\n"),
	}

	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatalf("WriteFiles failed: %v", err)
	}
	defer cleanup()

	analysistest.Run(
		t,
		dir,
		NewAnalyzer(),
		"github.com/wentf9/xops-cli/internal/termstyle",
		"github.com/wentf9/xops-cli/internal/entry/badstyle",
		"github.com/wentf9/xops-cli/cmd/xops",
		"github.com/wentf9/xops-cli/internal/host/badhost",
		"github.com/wentf9/xops-cli/internal/migrate/badmig",
	)
}

func TestSG15aAllowPkgsExemptsTermstyleEvenWithoutScope(t *testing.T) {
	rule := ruleSG15aRawANSISGR()
	rule.CallerScope = nil

	files := map[string]string{
		"github.com/wentf9/xops-cli/internal/termstyle/styler.go": strings.Join([]string{
			"package termstyle",
			`const reset = "\x1b[0m"`,
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/other/other.go": strings.Join([]string{
			"package other",
			`const bad = "\x1b[0m" // want ` + "`seamguard\\[SG-15a\\]: .*internal/termstyle\\.Styler`",
			"",
		}, "\n"),
	}

	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatalf("WriteFiles failed: %v", err)
	}
	defer cleanup()

	analysistest.Run(
		t,
		dir,
		newAnalyzerWithRules([]SeamRule{rule}),
		"github.com/wentf9/xops-cli/internal/termstyle",
		"github.com/wentf9/xops-cli/internal/other",
	)
}

func TestSG15bAdHocColorEnv(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/ports/ports.go": strings.Join([]string{
			"package ports",
			"type EnvPort interface {",
			"\tLookupEnv(key string) (string, bool)",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/sys/sys.go": strings.Join([]string{
			"package sys",
			`import "github.com/wentf9/xops-cli/core/ports"`,
			"type SystemEnv struct{}",
			`func (*SystemEnv) LookupEnv(key string) (string, bool) { return "", false }`,
			"type HomeAwareEnv struct{ base ports.EnvPort }",
			`func (e *HomeAwareEnv) LookupEnv(key string) (string, bool) { return e.base.LookupEnv(key) }`,
			"func DetectColorEnv(env ports.EnvPort) {",
			"\t_, _ = env.LookupEnv(\"NO_COLOR\")",
			"\t_, _ = env.LookupEnv(\"FORCE_COLOR\")",
			"\t_, _ = env.LookupEnv(\"CLICOLOR\")",
			"\t_, _ = env.LookupEnv(\"CLICOLOR_FORCE\")",
			"\t_, _ = env.LookupEnv(\"XOPS_COLOR\")",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/cmd/xops/main.go": strings.Join([]string{
			"package main",
			"import (",
			"\t\"github.com/wentf9/xops-cli/core/ports\"",
			"\t\"github.com/wentf9/xops-cli/internal/host/sys\"",
			")",
			`const noColorKey = "NO_COLOR"`,
			"func check(env ports.EnvPort, sysEnv *sys.SystemEnv, homeEnv *sys.HomeAwareEnv, dyn string) {",
			"\t_, _ = env.LookupEnv(\"NO_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"FORCE_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"CLICOLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"CLICOLOR_FORCE\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"XOPS_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"no_color\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(noColorKey) // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"XOPS_\" + \"COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = sysEnv.LookupEnv(\"FORCE_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = homeEnv.LookupEnv(\"NO_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"SHELL\")",
			"\t_, _ = env.LookupEnv(\"XOPS_HOME\")",
			"\t_, _ = env.LookupEnv(dyn)",
			"}",
			"func main() {}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/cmd/xops/main_test.go": strings.Join([]string{
			"package main",
			"import (",
			"\t\"testing\"",
			"\t\"github.com/wentf9/xops-cli/core/ports\"",
			")",
			`func TestSkip(t *testing.T) { var env ports.EnvPort; if env != nil { _, _ = env.LookupEnv("NO_COLOR") } }`,
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/badenv/badenv.go": strings.Join([]string{
			"package badenv",
			`import "github.com/wentf9/xops-cli/core/ports"`,
			"func Read(env ports.EnvPort) {",
			"\t_, _ = env.LookupEnv(\"NO_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"FORCE_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"XOPS_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"SHELL\")",
			"\t_, _ = env.LookupEnv(\"TERM\")",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/vault/badvault/badvault.go": strings.Join([]string{
			"package badvault",
			`import "github.com/wentf9/xops-cli/core/ports"`,
			"func Read(env ports.EnvPort) {",
			"\t_, _ = env.LookupEnv(\"NO_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"DBUS_SESSION_BUS_ADDRESS\")",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/migrate/badmig/badmig.go": strings.Join([]string{
			"package badmig",
			`import "github.com/wentf9/xops-cli/core/ports"`,
			"func Read(env ports.EnvPort) {",
			"\t_, _ = env.LookupEnv(\"XOPS_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"XOPS_HOME\")",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/usecase/badcoloruc/badcoloruc.go": strings.Join([]string{
			"package badcoloruc",
			`import "github.com/wentf9/xops-cli/core/ports"`,
			"func Read(env ports.EnvPort) {",
			"\t_, _ = env.LookupEnv(\"NO_COLOR\") // want `seamguard\\[SG-15b\\]: .*internal/host/sys\\.DetectColorEnv / PrepareConsoleColor`",
			"\t_, _ = env.LookupEnv(\"HOME\")",
			"}",
			"",
		}, "\n"),
	}

	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatalf("WriteFiles failed: %v", err)
	}
	defer cleanup()

	analysistest.Run(
		t,
		dir,
		NewAnalyzer(),
		"github.com/wentf9/xops-cli/internal/host/sys",
		"github.com/wentf9/xops-cli/cmd/xops",
		"github.com/wentf9/xops-cli/internal/entry/badenv",
		"github.com/wentf9/xops-cli/internal/host/vault/badvault",
		"github.com/wentf9/xops-cli/internal/migrate/badmig",
		"github.com/wentf9/xops-cli/core/internal/usecase/badcoloruc",
	)
}
