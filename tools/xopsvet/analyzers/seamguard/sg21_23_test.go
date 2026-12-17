package seamguard

import (
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func TestSG21StoreNoRawAppendLine(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/ports/fs.go": strings.Join([]string{
			"package ports",
			"type RootHandle interface {",
			"\tAppendLine(name string, data []byte) error",
			"\tAppendLineExisting(name string, data []byte) error",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/store/wal.go": strings.Join([]string{
			"package store",
			`import "github.com/wentf9/xops-cli/core/ports"`,
			"func writeWAL(h ports.RootHandle) error {",
			"\t_ = h.AppendLine(\"g1.wal\", nil) // want `seamguard\\[SG-21\\]: .*AppendLineExisting`",
			"\tfn := h.AppendLine // want `seamguard\\[SG-21\\]: .*AppendLineExisting`",
			"\t_ = fn",
			"\tmexpr := (ports.RootHandle).AppendLine // want `seamguard\\[SG-21\\]: .*AppendLineExisting`",
			"\t_ = mexpr",
			"\treturn h.AppendLineExisting(\"g1.wal\", nil)",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/store/wal_test.go": strings.Join([]string{
			"package store",
			"import (",
			"\t\"testing\"",
			"\t\"github.com/wentf9/xops-cli/core/ports\"",
			")",
			"func TestExempt(t *testing.T) { var h ports.RootHandle; if h != nil { _ = h.AppendLine(\"x\", nil) } }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/audit/ok.go": strings.Join([]string{
			"package audit",
			`import "github.com/wentf9/xops-cli/core/ports"`,
			"func ok(h ports.RootHandle) error { return h.AppendLine(\"audit.log\", nil) }",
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
		"github.com/wentf9/xops-cli/internal/host/store",
		"github.com/wentf9/xops-cli/internal/host/audit",
	)
}

func TestSG22GateNoSelfMatchesBlockedCommands(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/internal/gate/gate.go": strings.Join([]string{
			"package gate",
			"type Policy struct{}",
			"func (Policy) MatchesBlockedCommands([]string) bool { return false }",
			"type Gate struct{ policy Policy }",
			"type Authorizer interface { MatchesBlockedCommands([]string) bool }",
			"func (g *Gate) MatchesBlockedCommands(cmds []string) bool { return g.policy.MatchesBlockedCommands(cmds) }",
			"func (g *Gate) bad(cmds []string) bool {",
			"\treturn g.MatchesBlockedCommands(cmds) // want `seamguard\\[SG-22\\]: .*g\\.policy\\.MatchesBlockedCommands`",
			"}",
			"func (g *Gate) good(cmds []string) bool { return g.policy.MatchesBlockedCommands(cmds) }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/gate/gate_test.go": strings.Join([]string{
			"package gate",
			`import "testing"`,
			"func TestExempt(t *testing.T) { var g Gate; _ = g.MatchesBlockedCommands(nil) }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/usecase/session/bad.go": strings.Join([]string{
			"package session",
			`import "github.com/wentf9/xops-cli/core/internal/gate"`,
			"func bad(g *gate.Gate) bool { return g.MatchesBlockedCommands(nil) } // want `seamguard\\[SG-22\\]: .*g\\.policy\\.MatchesBlockedCommands`",
			"func badAuth(a gate.Authorizer) bool { return a.MatchesBlockedCommands(nil) } // want `seamguard\\[SG-22\\]: .*g\\.policy\\.MatchesBlockedCommands`",
			"func badVal(a gate.Authorizer) any { return a.MatchesBlockedCommands } // want `seamguard\\[SG-22\\]: .*g\\.policy\\.MatchesBlockedCommands`",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/usecase/other/ok.go": strings.Join([]string{
			"package other",
			`import "github.com/wentf9/xops-cli/core/internal/gate"`,
			"func ok(g *gate.Gate) bool { return g.MatchesBlockedCommands(nil) }",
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
		"github.com/wentf9/xops-cli/core/internal/gate",
		"github.com/wentf9/xops-cli/core/internal/usecase/session",
		"github.com/wentf9/xops-cli/core/internal/usecase/other",
	)
}

func TestSG23MCPToolsNoRawErrGateHaltedReturn(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/internal/gate/err.go": strings.Join([]string{
			"package gate",
			`import "errors"`,
			`var ErrGateHalted = errors.New("halted")`,
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session/sess.go": strings.Join([]string{
			"package session",
			"import (",
			"\t\"context\"",
			"\t\"github.com/wentf9/xops-cli/core/internal/gate\"",
			")",
			"func GateHaltedOrClientCancelErr(context.Context) error { return gate.ErrGateHalted }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/tool.go": strings.Join([]string{
			"package tools",
			"import (",
			"\t\"context\"",
			"\t\"errors\"",
			"\t\"fmt\"",
			"\t\"github.com/wentf9/xops-cli/core/internal/gate\"",
			"\t\"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session\"",
			")",
			"func badRaw() error {",
			"\treturn gate.ErrGateHalted // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"}",
			"func badWrapped() error {",
			"\treturn fmt.Errorf(\"wrap: %w\", gate.ErrGateHalted) // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"}",
			"func badLocalAssign() error {",
			"\terr := gate.ErrGateHalted // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"\treturn err",
			"}",
			"func badReassign() error {",
			"\tvar err error",
			"\terr = gate.ErrGateHalted // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"\treturn err",
			"}",
			"func badVarInit() error {",
			"\tvar err = gate.ErrGateHalted // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"\treturn err",
			"}",
			"type ptrErr struct{ err error }",
			"func (*ptrErr) Error() string { return \"p\" }",
			"func pair(e error) (int, error) { return 0, e }",
			"func voidSink(error) {}",
			"func badTuple() (int, error) {",
			"\treturn pair(gate.ErrGateHalted) // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"}",
			"func badSlice() []error {",
			"\treturn []error{gate.ErrGateHalted} // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"}",
			"func badPtrRecv() error {",
			"\te := ptrErr{err: gate.ErrGateHalted} // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"\treturn &e",
			"}",
			"func badSend(ch chan error) {",
			"\tch <- gate.ErrGateHalted // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"}",
			"func badVoid() {",
			"\tvoidSink(gate.ErrGateHalted) // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"}",
			"func goodHelper(ctx context.Context) error {",
			"\treturn session.GateHaltedOrClientCancelErr(ctx)",
			"}",
			"func goodInspectBool(err error) bool {",
			"\treturn errors.Is(err, gate.ErrGateHalted)",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/nodeops/op.go": strings.Join([]string{
			"package nodeops",
			`import "github.com/wentf9/xops-cli/core/internal/gate"`,
			"func badSub() error {",
			"\treturn gate.ErrGateHalted // want `seamguard\\[SG-23\\]: .*GateHaltedOrClientCancelErr`",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/tool_test.go": strings.Join([]string{
			"package tools",
			"import (",
			"\t\"testing\"",
			"\t\"github.com/wentf9/xops-cli/core/internal/gate\"",
			")",
			"func TestExempt(t *testing.T) { _ = func() error { return gate.ErrGateHalted }() }",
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
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session",
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools",
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/nodeops",
	)
}
