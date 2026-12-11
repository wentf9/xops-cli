package seamguard

import (
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func TestSG17MCPNoRememberTarget(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/internal/usecase/inventory/inv.go": strings.Join([]string{
			"package inventory",
			"type RememberTargetRequest struct{}",
			"type RememberTargetResult struct{}",
			"type Service struct{}",
			"func (*Service) RememberTarget(RememberTargetRequest) RememberTargetResult { return RememberTargetResult{} }",
			"func (*Service) BuildRememberTargetGraph() {}",
			"func (*Service) ResolveTarget() {}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/engine/engine.go": strings.Join([]string{
			"package engine",
			"type RememberTargetRequest struct{}",
			"type RememberTargetResult struct{}",
			"type InventoryFacade struct{}",
			"type SessionFacade struct{}",
			"type Engine struct{ inv InventoryFacade; sess SessionFacade }",
			"func (e *Engine) Inventory() *InventoryFacade { return &e.inv }",
			"func (e *Engine) Session() *SessionFacade { return &e.sess }",
			"func (*InventoryFacade) RememberTarget(RememberTargetRequest) RememberTargetResult { return RememberTargetResult{} }",
			"func (*SessionFacade) ResolveTarget() {}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/mcpcmd/mcp.go": strings.Join([]string{
			"package mcpcmd",
			`import "github.com/wentf9/xops-cli/core/engine"`,
			"func bad(eng *engine.Engine) {",
			"\tvar req engine.RememberTargetRequest // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tvar res engine.RememberTargetResult // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tres = eng.Inventory().RememberTarget(req) // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tfn := eng.Inventory().RememberTarget // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tmexpr := (*engine.InventoryFacade).RememberTarget // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\teng.Session().ResolveTarget()",
			"\t_, _, _ = res, fn, mexpr",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/mcpcmd/mcp_test.go": strings.Join([]string{
			"package mcpcmd",
			"import (",
			"\t\"testing\"",
			"\t\"github.com/wentf9/xops-cli/core/engine\"",
			")",
			"func TestExempt(t *testing.T) { var e *engine.Engine; if e != nil { _ = e.Inventory().RememberTarget(engine.RememberTargetRequest{}) } }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/tools.go": strings.Join([]string{
			"package tools",
			`import ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"`,
			"func bad(svc *ucinv.Service) {",
			"\tvar req ucinv.RememberTargetRequest // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tvar res ucinv.RememberTargetResult // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tres = svc.RememberTarget(req) // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tsvc.BuildRememberTargetGraph() // want `seamguard\\[SG-17\\]: .*RememberTarget`",
			"\tsvc.ResolveTarget()",
			"\t_ = res",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/ok.go": strings.Join([]string{
			"package cmdssh",
			`import "github.com/wentf9/xops-cli/core/engine"`,
			"func ok(eng *engine.Engine) {",
			"\tvar req engine.RememberTargetRequest",
			"\t_ = eng.Inventory().RememberTarget(req)",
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
		"github.com/wentf9/xops-cli/internal/entry/mcpcmd",
		"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools",
		"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh",
	)
}

func TestSG18DNSNoImplicitOperatorReadFS(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/ports/ports.go": strings.Join([]string{
			"package ports",
			"type OperatorReadFS interface{ Read() }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/osfs/osfs.go": strings.Join([]string{
			"package osfs",
			"type OperatorFS struct{}",
			"func (*OperatorFS) Read() {}",
			"func NewOperatorReadFS() *OperatorFS { return &OperatorFS{} }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/sys/dns/dns.go": strings.Join([]string{
			"package dns",
			"import (",
			"\t\"github.com/wentf9/xops-cli/core/osfs\"",
			"\t\"github.com/wentf9/xops-cli/core/ports\"",
			")",
			"func use(op ports.OperatorReadFS) {",
			"\t_ = op",
			"\t_ = osfs.NewOperatorReadFS() // want `seamguard\\[SG-18\\]: .*dns\\.Spec\\.OperatorFS`",
			"\tfn := osfs.NewOperatorReadFS // want `seamguard\\[SG-18\\]: .*dns\\.Spec\\.OperatorFS`",
			"\tvar concrete *osfs.OperatorFS // want `seamguard\\[SG-18\\]: .*dns\\.Spec\\.OperatorFS`",
			"\t_, _ = fn, concrete",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/sys/dns/dns_test.go": strings.Join([]string{
			"package dns",
			"import (",
			"\t\"testing\"",
			"\t\"github.com/wentf9/xops-cli/core/osfs\"",
			")",
			"func TestExempt(t *testing.T) { _ = osfs.NewOperatorReadFS() }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/host/sys/interact/ok.go": strings.Join([]string{
			"package interact",
			`import "github.com/wentf9/xops-cli/core/osfs"`,
			"func ok() { _ = osfs.NewOperatorReadFS() }",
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
		"github.com/wentf9/xops-cli/internal/host/sys/dns",
		"github.com/wentf9/xops-cli/internal/host/sys/interact",
	)
}

func TestSG19TUINoDirScanInterface(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/internal/entry/sftpshell/shell.go": strings.Join([]string{
			"package sftpshell",
			"type LocalFS interface {",
			"\tReadDir(string) ([]string, error)",
			"\tListDir(string) ([]string, error)",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/tui/tui.go": strings.Join([]string{
			"package tui",
			`import "github.com/wentf9/xops-cli/internal/entry/sftpshell"`,
			"type GoodClient interface {",
			"\tStreamLogs() error",
			"\tListDockerContainers() ([]string, error)",
			"}",
			"type BadClient interface {",
			"\tReadDir(string) ([]string, error) // want `seamguard\\[SG-19\\]: .*DockerContainerClient`",
			"\tListDir(string) ([]string, error) // want `seamguard\\[SG-19\\]: .*DockerContainerClient`",
			"\tListRemoteDir(string) ([]string, error) // want `seamguard\\[SG-19\\]: .*DockerContainerClient`",
			"}",
			"type BadEmbedded interface {",
			"\tsftpshell.LocalFS // want `seamguard\\[SG-19\\]: .*DockerContainerClient`",
			"}",
			"func inlineBad(x any) {",
			"\t_, _ = x.(interface{ ReadDir(string) ([]string, error) }) // want `seamguard\\[SG-19\\]: .*DockerContainerClient`",
			"}",
			"func genericOK[T interface{ String() string }](v T) string { return v.String() }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform/sub.go": strings.Join([]string{
			"package tuiform",
			"type SubBad interface {",
			"\tListDir(string) error // want `seamguard\\[SG-19\\]: .*DockerContainerClient`",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/internal/entry/tui/tui_test.go": strings.Join([]string{
			"package tui",
			`import "testing"`,
			"type testDirIface interface { ReadDir(string) error }",
			"func TestExempt(t *testing.T) { var _ testDirIface }",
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
		"github.com/wentf9/xops-cli/internal/entry/sftpshell",
		"github.com/wentf9/xops-cli/internal/entry/tui",
		"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform",
	)
}

func TestSG20EngineNoSecondAuditDispatcher(t *testing.T) {
	files := map[string]string{
		"github.com/wentf9/xops-cli/core/events/audit.go": strings.Join([]string{
			"package events",
			"type SystemBus struct{}",
			"type AuditDispatcherConfig struct{}",
			"type AuditDispatcher struct{}",
			"func NewAuditDispatcher(AuditDispatcherConfig) (*AuditDispatcher, error) { return &AuditDispatcher{}, nil }",
			"func okInEvents() { _, _ = NewAuditDispatcher(AuditDispatcherConfig{}) }",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/engine/engine.go": strings.Join([]string{
			"package engine",
			`import "github.com/wentf9/xops-cli/core/events"`,
			"func bad() {",
			"\tvar bus *events.SystemBus",
			"\tvar cfg events.AuditDispatcherConfig // want `seamguard\\[SG-20\\]: .*core/internal/gate\\.Gate`",
			"\tvar disp *events.AuditDispatcher // want `seamguard\\[SG-20\\]: .*core/internal/gate\\.Gate`",
			"\tdisp, _ = events.NewAuditDispatcher(cfg) // want `seamguard\\[SG-20\\]: .*core/internal/gate\\.Gate`",
			"\tfn := events.NewAuditDispatcher // want `seamguard\\[SG-20\\]: .*core/internal/gate\\.Gate`",
			"\t_, _, _ = bus, disp, fn",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/engine/internal/assembly/asm.go": strings.Join([]string{
			"package assembly",
			`import "github.com/wentf9/xops-cli/core/events"`,
			"func badSub() {",
			"\t_, _ = events.NewAuditDispatcher(events.AuditDispatcherConfig{}) // want `seamguard\\[SG-20\\]: .*core/internal/gate\\.Gate` `seamguard\\[SG-20\\]: .*core/internal/gate\\.Gate`",
			"}",
			"",
		}, "\n"),
		"github.com/wentf9/xops-cli/core/engine/engine_test.go": strings.Join([]string{
			"package engine",
			"import (",
			"\t\"testing\"",
			"\t\"github.com/wentf9/xops-cli/core/events\"",
			")",
			"func TestExempt(t *testing.T) { _, _ = events.NewAuditDispatcher(events.AuditDispatcherConfig{}) }",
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
		"github.com/wentf9/xops-cli/core/events",
		"github.com/wentf9/xops-cli/core/engine",
		"github.com/wentf9/xops-cli/core/engine/internal/assembly",
	)
}
