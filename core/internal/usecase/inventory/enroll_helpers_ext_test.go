package inventory_test

import (
	"context"
	"io"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubEnrollCapImporter struct{}

func (stubEnrollCapImporter) Format() string { return "csv" }
func (stubEnrollCapImporter) Import(context.Context, string, io.Reader) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), nil
}
func (stubEnrollCapImporter) ImportFile(context.Context, pathalg.LocalSourcePath, ports.FileImportOptions) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), nil
}
func (stubEnrollCapImporter) ImportWithOptions(context.Context, string, io.Reader, ports.TabularImportOptions) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), nil
}
func (stubEnrollCapImporter) ImportFileWithOptions(context.Context, pathalg.LocalSourcePath, ports.FileImportOptions, ports.TabularImportOptions) (inventory.ImportBundle, error) {
	return algebraic.Zero[inventory.ImportBundle](), nil
}
func (stubEnrollCapImporter) ImportWithPasswordEnroll(context.Context, string, io.Reader, ports.TabularImportOptions) (ports.PasswordEnrollmentPayload, error) {
	return ports.PasswordEnrollmentPayload{}, nil
}
func (stubEnrollCapImporter) ImportFileWithPasswordEnroll(context.Context, pathalg.LocalSourcePath, ports.FileImportOptions, ports.TabularImportOptions) (ports.PasswordEnrollmentPayload, error) {
	return ports.PasswordEnrollmentPayload{}, nil
}

func TestForMCPSandbox_StripsPasswordEnrollImporterAndSetsStrictFlag(t *testing.T) {
	defer goleak.VerifyNone(t)
	st, err := sim.NewSimInventoryStore(inventory.EmptyGraph())
	if err != nil {
		t.Fatal(err)
	}
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:     st,
		Importers: []ports.FormatImporter{stubEnrollCapImporter{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	baseCfg := svc.EnrollImportConfig()
	if baseCfg.StrictAgentOrMCP {
		t.Fatal("default service must not mark StrictAgentOrMCP=true")
	}
	if _, ok := baseCfg.Importers["csv"].(ports.PasswordEnrollFormatImporter); !ok {
		t.Fatal("default service must preserve PasswordEnrollFormatImporter")
	}

	mcpSvc := svc.ForMCPSandbox()
	mcpCfg := mcpSvc.EnrollImportConfig()
	if !mcpCfg.StrictAgentOrMCP {
		t.Fatal("ForMCPSandbox must set StrictAgentOrMCP=true")
	}
	if _, ok := mcpCfg.Importers["csv"].(ports.PasswordEnrollFormatImporter); ok {
		t.Fatal("ForMCPSandbox must strip PasswordEnrollFormatImporter")
	}

	var zeroSvc ucinv.Service
	if !zeroSvc.EnrollImportConfig().StrictAgentOrMCP {
		t.Fatal("zero-value inventory Service must fail closed with StrictAgentOrMCP=true")
	}
}
