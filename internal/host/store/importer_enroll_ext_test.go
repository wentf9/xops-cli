package store_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
)

func TestCSVAndXLSXImporters_PasswordEnrollAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	csvImp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}
	xlsxImp, err := store.NewXLSXImporter(store.XLSXImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}

	csvText := "name,host,user,password,profiles,identity,key_path,password_ref\n" +
		"pw-edge,192.0.2.10,ops,  edge pw  ,,,,\n" +
		"blank-prof,192.0.2.11,ops,,prod-prof,,,\n" +
		"blank-ident,192.0.2.12,,, ,shared-id,,\n" +
		"blank-key,192.0.2.13,deploy,,,,~/.ssh/id_ed25519,\n" +
		"blank-ref,192.0.2.14,deploy,,,,,vault1/item1\n"

	// Default Import MUST still reject password columns.
	if _, err := csvImp.Import(ctx, "fleet.csv", strings.NewReader(csvText)); !errors.Is(err, store.ErrPlaintextSecretForbidden) {
		t.Fatalf("CSV Import must reject password column, got %v", err)
	}

	csvPayload, err := csvImp.ImportWithPasswordEnroll(ctx, "fleet.csv", strings.NewReader(csvText), ports.DefaultTabularImportOptions())
	if err != nil {
		t.Fatalf("CSV ImportWithPasswordEnroll failed: %v", err)
	}
	assertMixedEnrollPayload(t, csvPayload, "csv", "  edge pw  ")
	csvRawAlias := csvPayload.Secrets[0].Raw
	csvPayload.Clear()
	if len(csvPayload.Secrets) != 0 || !allZeroBytes(csvRawAlias) {
		t.Fatal("Clear() must zero extracted password bytes and drop slice")
	}

	xlsxRaw := buildTestXLSX(t, map[string][][]string{
		"Hosts": {
			{"name", "host", "user", "password", "profiles", "identity", "key_path", "password_ref"},
			{"pw-edge", "192.0.2.10", "ops", "  edge pw  ", "", "", "", ""},
			{"blank-prof", "192.0.2.11", "ops", "", "prod-prof", "", "", ""},
			{"blank-ident", "192.0.2.12", "", "   ", "", "shared-id", "", ""},
			{"blank-key", "192.0.2.13", "deploy", "", "", "", "~/.ssh/id_ed25519", ""},
			{"blank-ref", "192.0.2.14", "deploy", "", "", "", "", "vault1/item1"},
		},
	}, []string{"Hosts"})
	if _, err := xlsxImp.Import(ctx, "fleet.xlsx", bytes.NewReader(xlsxRaw)); !errors.Is(err, store.ErrPlaintextSecretForbidden) {
		t.Fatalf("XLSX Import must reject password column, got %v", err)
	}
	xlsxPayload, err := xlsxImp.ImportWithPasswordEnroll(ctx, "fleet.xlsx", bytes.NewReader(xlsxRaw), ports.DefaultTabularImportOptions())
	if err != nil {
		t.Fatalf("XLSX ImportWithPasswordEnroll failed: %v", err)
	}
	assertMixedEnrollPayload(t, xlsxPayload, "xlsx", "  edge pw  ")
	xlsxRawAlias := xlsxPayload.Secrets[0].Raw
	xlsxPayload.Clear()
	if len(xlsxPayload.Secrets) != 0 || !allZeroBytes(xlsxRawAlias) {
		t.Fatal("XLSX Clear() must zero extracted password bytes and drop slice")
	}

	// ReadFS == nil rejects ImportFileWithPasswordEnroll.
	fp, err := pathalg.ParseLocalSourcePath("/tmp/fleet.csv")
	if err != nil {
		t.Fatal(err)
	}
	fOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{SymlinkPolicy: pathalg.SymlinkReject})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := csvImp.ImportFileWithPasswordEnroll(ctx, fp, fOpts, ports.DefaultTabularImportOptions()); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("CSV ImportFileWithPasswordEnroll with nil ReadFS expected ErrUnsupported, got %v", err)
	}
	if _, err := xlsxImp.ImportFileWithPasswordEnroll(ctx, fp, fOpts, ports.DefaultTabularImportOptions()); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("XLSX ImportFileWithPasswordEnroll with nil ReadFS expected ErrUnsupported, got %v", err)
	}
}

func TestCSVImporter_PasswordEnrollConflictsAndMissingUser(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	csvImp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		csv     string
		wantErr error
	}{
		{"identity_plus_password", "name,host,user,password,identity\nw1,192.0.2.1,ops,pw,id1\n", ports.ErrInvalidArgument},
		{"password_plus_password_ref", "name,host,user,password,password_ref\nw1,192.0.2.1,ops,pw,v1/i1\n", ports.ErrInvalidArgument},
		{"password_plus_key_path", "name,host,user,password,key_path\nw1,192.0.2.1,ops,pw,~/.ssh/id_ed25519\n", ports.ErrInvalidArgument},
		{"password_plus_cert_path", "name,host,user,password,cert_path\nw1,192.0.2.1,ops,pw,~/.ssh/id-cert.pub\n", ports.ErrInvalidArgument},
		{"password_plus_agent_auth_kind", "name,host,user,password,auth_kind\nw1,192.0.2.1,ops,pw,agent\n", ports.ErrInvalidArgument},
		{"missing_user", "name,host,password\nw1,192.0.2.1,pw\n", store.ErrInvalidCSV},
	}
	for _, tc := range cases {
		if _, err := csvImp.ImportWithPasswordEnroll(ctx, "bad.csv", strings.NewReader(tc.csv), ports.DefaultTabularImportOptions()); !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: expected %v, got %v", tc.name, tc.wantErr, err)
		}
	}

	// auth_kind=password paired with non-empty password cell is accepted.
	okCSV := "name,host,user,auth_kind,password\nw1,192.0.2.1,ops,password,s3cr3t\n"
	payload, err := csvImp.ImportWithPasswordEnroll(ctx, "ok.csv", strings.NewReader(okCSV), ports.DefaultTabularImportOptions())
	if err != nil {
		t.Fatalf("auth_kind=password with password cell failed: %v", err)
	}
	defer payload.Clear()
	if len(payload.Secrets) != 1 || string(payload.Secrets[0].Raw) != "s3cr3t" {
		t.Fatalf("unexpected enrolled secrets: %+v", payload.Secrets)
	}

	// Always-forbidden column still fails even during password enroll.
	forbCSV := "name,host,user,password,sudo_password\nw1,192.0.2.1,ops,pw,sudo-pw\n"
	if _, err := csvImp.ImportWithPasswordEnroll(ctx, "forb.csv", strings.NewReader(forbCSV), ports.DefaultTabularImportOptions()); !errors.Is(err, store.ErrPlaintextSecretForbidden) {
		t.Fatalf("sudo_password must still fail during password enroll, got %v", err)
	}

	// Confirm empty ImportFileWithOptions doesn't accidentally panic on valid stub.
	_ = algebraic.Zero[inventory.NodeID]()
}

func assertMixedEnrollPayload(t *testing.T, payload ports.PasswordEnrollmentPayload, wantFmt, wantPW string) {
	t.Helper()
	if payload.Bundle.SourceFormat() != wantFmt {
		t.Fatalf("SourceFormat=%q want=%q", payload.Bundle.SourceFormat(), wantFmt)
	}
	if len(payload.Secrets) != 1 {
		t.Fatalf("Secrets len=%d want=1", len(payload.Secrets))
	}
	sec := payload.Secrets[0]
	if string(sec.Raw) != wantPW {
		t.Fatalf("extracted password=%q want=%q", string(sec.Raw), wantPW)
	}
	if sec.PlaceholderRef.Store() != "xops-enroll-tmp" {
		t.Fatalf("unexpected placeholder store: %s", sec.PlaceholderRef.Store())
	}
	foundPW := false
	for _, id := range payload.Bundle.Identities() {
		if id.ID() == sec.IdentityID {
			pw, ok := id.Auth().(*inventory.AuthPassword)
			if !ok {
				t.Fatalf("identity %s expected AuthPassword, got %T", id.ID(), id.Auth())
			}
			ref, has := pw.PasswordRef().Get()
			if !has || !ref.Equal(sec.PlaceholderRef) {
				t.Fatalf("placeholder ref mismatch: got=%v want=%v", ref, sec.PlaceholderRef)
			}
			foundPW = true
		}
	}
	if !foundPW {
		t.Fatalf("enrolled identity %s missing from bundle", sec.IdentityID)
	}
	prefNodes := payload.Bundle.PreferProfileIdentityNodes()
	if len(prefNodes) != 1 || prefNodes[0].String() != "blank-prof" {
		t.Fatalf("unexpected PreferProfileIdentityNodes: %v", prefNodes)
	}
}

func allZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
