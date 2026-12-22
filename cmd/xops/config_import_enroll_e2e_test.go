package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestE2E_ConfigImportEnrollPasswords_CSVAndXLSX(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_imp", "off_imp", "imp.key", map[string]string{
		"seed_keep": "seed-value",
	})
	cfgYAML := fmt.Sprintf(`version: 2
revision: 1
vault:
  default_store: off_imp
  stores:
    off_imp:
      kind: offline_aead
      path: vault_imp
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
inventory:
  known_stores: [off_imp]
`, kfPath)
	writeConfigYAML(t, xopsHome, cfgYAML)
	runMustSucceed(t, ctx, []string{"hosts", "identity", "add", "shared-id", "--user", "deploy", "--auth-kind", "agent"})

	srcDir := t.TempDir()
	secretA := "Sup3rS3cret!CSV-Alpha"
	secretB := "Sup3rS3cret!CSV-Beta-v2"
	secretX := "Sup3rS3cret!XLSX-Gamma"

	csvFile := filepath.Join(srcDir, "fleet.csv")
	csvContent := "name,host,user,password,identity\n" +
		"csv-pw," + "192.0.2.10,ops," + secretA + ",\n" +
		"csv-id," + "192.0.2.11,,,shared-id\n"
	if err := os.WriteFile(csvFile, []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default import without --enroll-passwords MUST reject password column.
	var defOut, defErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"--lang", "en", "config", "import", csvFile}, strings.NewReader(""), &defOut, &defErr); code == 0 {
		t.Fatalf("default import must reject password column, got exit 0 stdout=%q", defOut.String())
	}

	// --policy strict_agent MUST reject --enroll-passwords with exit 255.
	var saOut, saErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", csvFile, "--enroll-passwords", "--policy", "strict_agent",
	}, strings.NewReader(""), &saOut, &saErr); code != 255 {
		t.Fatalf("strict_agent enroll expected exit 255, got %d stderr=%q", code, saErr.String())
	}

	// --plan must report passwords_to_enroll=1 without applying or printing secret.
	var planOut, planErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", csvFile, "--enroll-passwords", "--plan", "--json",
	}, strings.NewReader(""), &planOut, &planErr); code != 0 {
		t.Fatalf("enroll --plan failed: code=%d stderr=%q stdout=%q", code, planErr.String(), planOut.String())
	}
	assertNoPlaintextLeak(t, "plan", planOut.String()+planErr.String(), secretA, secretB, secretX)
	assertEnrollJSONCounts(t, planOut.Bytes(), false, 1, 0, 0, 0)

	// Live apply CSV mixed table.
	var impOut, impErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", csvFile, "--enroll-passwords", "--sync", "--json",
	}, strings.NewReader(""), &impOut, &impErr); code != 0 {
		t.Fatalf("enroll apply failed: code=%d stderr=%q stdout=%q", code, impErr.String(), impOut.String())
	}
	assertNoPlaintextLeak(t, "csv_apply", impOut.String()+impErr.String(), secretA, secretB, secretX)
	assertEnrollJSONCounts(t, impOut.Bytes(), true, 1, 1, 0, 0)
	if impErr.Len() == 0 {
		t.Fatal("expected cleanup hint on stderr after live file enroll")
	}

	assertConfigAndLogsFreeOfSecrets(t, xopsHome, secretA, secretB, secretX)
	assertNodeUsesPasswordStore(t, ctx, "csv-pw", "ident-csv-pw", "off_imp")

	// --sync re-import unchanged: reuse old secret, applied=false.
	var reuseOut, reuseErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", csvFile, "--enroll-passwords", "--sync", "--json",
	}, strings.NewReader(""), &reuseOut, &reuseErr); code != 0 {
		t.Fatalf("enroll reuse failed: code=%d stderr=%q stdout=%q", code, reuseErr.String(), reuseOut.String())
	}
	assertNoPlaintextLeak(t, "csv_reuse", reuseOut.String()+reuseErr.String(), secretA, secretB, secretX)
	assertEnrollJSONCounts(t, reuseOut.Bytes(), false, 1, 0, 1, 0)

	// --sync with rotated password: enrolls new ref and GCs replaced old ref.
	rotatedContent := "name,host,user,password,identity\n" +
		"csv-pw,192.0.2.10,ops," + secretB + ",\n" +
		"csv-id,192.0.2.11,,,shared-id\n"
	if err := os.WriteFile(csvFile, []byte(rotatedContent), 0o600); err != nil {
		t.Fatal(err)
	}
	var rotOut, rotErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", csvFile, "--enroll-passwords", "--sync", "--json",
	}, strings.NewReader(""), &rotOut, &rotErr); code != 0 {
		t.Fatalf("enroll rotate failed: code=%d stderr=%q stdout=%q", code, rotErr.String(), rotOut.String())
	}
	assertNoPlaintextLeak(t, "csv_rotate", rotOut.String()+rotErr.String(), secretA, secretB, secretX)
	assertEnrollJSONCounts(t, rotOut.Bytes(), true, 1, 1, 0, 1)

	// XLSX enroll works end-to-end as well.
	xlsxFile := filepath.Join(srcDir, "fleet.xlsx")
	xlsxRaw := buildParityXLSXBytes(t, map[string][][]string{
		"Main": {
			{"name", "host", "user", "password"},
			{"xlsx-pw", "192.0.2.20", "admin", secretX},
		},
	}, []string{"Main"})
	if err := os.WriteFile(xlsxFile, xlsxRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	var xOut, xErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", xlsxFile, "--enroll-passwords", "--json",
	}, strings.NewReader(""), &xOut, &xErr); code != 0 {
		t.Fatalf("xlsx enroll failed: code=%d stderr=%q stdout=%q", code, xErr.String(), xOut.String())
	}
	assertNoPlaintextLeak(t, "xlsx_apply", xOut.String()+xErr.String(), secretA, secretB, secretX)
	assertEnrollJSONCounts(t, xOut.Bytes(), true, 1, 1, 0, 0)
	assertConfigAndLogsFreeOfSecrets(t, xopsHome, secretA, secretB, secretX)

	// Always-forbidden column still rejected even with --enroll-passwords.
	forbFile := filepath.Join(srcDir, "forb.csv")
	if err := os.WriteFile(forbFile, []byte("name,host,user,password,private_key\nbad,192.0.2.30,ops,pw,-----KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var forbOut, forbErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", forbFile, "--enroll-passwords",
	}, strings.NewReader(""), &forbOut, &forbErr); code == 0 {
		t.Fatalf("always-forbidden column must fail even with --enroll-passwords")
	}

	assertZeroRemainingLocks(t, xopsHome)
}

func assertEnrollJSONCounts(t *testing.T, raw []byte, wantApplied bool, wantToEnroll, wantEnrolled, wantReused, wantDeleted int) {
	t.Helper()
	var doc struct {
		OK                bool `json:"ok"`
		Applied           bool `json:"applied"`
		PasswordsToEnroll int  `json:"passwords_to_enroll"`
		EnrolledPasswords int  `json:"enrolled_passwords"`
		ReusedPasswords   int  `json:"reused_passwords"`
		OldSecretsDeleted int  `json:"old_secrets_deleted"`
	}
	if err := jsonv2.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal enroll json: %v raw=%q", err, string(raw))
	}
	if !doc.OK || doc.Applied != wantApplied || doc.PasswordsToEnroll != wantToEnroll ||
		doc.EnrolledPasswords != wantEnrolled || doc.ReusedPasswords != wantReused || doc.OldSecretsDeleted != wantDeleted {
		t.Fatalf("unexpected enroll json: %+v want=(applied=%v toEnroll=%d enrolled=%d reused=%d deleted=%d)",
			doc, wantApplied, wantToEnroll, wantEnrolled, wantReused, wantDeleted)
	}
}

func assertNoPlaintextLeak(t *testing.T, label, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Fatalf("%s leaked plaintext secret into output", label)
		}
	}
}

func assertConfigAndLogsFreeOfSecrets(t *testing.T, xopsHome interface{ String() string }, secrets ...string) {
	t.Helper()
	cfgRaw, err := os.ReadFile(filepath.Join(xopsHome.String(), "config.yaml"))
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	assertNoPlaintextLeak(t, "config.yaml", string(cfgRaw), secrets...)
	entries, err := os.ReadDir(filepath.Join(xopsHome.String(), "audit"))
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, rErr := os.ReadFile(filepath.Join(xopsHome.String(), "audit", e.Name()))
			if rErr == nil {
				assertNoPlaintextLeak(t, "audit/"+e.Name(), string(raw), secrets...)
			}
		}
	}
}

func assertNodeUsesPasswordStore(t *testing.T, ctx context.Context, nodeID, identID, storeName string) {
	t.Helper()
	var listOut, listErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"hosts", "list", "--kind", "identities", "--json"}, strings.NewReader(""), &listOut, &listErr); code != 0 {
		t.Fatalf("hosts list identities failed: code=%d stderr=%q", code, listErr.String())
	}
	raw := listOut.String()
	if !strings.Contains(raw, identID) || !strings.Contains(raw, storeName+"/") || !strings.Contains(raw, `"password"`) {
		t.Fatalf("node %s identity %s missing password_ref in store %s: %s", nodeID, identID, storeName, raw)
	}
}
