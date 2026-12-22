package main

import (
	"archive/zip"
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestE2E_ConfigImportXLSXAndProfileIdentityDecoupling(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupInitializedRootEnv(t)
	ctx := context.Background()

	// Seed shared identity + identity-bearing profile + jump-only profile.
	runMustSucceed(t, ctx, []string{"hosts", "identity", "add", "shared-pw-id", "--user", "deploy", "--auth-kind", "password"})
	runMustSucceed(t, ctx, []string{"hosts", "profile", "add", "prod-pw", "--identity", "shared-pw-id"})
	runMustSucceed(t, ctx, []string{"hosts", "profile", "add", "jump-only", "--tag", "eu"})
	runMustSucceed(t, ctx, []string{"hosts", "profile", "add", "next-prof", "--tag", "v2"})

	// Verify `config formats` includes xlsx.
	var fmtOut, fmtErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"config", "formats", "--json"}, strings.NewReader(""), &fmtOut, &fmtErr); code != 0 {
		t.Fatalf("config formats failed: code=%d stderr=%q", code, fmtErr.String())
	}
	if !strings.Contains(fmtOut.String(), `"xlsx"`) {
		t.Fatalf("config formats missing xlsx: %s", fmtOut.String())
	}

	// Build an .xlsx with preamble row, sparse cells, multi-sheet warning, and mismatched row user.
	srcDir := t.TempDir()
	xlsxFile := filepath.Join(srcDir, "fleet.xlsx")
	xlsxRaw := buildParityXLSXBytes(t, map[string][][]string{
		"Main": {
			{"Fleet Export 2026"},
			{"name", "addr", "port", "user", "tags"},
			{"web-pw", "192.0.2.10", "22.0", "root", "prod;web"},
		},
		"Extra": {
			{"name", "host"},
			{"aux-1", "192.0.2.20"},
		},
	}, []string{"Main", "Extra"})
	if err := os.WriteFile(xlsxFile, xlsxRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Import with --profile prod-pw: must drop shadowing ident-web-pw and warn on user diff.
	var impOut, impErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"--lang", "en", "config", "import", xlsxFile, "--sync", "--profile", "prod-pw", "--json",
	}, strings.NewReader(""), &impOut, &impErr); code != 0 {
		t.Fatalf("xlsx import --profile prod-pw failed: code=%d stderr=%q stdout=%q", code, impErr.String(), impOut.String())
	}
	assertXLSXImportWarnings(t, impOut.Bytes(), []string{
		"table_skipped_preamble_rows",
		"table_xlsx_multiple_sheets",
		"table_profile_identity_overrides_user",
	})
	assertNodeIdentityState(t, ctx, "web-pw", "", "shared-pw-id", []string{"prod-pw"})

	// Pure-jump profile with row user keeps fallback ident-web-jump.
	jumpXLSX := filepath.Join(srcDir, "jump.xlsx")
	jumpRaw := buildParityXLSXBytes(t, map[string][][]string{
		"S": {
			{"name", "host", "user", "profiles"},
			{"web-jump", "192.0.2.30", "ops", "jump-only"},
		},
	}, []string{"S"})
	if err := os.WriteFile(jumpXLSX, jumpRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	runMustSucceed(t, ctx, []string{"config", "import", jumpXLSX, "--sync"})
	assertNodeIdentityState(t, ctx, "web-jump", "ident-web-jump", "ident-web-jump", []string{"jump-only"})

	// Re-sync with empty profiles column preserves manual profiles; non-empty updates profiles.
	preserveRaw := buildParityXLSXBytes(t, map[string][][]string{
		"S": {
			{"name", "host", "user", "profiles"},
			{"web-jump", "192.0.2.30", "ops", ""},
		},
	}, []string{"S"})
	if err := os.WriteFile(jumpXLSX, preserveRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	runMustSucceed(t, ctx, []string{"config", "import", jumpXLSX, "--sync"})
	assertNodeIdentityState(t, ctx, "web-jump", "ident-web-jump", "ident-web-jump", []string{"jump-only"})

	updateRaw := buildParityXLSXBytes(t, map[string][][]string{
		"S": {
			{"name", "host", "user", "profiles"},
			{"web-jump", "192.0.2.30", "ops", "next-prof"},
		},
	}, []string{"S"})
	if err := os.WriteFile(jumpXLSX, updateRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	runMustSucceed(t, ctx, []string{"config", "import", jumpXLSX, "--sync"})
	assertNodeIdentityState(t, ctx, "web-jump", "ident-web-jump", "ident-web-jump", []string{"next-prof"})

	// Real Excel/WPS-style sparse .xlsx (trailing styled blanks, omitted optional cols,
	// empty t="s"/t="b" cells, and non-sheet ../customXml + External relationships).
	wpsFile := filepath.Join(srcDir, "wps_sparse.xlsx")
	wpsRaw := buildE2EXLSXEntries(t, map[string]string{
		"xl/workbook.xml": `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets><sheet name="Sheet1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships>` +
			`<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>` +
			`<Relationship Id="rId2" Target="../customXml/item1.xml"/>` +
			`<Relationship Id="rId3" Target="https://example.com" TargetMode="External"/></Relationships>`,
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData>` +
			`<row r="1">` +
			`<c r="A1" t="inlineStr"><is><t>name</t></is></c><c r="B1" t="inlineStr"><is><t>host</t></is></c>` +
			`<c r="C1" t="inlineStr"><is><t>port</t></is></c><c r="D1" t="inlineStr"><is><t>user</t></is></c>` +
			`<c r="E1" t="inlineStr"><is><t>tags</t></is></c><c r="F1" t="inlineStr"><is><t>description</t></is></c>` +
			`<c r="G1" s="1"/></row>` +
			`<row r="2">` +
			`<c r="A2" t="inlineStr"><is><t>wps-1</t></is></c><c r="B2" t="inlineStr"><is><t>192.0.2.40</t></is></c>` +
			`<c r="C2" t="n"><v>22</v></c><c r="D2" t="s" s="1"/><c r="E2" t="s"><v/></c><c r="F2" t="b"/></row>` +
			`</sheetData></worksheet>`,
	})
	if err := os.WriteFile(wpsFile, wpsRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	runMustSucceed(t, ctx, []string{"config", "import", wpsFile, "--profile", "prod-pw"})
	assertNodeIdentityState(t, ctx, "wps-1", "", "shared-pw-id", []string{"prod-pw"})

	// Legacy .xls file rejected cleanly with usage exit code 2.
	xlsFile := filepath.Join(srcDir, "old.xls")
	if err := os.WriteFile(xlsFile, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, 0o600); err != nil {
		t.Fatal(err)
	}
	var xlsOut, xlsErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"--lang", "en", "config", "import", xlsFile}, strings.NewReader(""), &xlsOut, &xlsErr); code != 2 {
		t.Fatalf("legacy .xls expected exit 2, got %d stderr=%q", code, xlsErr.String())
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func buildE2EXLSXEntries(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func runMustSucceed(t *testing.T, ctx context.Context, args []string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := runProcessWithContext(ctx, args, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("xops %v failed: code=%d stderr=%q stdout=%q", args, code, errBuf.String(), out.String())
	}
}

func assertXLSXImportWarnings(t *testing.T, raw []byte, wantCodes []string) {
	t.Helper()
	var doc struct {
		OK      bool `json:"ok"`
		Applied bool `json:"applied"`
		Report  struct {
			SourceFormat string `json:"source_format"`
			Warnings     []struct {
				Code string `json:"code"`
			} `json:"warnings"`
		} `json:"report"`
	}
	if err := jsonv2.Unmarshal(raw, &doc); err != nil || !doc.OK || !doc.Applied || doc.Report.SourceFormat != "xlsx" {
		t.Fatalf("unexpected xlsx import json: err=%v raw=%q", err, string(raw))
	}
	for _, want := range wantCodes {
		assertHasWarningCode(t, doc.Report.Warnings, want)
	}
}

func assertNodeIdentityState(t *testing.T, ctx context.Context, nodeID, wantDirectIdent, wantEffectiveIdent string, wantProfiles []string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"hosts", "node", "get", nodeID, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("hosts node get %s failed: code=%d stderr=%q", nodeID, code, errBuf.String())
	}
	var doc struct {
		Node struct {
			IdentityRef string   `json:"identity"`
			Profiles    []string `json:"profiles"`
		} `json:"node"`
	}
	if err := jsonv2.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal node get %s: %v raw=%q", nodeID, err, out.String())
	}
	if doc.Node.IdentityRef != wantDirectIdent {
		t.Fatalf("node %s identity_ref=%q, want %q (raw=%s)", nodeID, doc.Node.IdentityRef, wantDirectIdent, out.String())
	}
	if strings.Join(doc.Node.Profiles, ",") != strings.Join(wantProfiles, ",") {
		t.Fatalf("node %s profiles=%v, want %v", nodeID, doc.Node.Profiles, wantProfiles)
	}
	var listOut, listErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"hosts", "list", "--kind", "identities", "--json"}, strings.NewReader(""), &listOut, &listErr); code != 0 {
		t.Fatalf("hosts list identities failed: code=%d stderr=%q", code, listErr.String())
	}
	var idDoc struct {
		Identities []struct {
			ID string `json:"id"`
		} `json:"identities"`
	}
	if err := jsonv2.Unmarshal(listOut.Bytes(), &idDoc); err != nil {
		t.Fatalf("unmarshal identities list: %v raw=%q", err, listOut.String())
	}
	foundEff, foundShadow := false, false
	shadowID := "ident-" + nodeID
	for _, id := range idDoc.Identities {
		if id.ID == wantEffectiveIdent {
			foundEff = true
		}
		if id.ID == shadowID {
			foundShadow = true
		}
	}
	if !foundEff {
		t.Fatalf("node %s missing effective identity %q in identities list: %s", nodeID, wantEffectiveIdent, listOut.String())
	}
	if wantDirectIdent == "" && foundShadow {
		t.Fatalf("node %s should NOT have shadowing identity %q: %s", nodeID, shadowID, listOut.String())
	}
	var cardOut, cardErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"--lang", "en", "hosts", "get", nodeID}, strings.NewReader(""), &cardOut, &cardErr); code != 0 {
		t.Fatalf("hosts get %s failed: code=%d stderr=%q", nodeID, code, cardErr.String())
	}
	if !strings.Contains(cardOut.String(), wantEffectiveIdent) {
		t.Fatalf("node %s card missing effective identity %q:\n%s", nodeID, wantEffectiveIdent, cardOut.String())
	}
}
