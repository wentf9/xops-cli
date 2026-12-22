//go:build e2e

package main_test

import (
	"archive/zip"
	"bytes"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestImportPasswordClosedLoopE2E_CompiledBinary(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "")
	iso := newBlankIsolatedOwnerOnlyEnv(t)
	env := mergeEnv(iso.env, map[string]string{
		"NO_COLOR":                 "1",
		"DBUS_SESSION_BUS_ADDRESS": "",
	})
	xopsNative := filepath.FromSlash(iso.xopsHome.String())

	// 1. Initialize offline key_file vault with the real compiled binary.
	outInit, errInit, codeInit, err := runCompiledXops(binPath, env, strings.NewReader(""), "init", "--store", "offline", "--unlock", "key_file", "--json")
	if err != nil || codeInit != 0 || errInit != "" {
		t.Fatalf("xops init failed: code=%d err=%v stdout=%q stderr=%q", codeInit, err, outInit, errInit)
	}

	// 2. Import GBK CSV with addr alias and an extra column using --ignore-unknown-columns.
	srcDir := t.TempDir()
	gbkPath := filepath.Join(srcDir, "fleet_gbk.csv")
	// GBK-encoded bytes for: "名称,addr,端口,用户名,标签,额外列\ngbk-web,192.0.2.10,22,ops,legacy,dropme\n"
	gbkRaw := []byte{
		0xc3, 0xfb, 0xb3, 0xc6, 0x2c, 0x61, 0x64, 0x64, 0x72, 0x2c, 0xb6, 0xcb, 0xbf, 0xda, 0x2c, 0xd3,
		0xc3, 0xbb, 0xa7, 0xc3, 0xfb, 0x2c, 0xb1, 0xea, 0xc7, 0xa9, 0x2c, 0xb6, 0xee, 0xcd, 0xe2, 0xc1,
		0xd0, 0x0a, 0x67, 0x62, 0x6b, 0x2d, 0x77, 0x65, 0x62, 0x2c, 0x31, 0x39, 0x32, 0x2e, 0x30, 0x2e,
		0x32, 0x2e, 0x31, 0x30, 0x2c, 0x32, 0x32, 0x2c, 0x6f, 0x70, 0x73, 0x2c, 0x6c, 0x65, 0x67, 0x61,
		0x63, 0x79, 0x2c, 0x64, 0x72, 0x6f, 0x70, 0x6d, 0x65, 0x0a,
	}
	if err := os.WriteFile(gbkPath, gbkRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	outGBK, errGBK, codeGBK, err := runCompiledXops(
		binPath, env, strings.NewReader(""), "--lang", "en", "config", "import", gbkPath, "--ignore-unknown-columns", "--json",
	)
	if err != nil || codeGBK != 0 {
		t.Fatalf("gbk csv import failed: code=%d err=%v stdout=%q stderr=%q", codeGBK, err, outGBK, errGBK)
	}
	assertImportWarningsPresent(t, outGBK, "table_transcoded_encoding", "table_ignored_columns")

	// 3. Plan & apply .xlsx password enrollment; verify zero plaintext in output, config.yaml, and audit logs.
	const secretPW = "Sup3rS3cret!E2E-Bin-99"
	xlsxPath := filepath.Join(srcDir, "secrets.xlsx")
	xlsxRaw := buildCompiledE2EXLSX(t, "Main", [][]string{
		{"name", "host", "user", "password"},
		{"xlsx-pw", "192.0.2.20", "admin", secretPW},
	})
	if err := os.WriteFile(xlsxPath, xlsxRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	outPlan, errPlan, codePlan, err := runCompiledXops(
		binPath, env, strings.NewReader(""), "--lang", "en", "config", "import", xlsxPath, "--enroll-passwords", "--plan", "--json",
	)
	if err != nil || codePlan != 0 {
		t.Fatalf("xlsx enroll --plan failed: code=%d err=%v stdout=%q stderr=%q", codePlan, err, outPlan, errPlan)
	}
	assertNoSecretLeak(t, "plan", outPlan+errPlan, secretPW)
	assertEnrollBinaryJSON(t, outPlan, false, 1, 0)

	outApply, errApply, codeApply, err := runCompiledXops(
		binPath, env, strings.NewReader(""), "--lang", "en", "config", "import", xlsxPath, "--enroll-passwords", "--json",
	)
	if err != nil || codeApply != 0 {
		t.Fatalf("xlsx enroll apply failed: code=%d err=%v stdout=%q stderr=%q", codeApply, err, outApply, errApply)
	}
	assertNoSecretLeak(t, "apply", outApply+errApply, secretPW)
	assertEnrollBinaryJSON(t, outApply, true, 1, 1)
	if strings.TrimSpace(errApply) == "" {
		t.Fatal("live file password enrollment must emit cleanup hint on stderr")
	}
	assertDiskZeroPlaintext(t, xopsNative, secretPW)

	// 4. Create profile with shared identity and attach via --tag --clear-identity, pruning orphan ident-gbk-web.
	assertProfileAttachAndOrphanPrune(t, binPath, env)
	assertOptionalRunDirClean(t, iso.xopsHome.String())
}

func assertProfileAttachAndOrphanPrune(t *testing.T, binPath string, env []string) {
	t.Helper()
	for _, args := range [][]string{
		{"hosts", "identity", "add", "shared-pw-id", "--user", "deploy", "--auth-kind", "password"},
		{"hosts", "profile", "add", "prof-pw", "--identity", "shared-pw-id"},
	} {
		if out, se, code, rErr := runCompiledXops(binPath, env, strings.NewReader(""), args...); rErr != nil || code != 0 {
			t.Fatalf("xops %v failed: code=%d err=%v stdout=%q stderr=%q", args, code, rErr, out, se)
		}
	}
	outAttach, errAttach, codeAttach, err := runCompiledXops(
		binPath, env, strings.NewReader(""), "--lang", "en", "hosts", "profile", "attach", "prof-pw", "--tag", "legacy", "--clear-identity", "--json",
	)
	if err != nil || codeAttach != 0 {
		t.Fatalf("hosts profile attach failed: code=%d err=%v stdout=%q stderr=%q", codeAttach, err, outAttach, errAttach)
	}
	var attachDoc struct {
		OK               bool     `json:"ok"`
		PrunedIdentities []string `json:"pruned_identities"`
	}
	if uErr := jsonv2.Unmarshal([]byte(outAttach), &attachDoc); uErr != nil || !attachDoc.OK || !slices.Contains(attachDoc.PrunedIdentities, "ident-gbk-web") {
		t.Fatalf("expected ident-gbk-web pruned on attach --clear-identity: err=%v raw=%q", uErr, outAttach)
	}

	outNode, errNode, codeNode, err := runCompiledXops(binPath, env, strings.NewReader(""), "hosts", "node", "get", "gbk-web", "--json")
	if err != nil || codeNode != 0 {
		t.Fatalf("hosts node get gbk-web failed: code=%d err=%v stdout=%q stderr=%q", codeNode, err, outNode, errNode)
	}
	var nodeDoc struct {
		Node struct {
			Identity string   `json:"identity"`
			Profiles []string `json:"profiles"`
		} `json:"node"`
	}
	if uErr := jsonv2.Unmarshal([]byte(outNode), &nodeDoc); uErr != nil || nodeDoc.Node.Identity != "" || !slices.Equal(nodeDoc.Node.Profiles, []string{"prof-pw"}) {
		t.Fatalf("gbk-web identity/profiles mismatch: err=%v raw=%q", uErr, outNode)
	}

	outIDs, errIDs, codeIDs, err := runCompiledXops(binPath, env, strings.NewReader(""), "hosts", "list", "--kind", "identities", "--json")
	if err != nil || codeIDs != 0 {
		t.Fatalf("hosts list identities failed: code=%d err=%v stdout=%q stderr=%q", codeIDs, err, outIDs, errIDs)
	}
	if strings.Contains(outIDs, `"ident-gbk-web"`) || !strings.Contains(outIDs, `"ident-xlsx-pw"`) || !strings.Contains(outIDs, `"offline/`) {
		t.Fatalf("unexpected identities state after loop: %s", outIDs)
	}
}

func assertImportWarningsPresent(t *testing.T, raw string, wantCodes ...string) {
	t.Helper()
	var doc struct {
		OK      bool `json:"ok"`
		Applied bool `json:"applied"`
		Report  struct {
			Warnings []struct {
				Code string `json:"code"`
			} `json:"warnings"`
		} `json:"report"`
	}
	if err := jsonv2.Unmarshal([]byte(raw), &doc); err != nil || !doc.OK || !doc.Applied {
		t.Fatalf("unexpected import json: err=%v raw=%q", err, raw)
	}
	for _, want := range wantCodes {
		found := false
		for _, w := range doc.Report.Warnings {
			if w.Code == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing warning %q in %s", want, raw)
		}
	}
}

func assertEnrollBinaryJSON(t *testing.T, raw string, wantApplied bool, wantToEnroll, wantEnrolled int) {
	t.Helper()
	var doc struct {
		OK                bool `json:"ok"`
		Applied           bool `json:"applied"`
		PasswordsToEnroll int  `json:"passwords_to_enroll"`
		EnrolledPasswords int  `json:"enrolled_passwords"`
	}
	if err := jsonv2.Unmarshal([]byte(raw), &doc); err != nil || !doc.OK || doc.Applied != wantApplied ||
		doc.PasswordsToEnroll != wantToEnroll || doc.EnrolledPasswords != wantEnrolled {
		t.Fatalf("unexpected enroll json: err=%v doc=%+v raw=%q", err, doc, raw)
	}
}

func assertNoSecretLeak(t *testing.T, label, text, secretPW string) {
	t.Helper()
	if strings.Contains(text, secretPW) {
		t.Fatalf("%s leaked plaintext password", label)
	}
}

func assertDiskZeroPlaintext(t *testing.T, xopsNative, secretPW string) {
	t.Helper()
	cfgRaw, err := os.ReadFile(filepath.Join(xopsNative, "config.yaml"))
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	assertNoSecretLeak(t, "config.yaml", string(cfgRaw), secretPW)
	entries, err := os.ReadDir(filepath.Join(xopsNative, "audit"))
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, rErr := os.ReadFile(filepath.Join(xopsNative, "audit", e.Name()))
			if rErr == nil {
				assertNoSecretLeak(t, "audit/"+e.Name(), string(raw), secretPW)
			}
		}
	}
}

func buildCompiledE2EXLSX(t *testing.T, sheetName string, rows [][]string) []byte {
	t.Helper()
	var sheetXML strings.Builder
	sheetXML.WriteString(`<worksheet><sheetData>`)
	for rIdx, row := range rows {
		sheetXML.WriteString(`<row>`)
		for _, cell := range row {
			_ = rIdx
			sheetXML.WriteString(`<c t="inlineStr"><is><t>`)
			sheetXML.WriteString(strings.ReplaceAll(strings.ReplaceAll(cell, "&", "&amp;"), "<", "&lt;"))
			sheetXML.WriteString(`</t></is></c>`)
		}
		sheetXML.WriteString(`</row>`)
	}
	sheetXML.WriteString(`</sheetData></worksheet>`)

	entries := map[string]string{
		"xl/workbook.xml": `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets><sheet name="` + sheetName + `" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>`,
		"xl/worksheets/sheet1.xml":   sheetXML.String(),
	}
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
