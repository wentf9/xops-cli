package store_test

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func buildTestXLSX(t *testing.T, sheets map[string][][]string, order []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeEntry := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %q: %v", name, err)
		}
	}
	var wbSheets, rels strings.Builder
	for i, name := range order {
		idx := i + 1
		wbSheets.WriteString(`<sheet name="` + name + `" sheetId="` + string(rune('0'+idx)) + `" r:id="rId` + string(rune('0'+idx)) + `"/>`)
		rels.WriteString(`<Relationship Id="rId` + string(rune('0'+idx)) + `" Target="worksheets/sheet` + string(rune('0'+idx)) + `.xml"/>`)
		var ws strings.Builder
		ws.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
		for _, row := range sheets[name] {
			ws.WriteString(`<row>`)
			for _, cell := range row {
				ws.WriteString(`<c t="inlineStr"><is><t>` + cell + `</t></is></c>`)
			}
			ws.WriteString(`</row>`)
		}
		ws.WriteString(`</sheetData></worksheet>`)
		writeEntry("xl/worksheets/sheet"+string(rune('0'+idx))+".xml", ws.String())
	}
	writeEntry("xl/workbook.xml", `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`+wbSheets.String()+`</sheets></workbook>`)
	writeEntry("xl/_rels/workbook.xml.rels", `<Relationships>`+rels.String()+`</Relationships>`)
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestXLSXImporter_StreamFileIsolationAndMultiSheetWarning(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)

	raw := buildTestXLSX(t, map[string][][]string{
		"Main": {
			{"Fleet Export"},
			{"name", "addr", "port", "user", "profiles", "tags"},
			{"web-01", "192.0.2.10", "22.0", "", "prod-pw", "prod;web"},
		},
		"Other": {
			{"name", "host", "user"},
			{"aux-01", "192.0.2.20", "ops"},
		},
	}, []string{"Main", "Other"})

	// ReadFS == nil rejects ImportFile (MCP sandbox isolation).
	noFSImp, err := store.NewXLSXImporter(store.XLSXImporterSpec{})
	if err != nil {
		t.Fatalf("NewXLSXImporter: %v", err)
	}
	xlsxPath := filepath.Join(t.TempDir(), "fleet.xlsx")
	if err := os.WriteFile(xlsxPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fp, err := pathalg.ParseLocalSourcePath(xlsxPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noFSImp.ImportFile(ctx, fp, ports.DefaultFileImportOptions()); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("ReadFS==nil must reject ImportFile with ErrUnsupported, got %v", err)
	}
	var zeroImp *store.XLSXImporter
	if _, err := zeroImp.Import(ctx, "x.xlsx", bytes.NewReader(raw)); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil XLSXImporter must fail closed, got %v", err)
	}
	var zeroOpts ports.TabularImportOptions
	if _, err := noFSImp.ImportWithOptions(ctx, "x.xlsx", bytes.NewReader(raw), zeroOpts); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero TabularImportOptions must fail closed, got %v", err)
	}

	// Valid file import emits multi-sheet + preamble warnings.
	imp, err := store.NewXLSXImporter(store.XLSXImporterSpec{ReadFS: osfs.NewOperatorReadFS()})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := imp.ImportFile(ctx, fp, ports.DefaultFileImportOptions())
	if err != nil {
		t.Fatalf("ImportFile failed: %v", err)
	}
	if bundle.SourceFormat() != "xlsx" || len(bundle.Nodes()) != 1 || len(bundle.Identities()) != 0 {
		t.Fatalf("unexpected bundle: fmt=%q nodes=%d idents=%d", bundle.SourceFormat(), len(bundle.Nodes()), len(bundle.Identities()))
	}
	assertWarningCodeText(t, enLoc, zhLoc, bundle.Warnings(), "table_xlsx_multiple_sheets", "Other")
	assertWarningCodeText(t, enLoc, zhLoc, bundle.Warnings(), "table_skipped_preamble_rows", "1")

	// --sheet selects the second sheet without multi-sheet warning.
	sheetOpts, err := ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{Sheet: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	otherBundle, err := ports.ImportFileWithTabularOptions(ctx, imp, fp, ports.DefaultFileImportOptions(), sheetOpts)
	if err != nil || len(otherBundle.Nodes()) != 1 || otherBundle.Nodes()[0].ID().String() != "aux-01" {
		t.Fatalf("sheet=Other failed: err=%v nodes=%+v", err, otherBundle.Nodes())
	}
	for _, w := range otherBundle.Warnings() {
		if w.Code() == "table_xlsx_multiple_sheets" {
			t.Fatalf("unexpected multi-sheet warning when --sheet was explicit: %+v", w)
		}
	}

	// OLE2 .xls magic rejected as ErrUnsupported; forbidden password column rejected.
	if _, err := imp.Import(ctx, "old.xls", bytes.NewReader([]byte{0xD0, 0xCF, 0x11, 0xE0, 0x01})); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("OLE2 .xls expected ErrUnsupported, got %v", err)
	}
	pwRaw := buildTestXLSX(t, map[string][][]string{
		"S": {{"host", "user", "password"}, {"192.0.2.1", "ops", "secret"}},
	}, []string{"S"})
	if _, err := imp.Import(ctx, "pw.xlsx", bytes.NewReader(pwRaw)); !errors.Is(err, store.ErrPlaintextSecretForbidden) {
		t.Fatalf("xlsx password column expected ErrPlaintextSecretForbidden, got %v", err)
	}
}

func TestCSVImporter_IdentityProfileDecisionTreeAndConflicts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	imp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}
	assertDecisionTreeRows(t, ctx, imp)
	assertDecisionTreeCLIOptions(t, ctx, imp)
	assertDecisionTreeConflicts(t, ctx, imp)
}

func assertDecisionTreeRows(t *testing.T, ctx context.Context, imp *store.CSVImporter) {
	t.Helper()
	csvText := strings.Join([]string{
		"name,host,user,auth_kind,identity,profiles,password_ref,key_path",
		"n-pwref,192.0.2.1,deploy,password,,,offline/pw1,",
		"n-prompt,192.0.2.2,ops,prompt,,,,",
		"n-key,192.0.2.3,admin,key,,,,~/.ssh/id_ed25519",
		"n-agent,192.0.2.4,bot,agent,,,,",
		"n-reuse,192.0.2.5,,,corp-id,,,",
		"n-prof-only,192.0.2.6,,,,prod-pw,,",
		"n-prof-user,192.0.2.7,root,,,prod-pw,,",
		"n-none,192.0.2.8,,,,,,",
	}, "\n") + "\n"
	b, err := imp.Import(ctx, "tree.csv", strings.NewReader(csvText))
	if err != nil {
		t.Fatalf("Import decision tree failed: %v", err)
	}
	if len(b.Nodes()) != 8 || len(b.Identities()) != 5 {
		t.Fatalf("want 8 nodes & 5 identities, got nodes=%d idents=%d", len(b.Nodes()), len(b.Identities()))
	}
	if len(b.PreferProfileIdentityNodes()) != 1 || b.PreferProfileIdentityNodes()[0].String() != "n-prof-user" {
		t.Fatalf("PreferProfileIdentityNodes = %v, want [n-prof-user]", b.PreferProfileIdentityNodes())
	}
	idByName := make(map[string]inventory.Identity, len(b.Identities()))
	for _, id := range b.Identities() {
		idByName[id.ID().String()] = id
	}
	if pw, ok := idByName["ident-n-pwref"].Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsNone() {
		t.Fatalf("n-pwref should use AuthPassword(ref), got %T", idByName["ident-n-pwref"].Auth())
	}
	if pw, ok := idByName["ident-n-prompt"].Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsSome() {
		t.Fatalf("n-prompt should use AuthPasswordPrompt, got %T", idByName["ident-n-prompt"].Auth())
	}
	if _, ok := idByName["ident-n-key"].Auth().(*inventory.AuthPrivateKey); !ok {
		t.Fatalf("n-key should use AuthPrivateKey, got %T", idByName["ident-n-key"].Auth())
	}
	if _, ok := idByName["ident-n-agent"].Auth().(*inventory.AuthAgent); !ok {
		t.Fatalf("n-agent should use AuthAgent, got %T", idByName["ident-n-agent"].Auth())
	}
	nodeByName := make(map[string]inventory.Node, len(b.Nodes()))
	for _, n := range b.Nodes() {
		nodeByName[n.ID().String()] = n
	}
	if got, ok := nodeByName["n-reuse"].IdentityRef().Get(); !ok || got.String() != "corp-id" {
		t.Fatalf("n-reuse IdentityRef = %v/%v, want corp-id", got, ok)
	}
	if nodeByName["n-prof-only"].IdentityRef().IsSome() || len(nodeByName["n-prof-only"].Profiles()) != 1 {
		t.Fatalf("n-prof-only should have no direct IdentityRef and 1 profile")
	}
	if nodeByName["n-none"].IdentityRef().IsSome() {
		t.Fatalf("n-none should have no direct IdentityRef")
	}
}

func assertDecisionTreeCLIOptions(t *testing.T, ctx context.Context, imp *store.CSVImporter) {
	t.Helper()
	profID, _ := inventory.ParseProfileID("prod-pw")
	defUser, _ := option.ParseUsername("ops")
	identID, _ := inventory.ParseIdentityID("corp-ssh")

	optsProfUser, err := ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{
		DefaultProfiles: []inventory.ProfileID{profID},
		DefaultUser:     algebraic.Some(defUser),
		DefaultAuthKind: "password_prompt",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := imp.ImportWithOptions(ctx, "def.csv", strings.NewReader("name,host\nw1,192.0.2.10\n"), optsProfUser)
	if err != nil || len(b.Identities()) != 1 || len(b.PreferProfileIdentityNodes()) != 1 {
		t.Fatalf("default profile+user failed: err=%v idents=%d prefer=%v", err, len(b.Identities()), b.PreferProfileIdentityNodes())
	}
	if pw, ok := b.Identities()[0].Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsSome() {
		t.Fatalf("DefaultAuthKind=password_prompt mismatch: %T", b.Identities()[0].Auth())
	}

	optsIdent, err := ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{DefaultIdentity: algebraic.Some(identID)})
	if err != nil {
		t.Fatal(err)
	}
	bID, err := imp.ImportWithOptions(ctx, "id.csv", strings.NewReader("name,host,key_path,user\nw1,192.0.2.1,,\nw2,192.0.2.2,~/.ssh/k,deploy\n"), optsIdent)
	if err != nil || len(bID.Nodes()) != 2 || len(bID.Identities()) != 1 {
		t.Fatalf("DefaultIdentity vs row explicit cred failed: err=%v nodes=%d idents=%d", err, len(bID.Nodes()), len(bID.Identities()))
	}

	optsBadKey, err := ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{DefaultAuthKind: "private_key"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := imp.ImportWithOptions(ctx, "badk.csv", strings.NewReader("name,host,user\nw1,192.0.2.1,ops\n"), optsBadKey); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("DefaultAuthKind=private_key without key_path expected ErrInvalidArgument, got %v", err)
	}
}

func assertDecisionTreeConflicts(t *testing.T, ctx context.Context, imp *store.CSVImporter) {
	t.Helper()
	badRows := []string{
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,badkind,,,\n",
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,password,,,\n",
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,agent,,offline/p,\n",
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,,,offline/p,~/.ssh/k\n",
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,agent,,,~/.ssh/k\n",
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,password_prompt,,,~/.ssh/k\n",
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,private_key,,,\n",
		"name,host,user,auth_kind,identity,password_ref,key_path\na,192.0.2.1,u,agent,corp-id,,\n",
		"name,host,user,key_path\na,192.0.2.1,,~/.ssh/k\n",
		"name,host,profiles\na,192.0.2.1,p1;p1\n",
		"name,host,profiles\na,192.0.2.1,p1;p2;p3;p4;p5;p6;p7;p8;p9\n",
	}
	for _, body := range badRows {
		if _, err := imp.Import(ctx, "bad.csv", strings.NewReader(body)); !errors.Is(err, store.ErrInvalidCSV) {
			t.Fatalf("expected ErrInvalidCSV for row:\n%s\ngot: %v", body, err)
		}
	}
}

func TestTableImporters_SparseXLSXAndSingleColumnHost(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	profID, _ := inventory.ParseProfileID("prod-pw")
	identID, _ := inventory.ParseIdentityID("corp-ssh")

	csvImp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}
	xlsxImp, err := store.NewXLSXImporter(store.XLSXImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}

	// Sparse Excel/WPS sheet: header has 6 cols + trailing styled blanks; row omits trailing cols.
	sparseEntries := map[string]string{
		"xl/workbook.xml": `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets><sheet name="S" r:id="rId1"/></sheets></workbook>`,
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
			`<c r="A2" t="inlineStr"><is><t>w1</t></is></c><c r="B2" t="inlineStr"><is><t>192.0.2.10</t></is></c>` +
			`<c r="C2" t="n"><v>22</v></c><c r="D2" t="inlineStr"><is><t>ops</t></is></c><c r="G2" s="2"/></row>` +
			`</sheetData></worksheet>`,
	}
	bSparse, err := xlsxImp.Import(ctx, "sparse.xlsx", bytes.NewReader(buildRawXLSXEntries(t, sparseEntries)))
	if err != nil || len(bSparse.Nodes()) != 1 || bSparse.Nodes()[0].ID().String() != "w1" {
		t.Fatalf("sparse xlsx import failed: err=%v nodes=%+v", err, bSparse.Nodes())
	}

	// Non-empty extra column beyond header width must still be rejected.
	wideEntries := map[string]string{
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData>` +
			`<row r="1"><c r="A1" t="inlineStr"><is><t>host</t></is></c><c r="B1" t="inlineStr"><is><t>user</t></is></c></row>` +
			`<row r="2"><c r="A2" t="inlineStr"><is><t>192.0.2.10</t></is></c>` +
			`<c r="B2" t="inlineStr"><is><t>ops</t></is></c><c r="C2" t="inlineStr"><is><t>extra</t></is></c></row>` +
			`</sheetData></worksheet>`,
	}
	if _, err := xlsxImp.Import(ctx, "wide.xlsx", bytes.NewReader(buildRawXLSXEntries(t, wideEntries))); !errors.Is(err, store.ErrInvalidCSV) {
		t.Fatalf("extra non-empty xlsx cell expected ErrInvalidCSV, got %v", err)
	}

	// Single-column host & host+unknown with --profile / --identity (CSV and XLSX).
	optsProf, _ := ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{
		DefaultProfiles:      []inventory.ProfileID{profID},
		IgnoreUnknownColumns: true,
	})
	optsIdent, _ := ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{
		DefaultIdentity: algebraic.Some(identID),
	})
	for _, body := range []string{"host\n192.0.2.1\n", "IP,负责人\n192.0.2.1,alice\n"} {
		b, err := csvImp.ImportWithOptions(ctx, "single.csv", strings.NewReader(body), optsProf)
		if err != nil || len(b.Nodes()) != 1 || len(b.Nodes()[0].Profiles()) != 1 {
			t.Fatalf("CSV %q with --profile failed: err=%v nodes=%+v", body, err, b.Nodes())
		}
	}
	bID, err := csvImp.ImportWithOptions(ctx, "id.csv", strings.NewReader("host\n192.0.2.1\n"), optsIdent)
	if err != nil || len(bID.Nodes()) != 1 || bID.Nodes()[0].IdentityRef().IsNone() {
		t.Fatalf("CSV single-col host with --identity failed: err=%v nodes=%+v", err, bID.Nodes())
	}
	singleXLSX := buildTestXLSX(t, map[string][][]string{"S": {{"host"}, {"192.0.2.2"}}}, []string{"S"})
	bx, err := xlsxImp.ImportWithOptions(ctx, "single.xlsx", bytes.NewReader(singleXLSX), optsProf)
	if err != nil || len(bx.Nodes()) != 1 || len(bx.Nodes()[0].Profiles()) != 1 {
		t.Fatalf("XLSX single-col host with --profile failed: err=%v nodes=%+v", err, bx.Nodes())
	}
	// Headerless 4-column row whose alias happens to be "host" still imports cleanly.
	bH4, err := csvImp.Import(ctx, "h4.csv", strings.NewReader("host,192.0.2.1,22,ops\n"))
	if err != nil || len(bH4.Nodes()) != 1 || bH4.Nodes()[0].ID().String() != "host" {
		t.Fatalf("headerless 4-col alias=host failed: err=%v nodes=%+v", err, bH4.Nodes())
	}

	// Verify .xlsx unknown-column and empty-sheet errors do not say "CSV".
	unknownXLSX := buildTestXLSX(t, map[string][][]string{"S": {{"host", "user", "extra_room"}, {"192.0.2.3", "ops", "A1"}}}, []string{"S"})
	if _, err := xlsxImp.Import(ctx, "unknown.xlsx", bytes.NewReader(unknownXLSX)); !errors.Is(err, store.ErrInvalidCSV) {
		t.Fatalf("xlsx unknown column expected ErrInvalidCSV sentinel, got %v", err)
	} else if strings.Contains(err.Error(), "CSV") {
		t.Fatalf("xlsx unknown column error must not mention CSV: %q", err.Error())
	}
	emptyXLSX := buildTestXLSX(t, map[string][][]string{"S": {{"host", "user"}}}, []string{"S"})
	if _, err := xlsxImp.Import(ctx, "empty.xlsx", bytes.NewReader(emptyXLSX)); !errors.Is(err, store.ErrInvalidCSV) {
		t.Fatalf("xlsx empty data expected ErrInvalidCSV sentinel, got %v", err)
	} else if !strings.Contains(err.Error(), ".xlsx") || strings.Contains(err.Error(), "CSV") {
		t.Fatalf("xlsx empty sheet error should mention .xlsx and not CSV: %q", err.Error())
	}
}

func buildRawXLSXEntries(t *testing.T, entries map[string]string) []byte {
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
