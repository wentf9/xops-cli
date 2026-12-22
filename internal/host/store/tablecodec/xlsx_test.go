package tablecodec_test

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/tablecodec"
)

func buildXLSXZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func sampleWorkbookEntries() map[string]string {
	return map[string]string{
		"xl/workbook.xml": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ` +
			`xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets>` +
			`<sheet name="Servers" sheetId="1" r:id="rId1"/>` +
			`<sheet name="Empty" sheetId="2" r:id="rId2"/>` +
			`<sheet name="Staging" sheetId="3" r:id="rId3"/>` +
			`</sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>` +
			`<Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/>` +
			`<Relationship Id="rId3" Target="worksheets/sheet3.xml"/>` +
			`</Relationships>`,
		"xl/sharedStrings.xml": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
			`<si><t>Export Report</t></si>` +
			`<si><r><t>web</t></r><r><t>-01</t></r><rPh sb="0" eb="1"><t>IGNORED</t></rPh></si>` +
			`<si><t>name</t></si>` +
			`<si><t>host</t></si>` +
			`<si><t>port</t></si>` +
			`<si><t>user</t></si>` +
			`<si><t>description</t></si>` +
			`</sst>`,
		"xl/worksheets/sheet1.xml": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>` +
			`<row r="1"><c r="A1" t="s"><v>0</v></c></row>` +
			`<row r="2"></row>` +
			`<row r="3"><c r="A3" t="s"><v>2</v></c><c r="B3" t="s"><v>3</v></c>` +
			`<c r="C3" t="s"><v>4</v></c><c r="D3" t="s"><v>5</v></c><c r="E3" t="s"><v>6</v></c></row>` +
			`<row r="4"><c r="A4" t="s"><v>1</v></c><c r="B4" t="inlineStr"><is><t>192.0.2.10</t></is></c>` +
			`<c r="C4" t="n"><v>22.0</v></c><c r="E4" t="str"><v>note</v></c></row>` +
			`<row r="5"><c r="A5" t="inlineStr"><is><t>db-01</t></is></c>` +
			`<c r="B5" t="inlineStr"><is><t>192.0.2.20</t></is></c>` +
			`<c r="C5"><v>2222</v></c><c r="D5" t="b"><v>1</v></c><c r="E5" t="b"><v>0</v></c></row>` +
			`</sheetData></worksheet>`,
		"xl/worksheets/sheet2.xml": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>`,
		"xl/worksheets/sheet3.xml": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>` +
			`<row r="1"><c r="A1" t="inlineStr"><is><t>name</t></is></c><c r="B1" t="inlineStr"><is><t>host</t></is></c></row>` +
			`<row r="2"><c r="A2" t="inlineStr"><is><t>stage-1</t></is></c><c r="B2" t="inlineStr"><is><t>192.0.2.99</t></is></c></row>` +
			`</sheetData></worksheet>`,
	}
}

func TestReadXLSXBytes_RichTextSparseMultiSheetAndSelection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	raw := buildXLSXZip(t, sampleWorkbookEntries())

	if !tablecodec.IsXLSXZipSample(raw) || tablecodec.IsOLE2Magic(raw) {
		t.Fatalf("unexpected magic detection on valid xlsx")
	}
	res, err := tablecodec.ReadXLSXBytes(ctx, raw, "", 100)
	if err != nil {
		t.Fatalf("ReadXLSXBytes default sheet: %v", err)
	}
	if res.SelectedSheet != "Servers" || !slices.Equal(res.OtherNonEmptySheets, []string{"Staging"}) {
		t.Fatalf("sheet metadata mismatch: selected=%q others=%v", res.SelectedSheet, res.OtherNonEmptySheets)
	}
	if len(res.Rows) != 4 {
		t.Fatalf("expected 4 non-blank rows, got %d: %v", len(res.Rows), res.Rows)
	}
	if res.Rows[2][0] != "web-01" || res.Rows[2][1] != "192.0.2.10" || res.Rows[2][2] != "22.0" || res.Rows[2][3] != "" || res.Rows[2][4] != "note" {
		t.Fatalf("sparse rich-text row mismatch: %q", res.Rows[2])
	}
	if res.Rows[3][3] != "true" || res.Rows[3][4] != "false" {
		t.Fatalf("boolean cell mismatch: %q", res.Rows[3])
	}

	// Select by exact sheet name and 1-based index.
	byName, err := tablecodec.ReadXLSXBytes(ctx, raw, "Staging", 100)
	if err != nil || byName.SelectedSheet != "Staging" || len(byName.OtherNonEmptySheets) != 0 || len(byName.Rows) != 2 {
		t.Fatalf("select by name failed: res=%+v err=%v", byName, err)
	}
	byIdx, err := tablecodec.ReadXLSXBytes(ctx, raw, "3", 100)
	if err != nil || byIdx.SelectedSheet != "Staging" || len(byIdx.Rows) != 2 {
		t.Fatalf("select by index failed: res=%+v err=%v", byIdx, err)
	}
	if _, err := tablecodec.ReadXLSXBytes(ctx, raw, "Missing", 100); !errors.Is(err, tablecodec.ErrSheetNotFound) || !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("missing sheet expected ErrSheetNotFound+ErrNotFound, got %v", err)
	}

	// Fallback to sheet1.xml when workbook.xml is omitted.
	fallbackRaw := buildXLSXZip(t, map[string]string{
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row><c t="inlineStr"><is><t>host</t></is></c></row></sheetData></worksheet>`,
	})
	fb, err := tablecodec.ReadXLSXBytes(ctx, fallbackRaw, "", 100)
	if err != nil || fb.SelectedSheet != "Sheet1" || len(fb.Rows) != 1 || fb.Rows[0][0] != "host" {
		t.Fatalf("fallback sheet1.xml failed: res=%+v err=%v", fb, err)
	}
}

func TestReadXLSXBytes_SecurityLimitsAndRejections(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	ole2 := []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	if !tablecodec.IsOLE2Magic(ole2) {
		t.Fatal("IsOLE2Magic failed")
	}
	if _, err := tablecodec.ReadXLSXBytes(ctx, ole2, "", 100); !errors.Is(err, tablecodec.ErrXLSUnsupported) || !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("OLE2 expected ErrXLSUnsupported+ErrUnsupported, got %v", err)
	}
	if _, err := tablecodec.ReadXLSXBytes(ctx, []byte("not a zip"), "", 100); !errors.Is(err, tablecodec.ErrInvalidXLSX) || !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("non-zip expected ErrInvalidXLSX+ErrCorruptData, got %v", err)
	}
	var nilCtx context.Context
	if _, err := tablecodec.ReadXLSXBytes(nilCtx, ole2, "", 100); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx expected ErrNilContext, got %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := tablecodec.ReadXLSXBytes(canceled, ole2, "", 100); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx expected context.Canceled, got %v", err)
	}

	assertXLSXRejectsInvalid := func(name string, entries map[string]string) {
		t.Helper()
		if _, err := tablecodec.ReadXLSXBytes(ctx, buildXLSXZip(t, entries), "", 100); !errors.Is(err, tablecodec.ErrInvalidXLSX) {
			t.Fatalf("%s: expected ErrInvalidXLSX, got %v", name, err)
		}
	}
	assertXLSXRejectsInvalid("zip_dotdot", map[string]string{"../evil.xml": "<x/>"})
	assertXLSXRejectsInvalid("rels_dotdot", map[string]string{
		"xl/workbook.xml":            `<workbook><sheets><sheet name="S" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId1" Target="../../secret.xml"/></Relationships>`,
	})
	assertXLSXRejectsInvalid("xml_doctype", map[string]string{
		"xl/worksheets/sheet1.xml": `<!DOCTYPE foo [<!ENTITY xxe "boom">]><worksheet><sheetData/></worksheet>`,
	})
	assertXLSXRejectsInvalid("bad_shared_string_idx", map[string]string{
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row><c r="A1" t="s"><v>9</v></c></row></sheetData></worksheet>`,
	})

	manyEntries := make(map[string]string, tablecodec.MaxXLSXZipEntries+2)
	for i := range tablecodec.MaxXLSXZipEntries + 1 {
		manyEntries[fmt.Sprintf("xl/e%d.xml", i)] = "<x/>"
	}
	if _, err := tablecodec.ReadXLSXBytes(ctx, buildXLSXZip(t, manyEntries), "", 100); !errors.Is(err, tablecodec.ErrLimitExceeded) {
		t.Fatalf("too many zip entries expected ErrLimitExceeded, got %v", err)
	}

	manyRowsRaw := buildXLSXZip(t, map[string]string{
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData>` +
			strings.Repeat(`<row><c t="inlineStr"><is><t>a</t></is></c></row>`, 5) +
			`</sheetData></worksheet>`,
	})
	if _, err := tablecodec.ReadXLSXBytes(ctx, manyRowsRaw, "", 3); !errors.Is(err, tablecodec.ErrLimitExceeded) {
		t.Fatalf("too many rows expected ErrLimitExceeded, got %v", err)
	}

	wideColRaw := buildXLSXZip(t, map[string]string{
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row><c r="EA1"><v>1</v></c></row></sheetData></worksheet>`,
	})
	if _, err := tablecodec.ReadXLSXBytes(ctx, wideColRaw, "", 100); !errors.Is(err, tablecodec.ErrLimitExceeded) {
		t.Fatalf("col >= MaxColumns expected ErrLimitExceeded, got %v", err)
	}

	// Single XML entry exceeding MaxXLSXEntryBytes (highly compressible whitespace).
	hugeEntry := `<worksheet><sheetData>` + strings.Repeat(" ", int(tablecodec.MaxXLSXEntryBytes)+1024) + `</sheetData></worksheet>`
	hugeRaw := buildXLSXZip(t, map[string]string{"xl/worksheets/sheet1.xml": hugeEntry})
	if _, err := tablecodec.ReadXLSXBytes(ctx, hugeRaw, "", 100); !errors.Is(err, tablecodec.ErrLimitExceeded) {
		t.Fatalf("oversized entry expected ErrLimitExceeded, got %v", err)
	}
}

func TestReadXLSXBytes_SparseTrailingBlanksEmptyTypedAndRels(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// Real Excel/WPS workbook: non-sheet ../customXml and External rels,
	// trailing styled empty header/data cells, omitted trailing optional cols,
	// and empty t="s" / t="b" cells.
	raw := buildXLSXZip(t, map[string]string{
		"xl/workbook.xml": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ` +
			`xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>` +
			`<Relationship Id="rId2" Target="../customXml/item1.xml"/>` +
			`<Relationship Id="rId3" Target="https://example.com" TargetMode="External"/>` +
			`</Relationships>`,
		"xl/sharedStrings.xml": `<sst><si><t>name</t></si><si><t>host</t></si></sst>`,
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData>` +
			`<row r="1">` +
			`<c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c>` +
			`<c r="C1" t="inlineStr"><is><t>port</t></is></c>` +
			`<c r="D1" t="inlineStr"><is><t>user</t></is></c>` +
			`<c r="E1" t="inlineStr"><is><t>tags</t></is></c>` +
			`<c r="F1" t="inlineStr"><is><t>description</t></is></c>` +
			`<c r="G1" s="1"/><c r="H1" t="s" s="1"/></row>` +
			`<row r="2">` +
			`<c r="A2" t="inlineStr"><is><t>web-1</t></is></c>` +
			`<c r="B2" t="inlineStr"><is><t>192.0.2.10</t></is></c>` +
			`<c r="C2" t="n"><v>22</v></c>` +
			`<c r="D2" t="s" s="1"/><c r="E2" t="s"><v/></c><c r="F2" t="b"/><c r="G2" s="2"/></row>` +
			`</sheetData></worksheet>`,
	})
	res, err := tablecodec.ReadXLSXBytes(ctx, raw, "", 100)
	if err != nil {
		t.Fatalf("real Excel/WPS sparse xlsx failed: %v", err)
	}
	if len(res.Rows) != 2 || len(res.Rows[0]) != 6 || len(res.Rows[1]) != 3 {
		t.Fatalf("expected trimmed widths header=6 row=3, got %q", res.Rows)
	}

	// Empty t="s" and t="b" in middle position yield "" without shifting following cells.
	midEmptyRaw := buildXLSXZip(t, map[string]string{
		"xl/sharedStrings.xml": `<sst><si><t>ok</t></si></sst>`,
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row r="1">` +
			`<c r="A1" t="s" s="1"/><c r="B1" t="s"><v/></c><c r="C1" t="b"/><c r="D1" t="s"><v>0</v></c>` +
			`</row></sheetData></worksheet>`,
	})
	midRes, err := tablecodec.ReadXLSXBytes(ctx, midEmptyRaw, "", 100)
	if err != nil || !slices.Equal(midRes.Rows[0], []string{"", "", "", "ok"}) {
		t.Fatalf("middle empty typed cells mismatch: res=%+v err=%v", midRes, err)
	}

	// Non-empty invalid sharedString index must still fail closed.
	for _, badCell := range []string{`<v>9</v>`, `<v>abc</v>`} {
		badIdx := buildXLSXZip(t, map[string]string{
			"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row><c r="A1" t="s">` + badCell + `</c></row></sheetData></worksheet>`,
		})
		if _, err := tablecodec.ReadXLSXBytes(ctx, badIdx, "", 100); !errors.Is(err, tablecodec.ErrInvalidXLSX) {
			t.Fatalf("bad sharedString %s expected ErrInvalidXLSX, got %v", badCell, err)
		}
	}

	// A <sheet> pointing directly to an External relationship must fail closed.
	extSheetRaw := buildXLSXZip(t, map[string]string{
		"xl/workbook.xml": `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets><sheet name="Evil" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships>` +
			`<Relationship Id="rId1" Target="https://example.com/evil.xml" TargetMode="External"/></Relationships>`,
	})
	if _, err := tablecodec.ReadXLSXBytes(ctx, extSheetRaw, "", 100); !errors.Is(err, tablecodec.ErrInvalidXLSX) {
		t.Fatalf("sheet pointing to External rel expected ErrInvalidXLSX, got %v", err)
	}
}
