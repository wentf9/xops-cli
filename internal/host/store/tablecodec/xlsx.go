package tablecodec

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type XLSXReadResult struct {
	Rows                [][]string
	SelectedSheet       string
	OtherNonEmptySheets []string
}

type xlsxSheetRef struct {
	name   string
	relID  string
	target string
}

type xlsxReader struct {
	files     map[string]*zip.File
	totalRead int64
}

func IsOLE2Magic(raw []byte) bool {
	return bytes.HasPrefix(raw, []byte{0xD0, 0xCF, 0x11, 0xE0})
}

func IsXLSXZipSample(raw []byte) bool {
	return (bytes.HasPrefix(raw, []byte{'P', 'K', 0x03, 0x04}) || bytes.HasPrefix(raw, []byte{'P', 'K', 0x05, 0x06})) &&
		bytes.Contains(raw, []byte("xl/"))
}

// ReadXLSXBytes parses an unencrypted .xlsx workbook using only the Go standard library
// with strict XML decoding and zip-bomb size/entry limits.
func ReadXLSXBytes(ctx context.Context, raw []byte, sheetOpt string, maxRows int) (XLSXReadResult, error) {
	if ctx == nil {
		return XLSXReadResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return XLSXReadResult{}, err
	}
	if maxRows <= 0 {
		maxRows = DefaultMaxRecords
	}
	if IsOLE2Magic(raw) {
		return XLSXReadResult{}, domi18n.WrapSentinel(ports.ErrUnsupported, ErrXLSUnsupported)
	}
	if !bytes.HasPrefix(raw, []byte{'P', 'K', 0x03, 0x04}) {
		return XLSXReadResult{}, domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	xr, err := openXLSXReader(raw)
	if err != nil {
		return XLSXReadResult{}, err
	}
	sheets, err := xr.loadSheets()
	if err != nil {
		return XLSXReadResult{}, err
	}
	selected, err := selectXLSXSheet(sheets, strings.TrimSpace(sheetOpt))
	if err != nil {
		return XLSXReadResult{}, err
	}
	shared, err := xr.loadSharedStrings()
	if err != nil {
		return XLSXReadResult{}, err
	}
	rows, err := xr.readWorksheetRows(ctx, selected.target, shared, maxRows)
	if err != nil {
		return XLSXReadResult{}, err
	}
	var others []string
	if strings.TrimSpace(sheetOpt) == "" && len(sheets) > 1 {
		others, err = xr.findOtherNonEmptySheets(ctx, sheets, selected.target)
		if err != nil {
			return XLSXReadResult{}, err
		}
	}
	return XLSXReadResult{
		Rows:                rows,
		SelectedSheet:       selected.name,
		OtherNonEmptySheets: others,
	}, nil
}

func openXLSXReader(raw []byte) (*xlsxReader, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidXLSX, err))
	}
	if len(zr.File) > MaxXLSXZipEntries {
		return nil, i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreTableXLSXTooManyEntries, i18n.Int("max", MaxXLSXZipEntries))
	}
	files := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		norm := strings.ReplaceAll(f.Name, `\`, "/")
		if strings.HasPrefix(norm, "/") || strings.Contains(norm, "..") {
			return nil, domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
		}
		files[path.Clean(norm)] = f
	}
	return &xlsxReader{files: files}, nil
}

func (xr *xlsxReader) readEntry(entryPath string) ([]byte, error) {
	return xr.readEntryBounded(entryPath, MaxXLSXEntryBytes, MaxXLSXTotalBytes)
}

func (xr *xlsxReader) readEntryBounded(entryPath string, maxEntryBytes, maxTotalBytes int64) ([]byte, error) {
	f, ok := xr.files[entryPath]
	if !ok {
		return nil, nil
	}
	rc, err := f.Open()
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidXLSX, err))
	}
	defer func() { _ = rc.Close() }()

	rem := maxTotalBytes - xr.totalRead
	if rem < 0 {
		return nil, i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreTableXLSXTotalTooLarge, i18n.Int64("max", maxTotalBytes))
	}
	limit := min(maxEntryBytes, rem)
	lr := io.Reader(rc)
	if limit < math.MaxInt64 {
		lr = io.LimitReader(rc, limit+1)
	}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidXLSX, err))
	}
	if int64(len(data)) > maxEntryBytes {
		return nil, i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreTableXLSXEntryTooLarge,
			i18n.BoundStr("entry", entryPath), i18n.Int64("max", maxEntryBytes))
	}
	if int64(len(data)) > rem {
		return nil, i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreTableXLSXTotalTooLarge, i18n.Int64("max", maxTotalBytes))
	}
	xr.totalRead += int64(len(data))
	return data, nil
}

func newStrictXMLDecoder(data []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	return dec
}

func rejectXMLDirective(tok xml.Token) error {
	dir, ok := tok.(xml.Directive)
	if !ok {
		return nil
	}
	upper := strings.ToUpper(string(dir))
	if strings.Contains(upper, "DOCTYPE") || strings.Contains(upper, "ENTITY") {
		return domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	return nil
}

type xlsxRel struct {
	target   string
	external bool
}

func (xr *xlsxReader) loadSheets() ([]xlsxSheetRef, error) {
	wbData, err := xr.readEntry("xl/workbook.xml")
	if err != nil {
		return nil, err
	}
	relsData, err := xr.readEntry("xl/_rels/workbook.xml.rels")
	if err != nil {
		return nil, err
	}
	rels, err := parseWorkbookRels(relsData)
	if err != nil {
		return nil, err
	}
	sheets, err := parseWorkbookSheets(wbData, rels)
	if err != nil {
		return nil, err
	}
	if len(sheets) == 0 {
		if _, ok := xr.files["xl/worksheets/sheet1.xml"]; ok {
			return []xlsxSheetRef{{name: "Sheet1", target: "xl/worksheets/sheet1.xml"}}, nil
		}
		return nil, domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	return sheets, nil
}

func parseWorkbookRels(data []byte) (map[string]xlsxRel, error) {
	if len(data) == 0 {
		return nil, nil
	}
	rels := make(map[string]xlsxRel)
	dec := newStrictXMLDecoder(data)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return rels, nil
		}
		if err != nil {
			return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidXLSX, err))
		}
		if dErr := rejectXMLDirective(tok); dErr != nil {
			return nil, dErr
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Relationship" {
			continue
		}
		id, target := attrVal(se.Attr, "", "Id"), attrVal(se.Attr, "", "Target")
		if id == "" || target == "" {
			continue
		}
		// Defer path resolution until a <sheet> binds this relID so legal non-sheet
		// relationships (e.g. ../customXml/item1.xml or external links) are tolerated.
		external := strings.EqualFold(strings.TrimSpace(attrVal(se.Attr, "", "TargetMode")), "External")
		rels[id] = xlsxRel{target: target, external: external}
	}
}

func resolveXLSXTarget(raw string) (string, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	if strings.Contains(cleaned, "..") {
		return "", domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	cleaned = strings.TrimPrefix(cleaned, "/")
	if !strings.HasPrefix(cleaned, "xl/") {
		cleaned = path.Clean("xl/" + cleaned)
	} else {
		cleaned = path.Clean(cleaned)
	}
	if !strings.HasPrefix(cleaned, "xl/") {
		return "", domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	return cleaned, nil
}

func parseWorkbookSheets(data []byte, rels map[string]xlsxRel) ([]xlsxSheetRef, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var out []xlsxSheetRef
	dec := newStrictXMLDecoder(data)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidXLSX, err))
		}
		if dErr := rejectXMLDirective(tok); dErr != nil {
			return nil, dErr
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "sheet" {
			continue
		}
		name := attrVal(se.Attr, "", "name")
		relID := findRelIDAttr(se.Attr)
		target, tErr := resolveSheetTarget(rels, relID, len(out)+1)
		if tErr != nil {
			return nil, tErr
		}
		out = append(out, xlsxSheetRef{name: name, relID: relID, target: target})
	}
}

func resolveSheetTarget(rels map[string]xlsxRel, relID string, seq int) (string, error) {
	rel, ok := rels[relID]
	if !ok {
		return "xl/worksheets/sheet" + strconv.Itoa(seq) + ".xml", nil
	}
	if rel.external {
		return "", domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	return resolveXLSXTarget(rel.target)
}

func findRelIDAttr(attrs []xml.Attr) string {
	for _, a := range attrs {
		if a.Name.Local == "id" && (a.Name.Space == "r" || strings.Contains(a.Name.Space, "relationships")) {
			return a.Value
		}
	}
	return attrVal(attrs, "", "id")
}

func attrVal(attrs []xml.Attr, space, local string) string {
	for _, a := range attrs {
		if a.Name.Local == local && (space == "" || a.Name.Space == space) {
			return a.Value
		}
	}
	return ""
}

func selectXLSXSheet(sheets []xlsxSheetRef, sheetOpt string) (xlsxSheetRef, error) {
	if sheetOpt == "" {
		return sheets[0], nil
	}
	for _, s := range sheets {
		if s.name == sheetOpt {
			return s, nil
		}
	}
	if idx, err := strconv.Atoi(sheetOpt); err == nil && idx >= 1 && idx <= len(sheets) {
		return sheets[idx-1], nil
	}
	avail := make([]string, len(sheets))
	for i, s := range sheets {
		avail[i] = s.name
	}
	return xlsxSheetRef{}, domi18n.WrapSentinel(ports.ErrNotFound,
		i18n.EF(ErrSheetNotFound, i18n.KeyHostStoreTableXLSXSheetNotFound,
			i18n.BoundStr("sheet", sheetOpt), i18n.BoundStr("available", strings.Join(avail, ", "))))
}

type sharedStringState struct {
	inSI     bool
	inT      bool
	rPhDepth int
	cur      strings.Builder
}

func (st *sharedStringState) step(tok xml.Token, out *[]string) {
	switch t := tok.(type) {
	case xml.StartElement:
		st.start(t.Name.Local)
	case xml.EndElement:
		st.end(t.Name.Local, out)
	case xml.CharData:
		if st.inT && st.rPhDepth == 0 {
			st.cur.Write(t)
		}
	}
}

func (st *sharedStringState) start(local string) {
	switch local {
	case "si":
		st.inSI = true
		st.cur.Reset()
	case "rPh":
		st.rPhDepth++
	case "t":
		if st.inSI && st.rPhDepth == 0 {
			st.inT = true
		}
	}
}

func (st *sharedStringState) end(local string, out *[]string) {
	switch local {
	case "si":
		*out = append(*out, st.cur.String())
		st.inSI, st.inT = false, false
	case "rPh":
		if st.rPhDepth > 0 {
			st.rPhDepth--
		}
	case "t":
		st.inT = false
	}
}

func (xr *xlsxReader) loadSharedStrings() ([]string, error) {
	data, err := xr.readEntry("xl/sharedStrings.xml")
	if err != nil || len(data) == 0 {
		return nil, err
	}
	var out []string
	var st sharedStringState
	dec := newStrictXMLDecoder(data)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidXLSX, err))
		}
		if dErr := rejectXMLDirective(tok); dErr != nil {
			return nil, dErr
		}
		st.step(tok, &out)
	}
}

func (xr *xlsxReader) readWorksheetRows(ctx context.Context, target string, shared []string, maxRows int) ([][]string, error) {
	data, err := xr.readEntry(target)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	return parseWorksheetXML(ctx, data, shared, maxRows)
}

type xlsxCellState struct {
	inRow     bool
	inCell    bool
	inVal     bool
	inInlineT bool
	rPhDepth  int
	cellType  string
	colIdx    int
	nextCol   int
	valBuf    strings.Builder
	rowCells  []string
}

func (cs *xlsxCellState) beginRow() {
	cs.inRow = true
	cs.nextCol = 0
	cs.rowCells = cs.rowCells[:0]
}

func (cs *xlsxCellState) beginCell(attrs []xml.Attr) error {
	cs.inCell = true
	cs.cellType = attrVal(attrs, "", "t")
	cs.valBuf.Reset()
	ref := attrVal(attrs, "", "r")
	if ref == "" {
		cs.colIdx = cs.nextCol
	} else {
		idx, err := parseXLSXColIndex(ref)
		if err != nil {
			return err
		}
		cs.colIdx = idx
	}
	if cs.colIdx >= MaxColumns {
		return i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreTableTooManyColumns, i18n.Int("max", MaxColumns))
	}
	cs.nextCol = cs.colIdx + 1
	return nil
}

func (cs *xlsxCellState) endCell(shared []string) error {
	cs.inCell, cs.inVal, cs.inInlineT = false, false, false
	val, err := resolveXLSXCellValue(cs.cellType, cs.valBuf.String(), shared)
	if err != nil {
		return err
	}
	for len(cs.rowCells) <= cs.colIdx {
		cs.rowCells = append(cs.rowCells, "")
	}
	cs.rowCells[cs.colIdx] = val
	return nil
}

func parseWorksheetXML(ctx context.Context, data []byte, shared []string, maxRows int) ([][]string, error) {
	var rows [][]string
	var cs xlsxCellState
	dec := newStrictXMLDecoder(data)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidXLSX, err))
		}
		if dErr := rejectXMLDirective(tok); dErr != nil {
			return nil, dErr
		}
		if err := handleWorksheetToken(&cs, tok, shared, &rows, maxRows); err != nil {
			return nil, err
		}
	}
}

func handleWorksheetToken(cs *xlsxCellState, tok xml.Token, shared []string, rows *[][]string, maxRows int) error {
	switch t := tok.(type) {
	case xml.StartElement:
		return handleWorksheetStart(cs, t)
	case xml.EndElement:
		return handleWorksheetEnd(cs, t, shared, rows, maxRows)
	case xml.CharData:
		if cs.inVal || (cs.inInlineT && cs.rPhDepth == 0) {
			cs.valBuf.Write(t)
		}
	}
	return nil
}

func handleWorksheetStart(cs *xlsxCellState, t xml.StartElement) error {
	switch t.Name.Local {
	case "row":
		cs.beginRow()
	case "c":
		if cs.inRow {
			return cs.beginCell(t.Attr)
		}
	case "v":
		if cs.inCell {
			cs.inVal = true
		}
	case "rPh":
		cs.rPhDepth++
	case "t":
		if cs.inCell && cs.cellType == "inlineStr" && cs.rPhDepth == 0 {
			cs.inInlineT = true
		}
	}
	return nil
}

func handleWorksheetEnd(cs *xlsxCellState, t xml.EndElement, shared []string, rows *[][]string, maxRows int) error {
	switch t.Name.Local {
	case "row":
		cs.inRow = false
		trimmed := trimTrailingBlankCells(cs.rowCells)
		if len(trimmed) > 0 {
			if len(*rows) >= maxRows {
				return i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreCSVTooManyRows, i18n.Int("max", maxRows))
			}
			*rows = append(*rows, slices.Clone(trimmed))
		}
	case "c":
		if cs.inCell {
			return cs.endCell(shared)
		}
	case "v":
		cs.inVal = false
	case "rPh":
		if cs.rPhDepth > 0 {
			cs.rPhDepth--
		}
	case "t":
		cs.inInlineT = false
	}
	return nil
}

func trimTrailingBlankCells(cells []string) []string {
	end := len(cells)
	for end > 0 && strings.TrimSpace(cells[end-1]) == "" {
		end--
	}
	return cells[:end]
}

func resolveXLSXCellValue(cellType, raw string, shared []string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	switch cellType {
	case "s":
		if trimmed == "" {
			return "", nil
		}
		idx, err := strconv.Atoi(trimmed)
		if err != nil || idx < 0 || idx >= len(shared) {
			return "", domi18n.WrapSentinel(ports.ErrCorruptData,
				i18n.EF(ErrInvalidXLSX, i18n.KeyHostStoreTableXLSXBadSharedString, i18n.BoundStr("index", raw)))
		}
		return shared[idx], nil
	case "b":
		if trimmed == "" {
			return "", nil
		}
		if trimmed == "1" {
			return "true", nil
		}
		return "false", nil
	default:
		return raw, nil
	}
}

func parseXLSXColIndex(ref string) (int, error) {
	col := 0
	digits := false
	letters := false
	for i := range len(ref) {
		ch := ref[i]
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		if ch >= 'A' && ch <= 'Z' {
			if digits {
				return 0, domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
			}
			letters = true
			col = col*26 + int(ch-'A'+1)
			if col > MaxColumns+1 {
				return MaxColumns, nil
			}
			continue
		}
		if ch >= '0' && ch <= '9' {
			digits = true
			continue
		}
		return 0, domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	if !letters {
		return 0, domi18n.WrapSentinel(ports.ErrCorruptData, ErrInvalidXLSX)
	}
	return col - 1, nil
}

func (xr *xlsxReader) findOtherNonEmptySheets(ctx context.Context, sheets []xlsxSheetRef, selectedTarget string) ([]string, error) {
	var others []string
	for _, s := range sheets {
		if s.target == selectedTarget {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := xr.readEntry(s.target)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			continue
		}
		if worksheetHasAnyCell(data) {
			others = append(others, s.name)
		}
	}
	return others, nil
}

func worksheetHasAnyCell(data []byte) bool {
	return bytes.Contains(data, []byte("<v>")) ||
		bytes.Contains(data, []byte("<is>")) ||
		bytes.Contains(data, []byte("<t>")) ||
		bytes.Contains(data, []byte("<t "))
}
