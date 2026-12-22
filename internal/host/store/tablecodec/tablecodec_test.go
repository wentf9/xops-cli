package tablecodec_test

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"go.uber.org/goleak"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/tablecodec"
)

func encodeUTF16WithBOM(t *testing.T, s string, bo binary.ByteOrder) []byte {
	t.Helper()
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(units)*2)
	if bo == binary.LittleEndian {
		out[0], out[1] = 0xFF, 0xFE
	} else {
		out[0], out[1] = 0xFE, 0xFF
	}
	for i, u := range units {
		bo.PutUint16(out[2+i*2:], u)
	}
	return out
}

func encodeGB18030(t *testing.T, s string) []byte {
	t.Helper()
	out, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("GB18030 encode %q: %v", s, err)
	}
	return out
}

func TestDecodeBytes_EncodingsAndRejections(t *testing.T) {
	defer goleak.VerifyNone(t)

	sample := "名称,IP地址,端口,用户名\nweb-01,192.0.2.10,22,ops\n"
	cases := []struct {
		name           string
		raw            []byte
		wantEnc        string
		wantTranscoded bool
		wantText       string
	}{
		{"utf8", []byte(sample), tablecodec.EncodingUTF8, false, sample},
		{"utf8_bom", append([]byte{0xEF, 0xBB, 0xBF}, sample...), tablecodec.EncodingUTF8BOM, false, sample},
		{"utf16le_bom", encodeUTF16WithBOM(t, sample+"emoji😀", binary.LittleEndian), tablecodec.EncodingUTF16LE, true, sample + "emoji😀"},
		{"utf16be_bom", encodeUTF16WithBOM(t, sample+"emoji😀", binary.BigEndian), tablecodec.EncodingUTF16BE, true, sample + "emoji😀"},
		{"gb18030", encodeGB18030(t, sample), tablecodec.EncodingGB18030, true, sample},
	}
	for _, tc := range cases {
		res, err := tablecodec.DecodeBytes(tc.raw)
		if err != nil {
			t.Fatalf("%s: DecodeBytes failed: %v", tc.name, err)
		}
		if res.Encoding != tc.wantEnc || res.Transcoded != tc.wantTranscoded || string(res.Data) != tc.wantText {
			t.Fatalf("%s: got=(enc=%q,transcoded=%v,data=%q) want=(enc=%q,transcoded=%v,data=%q)",
				tc.name, res.Encoding, res.Transcoded, string(res.Data), tc.wantEnc, tc.wantTranscoded, tc.wantText)
		}
	}

	invalid := []struct {
		name string
		raw  []byte
	}{
		{"utf8_bom_invalid_body", []byte{0xEF, 0xBB, 0xBF, 0xFF, 0xFE}},
		{"utf8_with_nul", []byte("name,host\x00,user\n")},
		{"utf16le_odd_bytes", []byte{0xFF, 0xFE, 'a'}},
		{"utf16le_embedded_nul", []byte{0xFF, 0xFE, 0x00, 0x00}},
		{"utf16le_lone_surrogate", []byte{0xFF, 0xFE, 0x00, 0xD8}},
		{"utf16be_lone_surrogate", []byte{0xFE, 0xFF, 0xDC, 0x00}},
		{"invalid_gb18030_byte", []byte{0x81, 0x30, 0x81}},
		{"gb18030_with_nul", append(encodeGB18030(t, "名称"), 0x00)},
		{"ole2_xls_magic", []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}},
	}
	for _, tc := range invalid {
		if _, err := tablecodec.DecodeBytes(tc.raw); !errors.Is(err, tablecodec.ErrInvalidEncoding) || !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("%s: expected ErrInvalidEncoding+ErrCorruptData, got %v", tc.name, err)
		}
	}
}

func TestReadCSVBytes_CommentsBlanksLimitsAndContext(t *testing.T) {
	defer goleak.VerifyNone(t)

	raw := "\r\n# comment line\r\n  ,  \r\nname,addr,user\r\n\r\nweb-1,192.0.2.1,ops\r\n"
	res, err := tablecodec.ReadCSVBytes(context.Background(), []byte(raw), 10)
	if err != nil {
		t.Fatalf("ReadCSVBytes: %v", err)
	}
	if len(res.Rows) != 2 || res.Encoding != tablecodec.EncodingUTF8 || res.Transcoded {
		t.Fatalf("unexpected CSVReadResult: %+v", res)
	}

	if _, err := tablecodec.ReadCSVBytes(context.Background(), []byte("a,b\n1,2\n3,4\n"), 2); !errors.Is(err, tablecodec.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for maxRows, got %v", err)
	}
	wideHeader := strings.Repeat("c,", tablecodec.MaxColumns) + "c\n"
	if _, err := tablecodec.ReadCSVBytes(context.Background(), []byte(wideHeader), 10); !errors.Is(err, tablecodec.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxColumns, got %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tablecodec.ReadCSVBytes(canceled, []byte(raw), 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	var nilCtx context.Context
	if _, err := tablecodec.ReadCSVBytes(nilCtx, []byte(raw), 10); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("expected ErrNilContext, got %v", err)
	}
}

func TestScanHeaderRow_PreambleAliasesToleranceAndForbidden(t *testing.T) {
	defer goleak.VerifyNone(t)

	rows := [][]string{
		{"主机导出清单 - 2026"},
		{"备注", "说明"},
		{"资产编号", "IP地址", "端口", "用户名", "", "负责人"},
		{"A-001", "192.0.2.10", "22", "ops", "", "alice"},
	}
	if _, _, err := tablecodec.ScanHeaderRow(rows, tablecodec.ColumnOptions{}); !errors.Is(err, tablecodec.ErrInvalidTable) {
		t.Fatalf("strict mode must reject unknown column, got %v", err)
	}
	cols, dataRows, err := tablecodec.ScanHeaderRow(rows, tablecodec.ColumnOptions{IgnoreUnknownColumns: true})
	if err != nil {
		t.Fatalf("IgnoreUnknownColumns failed: %v", err)
	}
	if cols.SkippedPreambleRows != 2 || cols.Name != -1 || cols.Host != 1 || cols.Port != 2 || cols.User != 3 || len(dataRows) != 1 {
		t.Fatalf("unexpected ColumnMap: %+v dataRows=%d", cols, len(dataRows))
	}
	if !slices.Equal(cols.IgnoredColumns, []string{"资产编号", "负责人"}) {
		t.Fatalf("unexpected IgnoredColumns: %v", cols.IgnoredColumns)
	}

	mappedCols, mappedData, err := tablecodec.ScanHeaderRow(
		[][]string{
			{"导出表"},
			{"机器IP", "登录账号", "附加部门"},
			{"192.0.2.20", "deploy", "sre"},
		},
		tablecodec.ColumnOptions{
			IgnoreUnknownColumns: true,
			ColumnMap:            map[string]string{"机器IP": "host", "登录账号": "user"},
		},
	)
	if err != nil || mappedCols.SkippedPreambleRows != 1 || mappedCols.Host != 0 || mappedCols.User != 1 || len(mappedData) != 1 {
		t.Fatalf("ColumnMap scan failed: cols=%+v data=%d err=%v", mappedCols, len(mappedData), err)
	}

	tooDeep := make([][]string, 0, 12)
	for range 10 {
		tooDeep = append(tooDeep, []string{"标题行"})
	}
	tooDeep = append(tooDeep, []string{"name", "host", "user"})
	colsDeep, _, err := tablecodec.ScanHeaderRow(tooDeep, tablecodec.ColumnOptions{})
	if err != nil || colsDeep.HasHeader || colsDeep.SkippedPreambleRows != 0 {
		t.Fatalf("header past MaxHeaderScanRows must fall back to headerless: cols=%+v err=%v", colsDeep, err)
	}

	forbiddenCols := []string{
		"password", "passwd", "pass", "密码", "口令", "登录密码",
		"passphrase", "secret", "token", "private_key", "key_content",
		"totp_secret", "sudo_password", "privilege_password", "私钥内容",
	}
	for _, col := range forbiddenCols {
		_, _, fErr := tablecodec.ScanHeaderRow([][]string{{"host", "user", col}}, tablecodec.ColumnOptions{IgnoreUnknownColumns: true})
		if !errors.Is(fErr, tablecodec.ErrPlaintextSecretForbidden) {
			t.Fatalf("forbidden column %q bypassed IgnoreUnknownColumns: err=%v", col, fErr)
		}
		_, mErr := tablecodec.NormalizeColumnMap(map[string]string{col: "description"})
		if !errors.Is(mErr, tablecodec.ErrPlaintextSecretForbidden) {
			t.Fatalf("forbidden source column %q allowed in ColumnMap: err=%v", col, mErr)
		}
		_, tErr := tablecodec.NormalizeColumnMap(map[string]string{"custom": col})
		if !errors.Is(tErr, tablecodec.ErrPlaintextSecretForbidden) {
			t.Fatalf("forbidden target column %q allowed in ColumnMap: err=%v", col, tErr)
		}
	}

	for _, badMap := range []map[string]string{
		{"": "host"},
		{"src": ""},
		{"src": "nonexistent"},
		{"IP": "host", "ip": "host"},
	} {
		if _, err := tablecodec.NormalizeColumnMap(badMap); !errors.Is(err, tablecodec.ErrInvalidTable) || !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("bad ColumnMap %v expected ErrInvalidTable+ErrInvalidArgument, got %v", badMap, err)
		}
	}

	noUserCols, _, err := tablecodec.ScanHeaderRow([][]string{{"name", "host", "profiles"}, {"w1", "192.0.2.1", "prod"}}, tablecodec.ColumnOptions{})
	if err != nil || !noUserCols.HasHeader || noUserCols.User != -1 || noUserCols.Profiles != 2 {
		t.Fatalf("missing user column should be allowed in headered mode: cols=%+v err=%v", noUserCols, err)
	}
	if _, _, err := tablecodec.ScanHeaderRow([][]string{{"name", "user"}}, tablecodec.ColumnOptions{}); !errors.Is(err, tablecodec.ErrInvalidTable) {
		t.Fatalf("missing host column must fail, got %v", err)
	}
	dupMapOpts := tablecodec.ColumnOptions{ColumnMap: map[string]string{"机器IP": "addr"}}
	if _, _, err := tablecodec.ScanHeaderRow([][]string{{"host", "user", "机器IP"}}, dupMapOpts); !errors.Is(err, tablecodec.ErrInvalidTable) {
		t.Fatalf("mapping two columns to same canonical slot must fail, got %v", err)
	}
}

func TestScanHeaderRow_HeaderlessForbiddenWordAndHeaderWithForbidden(t *testing.T) {
	defer goleak.VerifyNone(t)
	// 4-column headerless rows whose user/alias happens to be a forbidden word must not be misread as headers.
	for _, tok := range []string{"pass", "token", "secret"} {
		cols4, data4, err4 := tablecodec.ScanHeaderRow([][]string{{"web-01", "192.0.2.10", "22", tok}}, tablecodec.ColumnOptions{})
		if err4 != nil || cols4.HasHeader || len(data4) != 1 {
			t.Fatalf("headerless 4-col with user=%q misclassified: cols=%+v err=%v", tok, cols4, err4)
		}
	}
	// A header row with >=2 known columns plus a forbidden column must still fail closed.
	if _, _, err := tablecodec.ScanHeaderRow([][]string{{"host", "user", "22", "password"}}, tablecodec.ColumnOptions{}); !errors.Is(err, tablecodec.ErrPlaintextSecretForbidden) {
		t.Fatalf("header row with password column must fail, got %v", err)
	}
	// Single-column host header and host+unknown header enter header mode.
	cols1, data1, err1 := tablecodec.ScanHeaderRow([][]string{{"host"}, {"192.0.2.1"}}, tablecodec.ColumnOptions{})
	if err1 != nil || !cols1.HasHeader || cols1.Host != 0 || len(data1) != 1 {
		t.Fatalf("single-column host header misclassified: cols=%+v data=%d err=%v", cols1, len(data1), err1)
	}
	cols2, data2, err2 := tablecodec.ScanHeaderRow(
		[][]string{{"IP", "负责人"}, {"192.0.2.1", "alice"}},
		tablecodec.ColumnOptions{IgnoreUnknownColumns: true},
	)
	if err2 != nil || !cols2.HasHeader || cols2.Host != 0 || len(cols2.IgnoredColumns) != 1 || len(data2) != 1 {
		t.Fatalf("host+unknown header misclassified: cols=%+v data=%d err=%v", cols2, len(data2), err2)
	}
	// 4-column headerless row whose alias happens to be "host" stays headerless.
	colsH4, dataH4, errH4 := tablecodec.ScanHeaderRow([][]string{{"host", "192.0.2.1", "22", "ops"}}, tablecodec.ColumnOptions{})
	if errH4 != nil || colsH4.HasHeader || len(dataH4) != 1 {
		t.Fatalf("headerless 4-col with alias=host misclassified: cols=%+v err=%v", colsH4, errH4)
	}
}
