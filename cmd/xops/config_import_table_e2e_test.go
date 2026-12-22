package main

import (
	"bytes"
	"context"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"go.uber.org/goleak"
)

func TestE2E_ConfigImportTabularEncodingsToleranceAndSecretReject(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupInitializedRootEnv(t)
	srcDir := t.TempDir()

	// GB18030 file without .csv extension: preamble ("导表说明" + "备注,说明"),
	// custom column "机器IP", empty header col, and spaced extra header "Server Owner".
	gbRaw := []byte{
		0xb5, 0xbc, 0xb1, 0xed, 0xcb, 0xb5, 0xc3, 0xf7, 0x0a, 0xb1, 0xb8, 0xd7,
		0xa2, 0x2c, 0xcb, 0xb5, 0xc3, 0xf7, 0x0a, 0xd7, 0xca, 0xb2, 0xfa, 0xb1,
		0xe0, 0xba, 0xc5, 0x2c, 0xbb, 0xfa, 0xc6, 0xf7, 0x49, 0x50, 0x2c, 0xb6,
		0xcb, 0xbf, 0xda, 0x2c, 0xd3, 0xc3, 0xbb, 0xa7, 0xc3, 0xfb, 0x2c, 0x2c,
		0x53, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20, 0x4f, 0x77, 0x6e, 0x65, 0x72,
		0x0a, 0x41, 0x2d, 0x31, 0x2c, 0x31, 0x39, 0x32, 0x2e, 0x30, 0x2e, 0x32,
		0x2e, 0x34, 0x32, 0x3a, 0x32, 0x32, 0x32, 0x32, 0x2c, 0x2c, 0x6f, 0x70,
		0x73, 0x2c, 0x2c, 0x61, 0x6c, 0x69, 0x63, 0x65, 0x0a,
	}
	gbFile := filepath.Join(srcDir, "fleet_gb_export")
	if err := os.WriteFile(gbFile, gbRaw, 0o600); err != nil {
		t.Fatalf("WriteFile(gbFile): %v", err)
	}

	var planZhOut, planZhErr bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"--lang", "zh", "config", "import", gbFile,
		"--plan", "--ignore-unknown-columns", "--column-map", "机器IP=host",
	}, strings.NewReader(""), &planZhOut, &planZhErr); code != 0 {
		t.Fatalf("GB18030 --plan (zh) 失败: code=%d stderr=%q stdout=%q", code, planZhErr.String(), planZhOut.String())
	}
	for _, want := range []string{"gb18030", "转码", "跳过 2 行", "已忽略未知列", "派生节点 ID"} {
		if !strings.Contains(planZhOut.String(), want) {
			t.Fatalf("GB18030 --plan (zh) 缺少预期告警 %q:\n%s", want, planZhOut.String())
		}
	}

	var applyOut, applyErr bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"--lang", "en", "config", "import", gbFile, "--json",
		"--ignore-unknown-columns", "--column-map", "机器IP=host",
	}, strings.NewReader(""), &applyOut, &applyErr); code != 0 {
		t.Fatalf("GB18030 apply --json 失败: code=%d stderr=%q stdout=%q", code, applyErr.String(), applyOut.String())
	}
	var applied struct {
		OK      bool `json:"ok"`
		Applied bool `json:"applied"`
		Report  struct {
			SourceFormat string `json:"source_format"`
			AddCount     int    `json:"add_count"`
			Warnings     []struct {
				Code string `json:"code"`
			} `json:"warnings"`
		} `json:"report"`
	}
	if err := jsonv2.Unmarshal(applyOut.Bytes(), &applied); err != nil || !applied.OK || !applied.Applied ||
		applied.Report.SourceFormat != "csv" || applied.Report.AddCount != 3 {
		t.Fatalf("GB18030 apply JSON 异常: err=%v raw=%q", err, applyOut.String())
	}
	assertHasWarningCode(t, applied.Report.Warnings, "table_transcoded_encoding")
	assertHasWarningCode(t, applied.Report.Warnings, "table_skipped_preamble_rows")
	assertHasWarningCode(t, applied.Report.Warnings, "table_ignored_columns")
	assertHasWarningCode(t, applied.Report.Warnings, "table_derived_node_id")

	// UTF-16LE file without .csv extension imported via auto-detection.
	u16Text := "name,addr,port,user\nu16-node,192.0.2.55,2202,deploy\n"
	units := utf16.Encode([]rune(u16Text))
	u16Raw := make([]byte, 2+len(units)*2)
	u16Raw[0], u16Raw[1] = 0xFF, 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(u16Raw[2+i*2:], u)
	}
	u16File := filepath.Join(srcDir, "fleet_u16_export")
	if err := os.WriteFile(u16File, u16Raw, 0o600); err != nil {
		t.Fatalf("WriteFile(u16File): %v", err)
	}
	var u16Out, u16Err bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"--lang", "en", "config", "import", u16File,
	}, strings.NewReader(""), &u16Out, &u16Err); code != 0 {
		t.Fatalf("UTF-16LE import 失败: code=%d stderr=%q stdout=%q", code, u16Err.String(), u16Out.String())
	}
	assertE2ENodeExists(t, "u16-node", true)

	// Forbidden secret columns must never be bypassed by --column-map or --ignore-unknown-columns.
	secretFile := filepath.Join(srcDir, "secret.csv")
	if err := os.WriteFile(secretFile, []byte("name,host,user,password\nleak-1,192.0.2.99,ops,pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{
		{"--ignore-unknown-columns"},
		{"--column-map", "password=description"},
		{"--column-map", "private_key=note"},
	} {
		args := append([]string{"--lang", "en", "config", "import", secretFile}, extra...)
		var sOut, sErr bytes.Buffer
		if code := runProcessWithContext(context.Background(), args, strings.NewReader(""), &sOut, &sErr); code == 0 {
			t.Fatalf("forbidden column bypassed with %v: stdout=%q", extra, sOut.String())
		}
	}
	assertE2ENodeExists(t, "leak-1", false)
	assertZeroRemainingLocks(t, xopsHome)
}

func assertHasWarningCode(t *testing.T, warns []struct {
	Code string `json:"code"`
}, want string) {
	t.Helper()
	for _, w := range warns {
		if w.Code == want {
			return
		}
	}
	t.Fatalf("missing warning code %q in %+v", want, warns)
}
