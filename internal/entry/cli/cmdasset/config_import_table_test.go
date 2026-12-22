package cmdasset_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestDetectImportFormatFromContent_EncodedAndAliases(t *testing.T) {
	defer goleak.VerifyNone(t)

	encodeU16 := func(s string, bo binary.ByteOrder) []byte {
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
	gbSample := []byte{
		0xb5, 0xbc, 0xb3, 0xf6, 0xc7, 0xe5, 0xb5, 0xa5, 0x0a,
		0xc3, 0xfb, 0xb3, 0xc6, 0x2c, 0x49, 0x50, 0xb5, 0xd8, 0xd6, 0xb7, 0x2c,
		0xb6, 0xcb, 0xbf, 0xda, 0x2c, 0xd3, 0xc3, 0xbb, 0xa7, 0x0a,
		0x77, 0x65, 0x62, 0x2d, 0x31, 0x2c, 0x31, 0x39, 0x32, 0x2e, 0x30, 0x2e, 0x32, 0x2e, 0x31, 0x2c, 0x32, 0x32, 0x2c, 0x6f, 0x70, 0x73, 0x0a,
	}

	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"addr_header", []byte("alias,addr,port,user\nweb,192.0.2.1,22,ops\n"), "csv"},
		{"password_header_detected_as_csv", []byte("name,host,user,password\nweb,192.0.2.1,ops,pw\n"), "csv"},
		{"gb18030_chinese_with_preamble", gbSample, "csv"},
		{"utf16le_addr", encodeU16("服务器清单\nname,addr,user\nweb,192.0.2.1,ops\n", binary.LittleEndian), "csv"},
		{"utf16be_zh", encodeU16("名称,ip地址,用户\nweb,192.0.2.1,ops\n", binary.BigEndian), "csv"},
		{"openssh_config", []byte("# comment\nHost bastion\n  HostName 192.0.2.1\n  User ops\n"), "openssh"},
		{"empty_col_header", []byte("资产编号,IP地址,端口,用户名,,负责人\n"), "csv"},
		{"spaced_extra_col_header", []byte("host,user,Server Owner\n192.0.2.1,ops,alice\n"), "csv"},
		{"xlsx_zip_magic", []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 'x', 'l', '/', 'w'}, "xlsx"},
		{"utf8_bom_invalid_body_rejected", []byte{0xEF, 0xBB, 0xBF, 0xFF, 0xFE}, ""},
		{"binary_nul_undetected", []byte{0xD0, 0xCF, 0x11, 0xE0, 0x00, 0x01}, ""},
	}
	for _, tc := range cases {
		if got := assetfmt.DetectImportFormatFromContent(tc.raw); got != tc.want {
			t.Fatalf("%s: DetectImportFormatFromContent = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := assetfmt.DetectImportFormatFromPath("/tmp/fleet.XLSX"); got != "xlsx" {
		t.Fatalf("DetectImportFormatFromPath(.XLSX) = %q, want xlsx", got)
	}
	if !assetfmt.IsOLE2Content([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1}) {
		t.Fatal("IsOLE2Content expected true for OLE2 magic")
	}
}

func TestRunConfigImport_TabularFlagsAndValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	stub := &p4ProfileStub{p3AssetStub: &p3AssetStub{}}
	rt, _, errBuf := newP4Runtime(t, stub, "机器IP,登录名,部门\n192.0.2.1,ops,infra\n")
	code := cmdasset.RunConfig(context.Background(), rt, []string{
		"import", "--format", "csv", "--stdin",
		"--ignore-unknown-columns",
		"--column-map", "机器IP=host",
		"--column-map", "登录名=user",
		"--profile", "prod-pw,jump-eu",
		"--profile", "prod-pw",
		"--auth-kind", "password_prompt",
		"--default-user", "ops",
		"--sheet", "Servers",
	})
	if code != clikit.ExitOK {
		t.Fatalf("config import with tabular flags failed: code=%d stderr=%q", code, errBuf.String())
	}
	req := stub.lastImportReq
	if !req.IgnoreUnknownColumns || req.ColumnMap["机器IP"] != "host" || req.ColumnMap["登录名"] != "user" {
		t.Fatalf("tabular flags not forwarded to ImportRequest: %+v", req)
	}
	if len(req.DefaultProfiles) != 2 || req.DefaultProfiles[0].String() != "prod-pw" || req.DefaultProfiles[1].String() != "jump-eu" ||
		req.DefaultAuthKind != "password_prompt" || req.Sheet != "Servers" {
		t.Fatalf("Slice 2 flags not forwarded cleanly: %+v", req)
	}
	if u, ok := req.DefaultUser.Get(); !ok || u.String() != "ops" {
		t.Fatalf("DefaultUser not forwarded: %+v", req.DefaultUser)
	}

	rtID, _, errBufID := newP4Runtime(t, stub, "host\n192.0.2.1\n")
	if c := cmdasset.RunConfig(context.Background(), rtID, []string{"import", "--format", "csv", "--stdin", "--identity", "corp-ssh"}); c != clikit.ExitOK {
		t.Fatalf("config import with --identity failed: code=%d stderr=%q", c, errBufID.String())
	}
	if id, ok := stub.lastImportReq.DefaultIdentity.Get(); !ok || id.String() != "corp-ssh" {
		t.Fatalf("DefaultIdentity not forwarded: %+v", stub.lastImportReq.DefaultIdentity)
	}

	for _, badArgs := range [][]string{
		{"import", "--format", "csv", "--stdin", "--column-map", "no-equals"},
		{"import", "--format", "csv", "--stdin", "--column-map", "=host"},
		{"import", "--format", "csv", "--stdin", "--column-map", "src="},
		{"import", "--format", "csv", "--stdin", "--column-map", "IP=host", "--column-map", "ip=addr"},
		{"import", "--format", "csv", "--stdin", "--identity", "corp-ssh", "--auth-kind", "agent"},
		{"import", "--format", "csv", "--stdin", "--auth-kind", "password"},
		{"import", "--format", "csv", "--stdin", "--profile", "p1,p2,p3,p4,p5,p6,p7,p8,p9"},
		{"import", "--format", "csv", "--stdin", "--profile", " , "},
		{"import", "--format", "csv", "--stdin", "--sheet", " "},
		{"import", "legacy.xls"},
	} {
		rtBad, _, _ := newP4Runtime(t, &p4ProfileStub{p3AssetStub: &p3AssetStub{}}, "host,user\n192.0.2.1,ops\n")
		if c := cmdasset.RunConfig(context.Background(), rtBad, badArgs); c != clikit.ExitUsage {
			t.Fatalf("bad args %v expected ExitUsage, got %d", badArgs, c)
		}
	}

	// OLE2 magic from stdin without --format must fail with ExitUsage.
	rtOLE, _, errOLE := newP4Runtime(t, &p4ProfileStub{p3AssetStub: &p3AssetStub{}}, string([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1}))
	if c := cmdasset.RunConfig(context.Background(), rtOLE, []string{"import", "--stdin"}); c != clikit.ExitUsage || !strings.Contains(errOLE.String(), ".xls") {
		t.Fatalf("OLE2 stdin expected ExitUsage mentioning .xls, got code=%d stderr=%q", c, errOLE.String())
	}

	for _, loc := range []domi18n.Locale{domi18n.LocaleZh, domi18n.LocaleEn} {
		var outBuf bytes.Buffer
		rtHelp := &clikit.Runtime{Stdout: &outBuf, Catalog: cat, Localizer: cat.For(loc)}
		if c := cmdasset.RunConfig(context.Background(), rtHelp, []string{"import", "--help"}); c != clikit.ExitOK {
			t.Fatalf("import --help (%s) exit=%d", loc, c)
		}
		helpText := outBuf.String()
		if !strings.Contains(helpText, "--ignore-unknown-columns") || !strings.Contains(helpText, "--column-map") || !strings.Contains(helpText, "alias,host,port,user") {
			t.Fatalf("import --help (%s) missing updated docs:\n%s", loc, helpText)
		}
	}
}
