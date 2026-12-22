package store_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestCSVImporter_EncodingsTranscodeAndLocalizedWarnings(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
	imp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatalf("NewCSVImporter: %v", err)
	}

	csvText := "导出报告\n名称,IP地址,端口,用户名,标签,备注\nweb-01,192.0.2.10,2222,ops,\"prod,web\",北京节点\n"
	gbBytes := []byte{
		0xb5, 0xbc, 0xb3, 0xf6, 0xb1, 0xa8, 0xb8, 0xe6, 0x0a,
		0xc3, 0xfb, 0xb3, 0xc6, 0x2c, 0x49, 0x50, 0xb5, 0xd8, 0xd6, 0xb7, 0x2c,
		0xb6, 0xcb, 0xbf, 0xda, 0x2c, 0xd3, 0xc3, 0xbb, 0xa7, 0xc3, 0xfb, 0x2c,
		0xb1, 0xea, 0xc7, 0xa9, 0x2c, 0xb1, 0xb8, 0xd7, 0xa2, 0x0a,
		0x77, 0x65, 0x62, 0x2d, 0x30, 0x31, 0x2c, 0x31, 0x39, 0x32, 0x2e, 0x30, 0x2e, 0x32, 0x2e, 0x31, 0x30, 0x2c,
		0x32, 0x32, 0x32, 0x32, 0x2c, 0x6f, 0x70, 0x73, 0x2c, 0x22, 0x70, 0x72, 0x6f, 0x64, 0x2c, 0x77, 0x65, 0x62, 0x22, 0x2c,
		0xb1, 0xb1, 0xbe, 0xa9, 0xbd, 0xda, 0xb5, 0xe3, 0x0a,
	}
	assertEncodedImport := func(label string, raw []byte, wantEnc string) {
		t.Helper()
		b, iErr := imp.Import(ctx, label+".csv", strings.NewReader(string(raw)))
		if iErr != nil {
			t.Fatalf("%s import failed: %v", label, iErr)
		}
		if len(b.Nodes()) != 1 || b.Nodes()[0].ID().String() != "web-01" || b.Nodes()[0].Description() != "北京节点" {
			t.Fatalf("%s node mismatch: %+v", label, b.Nodes())
		}
		if got := tagStrings(b.Nodes()[0].Tags()); !slices.Equal(got, []string{"prod", "web"}) {
			t.Fatalf("%s tags mismatch: %v", label, got)
		}
		if b.Hosts()[0].Endpoint().Port() != 2222 {
			t.Fatalf("%s port mismatch: %d", label, b.Hosts()[0].Endpoint().Port())
		}
		assertWarningCodeText(t, enLoc, zhLoc, b.Warnings(), "table_transcoded_encoding", wantEnc)
		assertWarningCodeText(t, enLoc, zhLoc, b.Warnings(), "table_skipped_preamble_rows", "1")
	}

	assertEncodedImport("gb18030", gbBytes, "gb18030")
	assertEncodedImport("utf16le", encodeCSVUTF16(csvText, binary.LittleEndian), "utf-16le")
	assertEncodedImport("utf16be", encodeCSVUTF16(csvText, binary.BigEndian), "utf-16be")

	corrupt := strings.NewReader(string([]byte{0xD0, 0xCF, 0x11, 0xE0, 0x00}))
	if _, badErr := imp.Import(ctx, "corrupt.csv", corrupt); !errors.Is(badErr, store.ErrInvalidCSV) || !errors.Is(badErr, ports.ErrCorruptData) {
		t.Fatalf("bad encoding expected ErrInvalidCSV+ErrCorruptData, got %v", badErr)
	} else {
		assertBilingualErrorRender(t, enLoc, zhLoc, badErr)
	}
}

func TestCSVImporter_HostPortMissingNameAndDerivedIDs(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
	imp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatalf("NewCSVImporter: %v", err)
	}

	csvText := strings.Join([]string{
		"addr,port,user",
		"192.0.2.10:2222,,ops",
		"192.0.2.10,2200.0,ops",
		"[2001:db8::1]:2223,,ops",
		"[2001:db8::3],,ops",
		"2001:db8::2,,ops",
		"app.example.com:2201,,deploy",
	}, "\n") + "\n"
	b, err := imp.Import(ctx, "derived.csv", strings.NewReader(csvText))
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if len(b.Nodes()) != 6 {
		t.Fatalf("want 6 nodes, got %d", len(b.Nodes()))
	}
	hostByID := make(map[string]inventory.Host, len(b.Hosts()))
	for _, h := range b.Hosts() {
		hostByID[h.ID().String()] = h
	}
	nodeByID := make(map[string]inventory.Node, len(b.Nodes()))
	for _, n := range b.Nodes() {
		nodeByID[n.ID().String()] = n
	}
	appNode, ok := nodeByID["app.example.com"]
	if !ok || hostByID[appNode.HostRef().String()].Endpoint().Port() != 2201 {
		t.Fatalf("app.example.com node/port mismatch: ok=%v node=%+v", ok, appNode)
	}
	var dupPorts []uint16
	for _, h := range b.Hosts() {
		if h.Endpoint().Host().String() == "192.0.2.10" {
			dupPorts = append(dupPorts, h.Endpoint().Port())
		}
	}
	slices.Sort(dupPorts)
	if !slices.Equal(dupPorts, []uint16{2200, 2222}) {
		t.Fatalf("192.0.2.10 ports = %v, want [2200 2222]", dupPorts)
	}
	var ipNodeIDs []string
	for _, n := range b.Nodes() {
		if hostByID[n.HostRef().String()].Endpoint().Host().String() == "192.0.2.10" {
			ipNodeIDs = append(ipNodeIDs, n.ID().String())
		}
	}
	slices.Sort(ipNodeIDs)
	if len(ipNodeIDs) != 2 || ipNodeIDs[1] != ipNodeIDs[0]+"-2" {
		t.Fatalf("duplicate bare IP derived IDs should disambiguate with -2: %v", ipNodeIDs)
	}
	v6Ports := make(map[string]uint16)
	for _, h := range b.Hosts() {
		if h.Endpoint().Host().IsIPv6() {
			v6Ports[h.Endpoint().Host().String()] = h.Endpoint().Port()
		}
	}
	if v6Ports["2001:db8::1"] != 2223 || v6Ports["2001:db8::2"] != 22 || v6Ports["2001:db8::3"] != 22 {
		t.Fatalf("IPv6 ports mismatch: %v", v6Ports)
	}
	assertWarningCodeText(t, enLoc, zhLoc, b.Warnings(), "table_derived_node_id", "app.example.com")

	// Conflicting host:port + explicit port must fail closed.
	if _, err := imp.Import(ctx, "conflict.csv", strings.NewReader("name,addr,port,user\nw1,192.0.2.10:2222,22,ops\n")); !errors.Is(err, store.ErrInvalidCSV) {
		t.Fatalf("conflicting host:port and port expected ErrInvalidCSV, got %v", err)
	}
	// Non-integer float port must fail closed.
	if _, err := imp.Import(ctx, "float.csv", strings.NewReader("name,addr,port,user\nw1,192.0.2.10,22.5,ops\n")); !errors.Is(err, store.ErrInvalidCSV) {
		t.Fatalf("float port 22.5 expected ErrInvalidCSV, got %v", err)
	}
	// Headerless mode must still reject empty alias.
	if _, err := imp.Import(ctx, "emptyalias.csv", strings.NewReader(",192.0.2.10,22,ops\n")); !errors.Is(err, store.ErrInvalidCSV) {
		t.Fatalf("headerless empty alias expected ErrInvalidCSV, got %v", err)
	}
}

func TestCSVImporter_TabularOptionsAndPasswordHint(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
	imp, err := store.NewCSVImporter(store.CSVImporterSpec{ReadFS: osfs.NewOperatorReadFS()})
	if err != nil {
		t.Fatalf("NewCSVImporter: %v", err)
	}

	tabOpts, err := ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{
		IgnoreUnknownColumns: true,
		ColumnMap:            map[string]string{"机器IP": "host"},
	})
	if err != nil {
		t.Fatalf("NewTabularImportOptions: %v", err)
	}
	raw := "机器IP,user,部门,机房\n192.0.2.50,ops,infra,bj1\n"
	b, err := ports.ImportWithTabularOptions(ctx, imp, "opt.csv", strings.NewReader(raw), tabOpts)
	if err != nil {
		t.Fatalf("ImportWithTabularOptions failed: %v", err)
	}
	if len(b.Nodes()) != 1 {
		t.Fatalf("want 1 node, got %d", len(b.Nodes()))
	}
	assertWarningCodeText(t, enLoc, zhLoc, b.Warnings(), "table_ignored_columns", "部门")

	dir := t.TempDir()
	csvFile := filepath.Join(dir, "ops.csv")
	if err := os.WriteFile(csvFile, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	fp, err := pathalg.ParseLocalSourcePath(csvFile)
	if err != nil {
		t.Fatal(err)
	}
	bFile, err := ports.ImportFileWithTabularOptions(ctx, imp, fp, ports.DefaultFileImportOptions(), tabOpts)
	if err != nil || len(bFile.Nodes()) != 1 {
		t.Fatalf("ImportFileWithTabularOptions failed: len=%d err=%v", len(bFile.Nodes()), err)
	}

	// Zero-value TabularImportOptions must fail closed.
	var zeroOpts ports.TabularImportOptions
	if _, err := imp.ImportWithOptions(ctx, "z.csv", strings.NewReader(raw), zeroOpts); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero TabularImportOptions expected ErrInvalidArgument, got %v", err)
	}

	// Password and high-risk secret columns must never be ignored and must explain why.
	for _, col := range []string{"password", "passwd", "pass", "密码", "口令", "登录密码"} {
		pwCSV := "host,user," + col + "\n192.0.2.1,ops,secret\n"
		_, pwErr := imp.ImportWithOptions(ctx, "pw.csv", strings.NewReader(pwCSV), tabOpts)
		if !errors.Is(pwErr, store.ErrPlaintextSecretForbidden) {
			t.Fatalf("password column %q expected ErrPlaintextSecretForbidden, got %v", col, pwErr)
		}
		if !strings.Contains(zhLoc.RenderError(pwErr), "config.yaml") || !strings.Contains(enLoc.RenderError(pwErr), "config.yaml") {
			t.Fatalf("password column %q error lacks actionable hint: zh=%q en=%q", col, zhLoc.RenderError(pwErr), enLoc.RenderError(pwErr))
		}
	}

	// Non-tabular OpenSSH importer rejects non-empty tabular options with ErrUnsupported.
	sshImp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ports.ImportWithTabularOptions(ctx, sshImp, "cfg", strings.NewReader("Host a\n  HostName 192.0.2.1\n  User ops\n"), tabOpts); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("OpenSSH with tabular options expected ErrUnsupported, got %v", err)
	}
}

func encodeCSVUTF16(s string, bo binary.ByteOrder) []byte {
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

func tagStrings(tags []inventory.Tag) []string {
	out := make([]string, len(tags))
	for i, t := range tags {
		out[i] = t.String()
	}
	return out
}

func assertWarningCodeText(t *testing.T, enLoc, zhLoc *i18n.Localizer, warnings []inventory.ImportWarning, code, wantSubstr string) {
	t.Helper()
	var matched bool
	for _, w := range warnings {
		if w.Code() != code {
			continue
		}
		matched = true
		msg, hasLoc := w.LocalizedMessage().Get()
		if !hasLoc || !msg.IsValid() {
			t.Fatalf("warning %s missing LocalizedMessage", code)
		}
		enText, zhText := enLoc.Render(msg), zhLoc.Render(msg)
		if strings.ContainsAny(zhText, "{}") {
			t.Fatalf("warning %s contains unrendered placeholder: zh=%q", code, zhText)
		}
		if strings.Contains(enText, wantSubstr) && strings.Contains(zhText, wantSubstr) {
			return
		}
	}
	if !matched {
		t.Fatalf("missing expected warning code %q in %+v", code, warnings)
	}
	t.Fatalf("warning code %q found, but none contained %q in both en and zh: %+v", code, wantSubstr, warnings)
}
