package main

import (
	"archive/zip"
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/host/store"
)

type csvSchemaJSON struct {
	OK                bool     `json:"ok"`
	Format            string   `json:"format"`
	HeaderlessColumns []string `json:"headerless_columns"`
	ForbiddenColumns  []string `json:"forbidden_columns"`
	Example           string   `json:"example"`
	Columns           []struct {
		Name    string   `json:"name"`
		Aliases []string `json:"aliases"`
	} `json:"columns"`
}

type opensshSchemaJSON struct {
	OK            bool   `json:"ok"`
	Format        string `json:"format"`
	Example       string `json:"example"`
	KeyDirectives []struct {
		Directive string `json:"directive"`
	} `json:"key_directives"`
}

func runConfigSchemaJSON(t *testing.T, format string) []byte {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runProcessWithContext(context.Background(), []string{"config", "schema", "--format", format, "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("config schema --format %s --json failed: code=%d stderr=%q", format, code, stderr.String())
	}
	return stdout.Bytes()
}

func TestConfigSchemaParityWithImporters(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("csv", testCSVSchemaParityWithImporter)
	t.Run("xlsx", testXLSXSchemaParityWithImporter)
	t.Run("openssh", testOpenSSHSchemaParityWithImporter)
}

func testCSVSchemaParityWithImporter(t *testing.T) {
	var schema csvSchemaJSON
	if err := jsonv2.Unmarshal(runConfigSchemaJSON(t, "csv"), &schema); err != nil {
		t.Fatalf("unmarshal csv schema: %v", err)
	}
	imp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatalf("NewCSVImporter: %v", err)
	}
	ctx := context.Background()

	t.Run("example_imports", func(t *testing.T) {
		bundle, err := imp.Import(ctx, "example.csv", strings.NewReader(schema.Example))
		if err != nil || len(bundle.Nodes()) != 2 {
			t.Fatalf("CSV schema example must import cleanly with 2 nodes: len=%d err=%v", len(bundle.Nodes()), err)
		}
	})

	t.Run("headerless_4_columns", func(t *testing.T) {
		if len(schema.HeaderlessColumns) != 4 {
			t.Fatalf("expected 4 headerless_columns, got %v", schema.HeaderlessColumns)
		}
		bundle, err := imp.Import(ctx, "headerless.csv", strings.NewReader("web-01,192.0.2.10,22,deploy\n"))
		if err != nil || len(bundle.Nodes()) != 1 {
			t.Fatalf("CSV headerless import failed: len=%d err=%v", len(bundle.Nodes()), err)
		}
	})

	t.Run("all_declared_columns_and_aliases", func(t *testing.T) {
		verifyCSVSchemaColumnsAccepted(t, ctx, imp, schema)
	})

	t.Run("all_forbidden_columns_rejected", func(t *testing.T) {
		for _, col := range schema.ForbiddenColumns {
			csvBody := "name,host,user," + col + "\nweb-01,192.0.2.10,deploy,secretval\n"
			if _, err := imp.Import(ctx, "bad.csv", strings.NewReader(csvBody)); !errors.Is(err, store.ErrPlaintextSecretForbidden) {
				t.Fatalf("forbidden column %q expected ErrPlaintextSecretForbidden, got %v", col, err)
			}
		}
	})

	t.Run("missing_name_and_host_port", func(t *testing.T) {
		bundle, err := imp.Import(ctx, "derived.csv", strings.NewReader("addr,user\n192.0.2.10:2222,deploy\n"))
		if err != nil || len(bundle.Nodes()) != 1 || bundle.Hosts()[0].Endpoint().Port() != 2222 {
			t.Fatalf("missing name + host:port parity failed: len=%d err=%v", len(bundle.Nodes()), err)
		}
	})
}

func verifyCSVSchemaColumnsAccepted(t *testing.T, ctx context.Context, imp *store.CSVImporter, schema csvSchemaJSON) {
	t.Helper()
	sampleVal := map[string]string{
		"name":         "web-01",
		"host":         "192.0.2.10",
		"user":         "deploy",
		"port":         "2222",
		"auth_kind":    "agent",
		"identity":     "corp-ssh",
		"profiles":     "prod-pw;jump-eu",
		"password_ref": "offline/pw1",
		"key_path":     "~/.ssh/id_ed25519",
		"cert_path":    "~/.ssh/id_ed25519-cert.pub",
		"proxy_jump":   "bastion",
		"aliases":      "w1;w2",
		"tags":         "prod;web",
		"description":  "web node",
	}
	for _, col := range schema.Columns {
		for _, hdr := range append([]string{col.Name}, col.Aliases...) {
			csvText := buildCSVWithSingleAlias(col.Name, hdr, sampleVal)
			if _, err := imp.Import(ctx, "col.csv", strings.NewReader(csvText)); err != nil {
				t.Fatalf("CSVImporter rejected schema column %q (canonical %q): %v\ncsv:\n%s", hdr, col.Name, err, csvText)
			}
		}
	}
}

func buildCSVWithSingleAlias(canonical, hdr string, sampleVal map[string]string) string {
	headers := []string{"name", "host", "user"}
	values := []string{sampleVal["name"], sampleVal["host"], sampleVal["user"]}
	switch canonical {
	case "name":
		headers[0] = hdr
	case "host":
		headers[1] = hdr
	case "user":
		headers[2] = hdr
	case "cert_path":
		headers = append(headers, "key_path", hdr)
		values = append(values, sampleVal["key_path"], sampleVal["cert_path"])
	case "identity":
		headers = []string{"name", "host", hdr}
		values = []string{sampleVal["name"], sampleVal["host"], sampleVal["identity"]}
	default:
		headers = append(headers, hdr)
		values = append(values, sampleVal[canonical])
	}
	return strings.Join(headers, ",") + "\n" + strings.Join(values, ",") + "\n"
}

func testXLSXSchemaParityWithImporter(t *testing.T) {
	var schema csvSchemaJSON
	if err := jsonv2.Unmarshal(runConfigSchemaJSON(t, "xlsx"), &schema); err != nil {
		t.Fatalf("unmarshal xlsx schema: %v", err)
	}
	if schema.Format != "xlsx" || len(schema.Columns) != 14 || len(schema.ForbiddenColumns) != 15 {
		t.Fatalf("unexpected xlsx schema: %+v", schema)
	}
	imp, err := store.NewXLSXImporter(store.XLSXImporterSpec{})
	if err != nil {
		t.Fatalf("NewXLSXImporter: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(schema.Example), "\n")
	rows := make([][]string, 0, len(lines))
	for _, line := range lines {
		rows = append(rows, strings.Split(line, ","))
	}
	raw := buildParityXLSXBytes(t, map[string][][]string{"Sheet1": rows}, []string{"Sheet1"})
	bundle, err := imp.Import(context.Background(), "example.xlsx", bytes.NewReader(raw))
	if err != nil || len(bundle.Nodes()) != 2 {
		t.Fatalf("XLSX schema example must import cleanly with 2 nodes: len=%d err=%v", len(bundle.Nodes()), err)
	}
}

func buildParityXLSXBytes(t *testing.T, sheets map[string][][]string, order []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name, body string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	var wb, rels strings.Builder
	for i, name := range order {
		num := string(rune('1' + i))
		wb.WriteString(`<sheet name="` + name + `" sheetId="` + num + `" r:id="rId` + num + `"/>`)
		rels.WriteString(`<Relationship Id="rId` + num + `" Target="worksheets/sheet` + num + `.xml"/>`)
		var ws strings.Builder
		ws.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
		for _, r := range sheets[name] {
			ws.WriteString(`<row>`)
			for _, c := range r {
				ws.WriteString(`<c t="inlineStr"><is><t>` + c + `</t></is></c>`)
			}
			ws.WriteString(`</row>`)
		}
		ws.WriteString(`</sheetData></worksheet>`)
		write("xl/worksheets/sheet"+num+".xml", ws.String())
	}
	write("xl/workbook.xml", `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`+wb.String()+`</sheets></workbook>`)
	write("xl/_rels/workbook.xml.rels", `<Relationships>`+rels.String()+`</Relationships>`)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testOpenSSHSchemaParityWithImporter(t *testing.T) {
	var schema opensshSchemaJSON
	if err := jsonv2.Unmarshal(runConfigSchemaJSON(t, "openssh"), &schema); err != nil {
		t.Fatalf("unmarshal openssh schema: %v", err)
	}
	imp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{})
	if err != nil {
		t.Fatalf("NewOpenSSHImporter: %v", err)
	}
	ctx := context.Background()

	t.Run("example_imports", func(t *testing.T) {
		bundle, err := imp.Import(ctx, "example.ssh_config", strings.NewReader(schema.Example))
		if err != nil || len(bundle.Nodes()) != 1 {
			t.Fatalf("OpenSSH schema example must import cleanly with 1 node: len=%d err=%v", len(bundle.Nodes()), err)
		}
	})

	t.Run("all_key_directives_accepted", func(t *testing.T) {
		cfg := strings.Join([]string{
			"Host bastion",
			"  HostName 192.0.2.1",
			"  User jump",
			"  Port 22",
			"  PubkeyAuthentication no",
			"  IdentityAgent none",
			"  PasswordAuthentication yes",
			"",
			"Host web-01",
			"  HostName 192.0.2.10",
			"  User deploy",
			"  Port 2222",
			"  IdentityFile ~/.ssh/id_ed25519",
			"  CertificateFile ~/.ssh/id_ed25519-cert.pub",
			"  ProxyJump bastion",
			"",
			"Host cmd-01",
			"  HostName 192.0.2.20",
			"  User ops",
			"  ProxyCommand ssh -W %h:%p bastion",
		}, "\n") + "\n"
		bundle, err := imp.Import(ctx, "directives.ssh_config", strings.NewReader(cfg))
		if err != nil || len(bundle.Nodes()) != 3 {
			t.Fatalf("OpenSSH key directives import failed: len=%d err=%v", len(bundle.Nodes()), err)
		}
		if len(schema.KeyDirectives) == 0 {
			t.Fatal("OpenSSH schema key_directives must be non-empty")
		}
	})
}
