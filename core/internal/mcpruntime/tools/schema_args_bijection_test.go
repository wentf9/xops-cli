package tools_test

import (
	jsonv2 "encoding/json/v2"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

type toolArgsASTSpec struct {
	toolName     string
	relFile      string
	structName   string
	hiddenFields []string
}

func TestMCPToolSchemas_ASTArgsBijection(t *testing.T) {
	defer goleak.VerifyNone(t)

	schemas := loadDescriptorSchemas(t)
	specs := []toolArgsASTSpec{
		{protocol.ToolNameNodes, filepath.Join("internal", "nodeops", "args.go"), "Args", []string{"file_path", "follow_includes"}},
		{protocol.ToolNameTerminalExec, "tool_exec.go", "terminalExecArgs", nil},
		{protocol.ToolNameTerminalSession, "tool_pty.go", "terminalSessionArgs", nil},
		{protocol.ToolNameFile, "tool_file.go", "fileArgs", nil},
		{protocol.ToolNameTransfer, filepath.Join("internal", "toolutil", "transfer_args.go"), "TransferArgs", nil},
		{protocol.ToolNameTunnel, filepath.Join("internal", "toolutil", "tunnel_dto.go"), "TunnelArgs", nil},
		{protocol.ToolNameGUI, "tool_gui.go", "guiArgs", nil},
	}
	if len(schemas) != len(specs) {
		t.Fatalf("ToolDescriptors 工具数失配: got=%d want=%d", len(schemas), len(specs))
	}
	for _, sp := range specs {
		assertToolArgsBijection(t, sp, schemas[sp.toolName])
	}
	assertNestedStructBijection(t, "tool_file.go", "fileEditArg", nestedFileEditSchemaProps(t, schemas[protocol.ToolNameFile]))
	assertApprovalAbsentInAllTools(t, schemas)
}

func assertToolArgsBijection(t *testing.T, sp toolArgsASTSpec, schema map[string]any) {
	t.Helper()
	astKeys := extractStructJSONTags(t, sp.relFile, sp.structName)
	for _, hidden := range sp.hiddenFields {
		if !slices.Contains(astKeys, hidden) {
			t.Fatalf("%s.%s 缺少预期隐藏字段 %q", sp.relFile, sp.structName, hidden)
		}
	}
	wantKeys := make([]string, 0, len(astKeys))
	for _, k := range astKeys {
		if !slices.Contains(sp.hiddenFields, k) {
			wantKeys = append(wantKeys, k)
		}
	}
	slices.Sort(wantKeys)
	gotKeys := sortedMapKeys(mustSubMap(t, schema, "properties"))
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("工具 %q Schema properties 与 %s:%s JSON 标签失配:\nschema=%v\nstruct=%v", sp.toolName, sp.relFile, sp.structName, gotKeys, wantKeys)
	}
}

func assertNestedStructBijection(t *testing.T, relFile, structName string, schemaProps map[string]any) {
	t.Helper()
	wantKeys := extractStructJSONTags(t, relFile, structName)
	gotKeys := sortedMapKeys(schemaProps)
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("%s:%s JSON 标签与 Schema properties 失配:\nschema=%v\nstruct=%v", relFile, structName, gotKeys, wantKeys)
	}
}

func assertApprovalAbsentInAllTools(t *testing.T, schemas map[string]map[string]any) {
	t.Helper()
	for name, s := range schemas {
		props := mustSubMap(t, s, "properties")
		if _, exists := props["approval"]; exists {
			t.Fatalf("工具 %q Schema 严禁包含已物理删除的 approval 属性（ADR-023）", name)
		}
	}
}

func nestedFileEditSchemaProps(t *testing.T, fileSchema map[string]any) map[string]any {
	t.Helper()
	edits := mustSubMap(t, mustSubMap(t, fileSchema, "properties"), "edits")
	return mustSubMap(t, mustSubMap(t, edits, "items"), "properties")
}

func loadDescriptorSchemas(t *testing.T) map[string]map[string]any {
	t.Helper()
	defs, err := protocol.ToolDescriptors()
	if err != nil {
		t.Fatalf("ToolDescriptors: %v", err)
	}
	out := make(map[string]map[string]any, len(defs))
	for _, d := range defs {
		var obj map[string]any
		if err := jsonv2.Unmarshal(d.InputSchema, &obj); err != nil {
			t.Fatalf("Unmarshal %q schema: %v", d.Name, err)
		}
		out[d.Name] = obj
	}
	return out
}

func extractStructJSONTags(t *testing.T, relFile, structName string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relFile, nil, 0)
	if err != nil {
		t.Fatalf("ParseFile(%s): %v", relFile, err)
	}
	st := findStructType(file, structName)
	if st == nil {
		t.Fatalf("%s 未找到结构体 %s", relFile, structName)
	}
	var keys []string
	for _, f := range st.Fields.List {
		if key := parseFieldJSONTag(t, relFile, structName, f); key != "" {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

func findStructType(file *ast.File, structName string) *ast.StructType {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != structName {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				return st
			}
		}
	}
	return nil
}

func parseFieldJSONTag(t *testing.T, relFile, structName string, f *ast.Field) string {
	t.Helper()
	if f.Tag == nil {
		return ""
	}
	raw, err := strconv.Unquote(f.Tag.Value)
	if err != nil {
		t.Fatalf("%s:%s 非法标签 %s: %v", relFile, structName, f.Tag.Value, err)
	}
	val, ok := lookupStructTag(raw, "json")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(val, ",")
	if name == "" || name == "-" {
		return ""
	}
	return name
}

func lookupStructTag(tag, key string) (string, bool) {
	prefix := key + `:"`
	idx := strings.Index(tag, prefix)
	if idx < 0 {
		return "", false
	}
	rest := tag[idx+len(prefix):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return "", false
	}
	return rest[:end], true
}

func mustSubMap(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := parent[key].(map[string]any)
	if !ok {
		t.Fatalf("缺少对象成员 %q (keys=%v)", key, sortedMapKeys(parent))
	}
	return v
}

func sortedMapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
