package codebudget

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

type pkgSymbolIndex struct {
	local    map[string]bool
	imported map[string]bool
}

type declDocTarget struct {
	doc        *ast.CommentGroup
	symName    string
	recvType   string
	ownMembers map[string]bool
}

func collectPackageSymbols(pass *analysis.Pass) pkgSymbolIndex {
	idx := pkgSymbolIndex{
		local:    make(map[string]bool),
		imported: make(map[string]bool),
	}
	if pass == nil {
		return idx
	}
	collectPkgScopeSymbols(pass, idx.local)
	for _, file := range pass.Files {
		collectFileLocalSymbols(file, idx.local)
	}
	collectImportedSymbols(pass, idx.imported)
	return idx
}

func collectPkgScopeSymbols(pass *analysis.Pass, dst map[string]bool) {
	if pass.Pkg == nil || pass.Pkg.Scope() == nil {
		return
	}
	for _, name := range pass.Pkg.Scope().Names() {
		addDeclSymbolName(dst, name)
	}
}

func collectImportedSymbols(pass *analysis.Pass, dst map[string]bool) {
	if pass.TypesInfo == nil {
		return
	}
	for _, obj := range pass.TypesInfo.Uses {
		if obj != nil && obj.Pkg() != nil && obj.Pkg() != pass.Pkg {
			dst[obj.Name()] = true
		}
	}
}

func collectFileLocalSymbols(file *ast.File, dst map[string]bool) {
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name != nil {
				addDeclSymbolName(dst, d.Name.Name)
			}
		case *ast.GenDecl:
			collectGenDeclSymbols(d, dst)
		}
	}
}

func collectGenDeclSymbols(gen *ast.GenDecl, dst map[string]bool) {
	if gen.Tok == token.IMPORT {
		return
	}
	for _, spec := range gen.Specs {
		collectSpecSymbols(spec, dst)
	}
}

func collectSpecSymbols(spec ast.Spec, dst map[string]bool) {
	switch s := spec.(type) {
	case *ast.TypeSpec:
		if s.Name != nil {
			addDeclSymbolName(dst, s.Name.Name)
		}
	case *ast.ValueSpec:
		for _, id := range s.Names {
			if id != nil {
				addDeclSymbolName(dst, id.Name)
			}
		}
	}
}

func addDeclSymbolName(dst map[string]bool, name string) {
	if name != "" && name != "_" && name != "init" {
		dst[name] = true
	}
}

func checkFileDocSymbolMatch(file *ast.File, syms pkgSymbolIndex) []vetutil.Diag {
	var diags []vetutil.Diag
	for _, decl := range file.Decls {
		target, ok := extractDeclDocTarget(decl)
		if !ok {
			continue
		}
		if d, mismatched := checkDeclDocSymbol(target, syms); mismatched {
			diags = append(diags, d)
		}
	}
	return diags
}

func extractDeclDocTarget(decl ast.Decl) (declDocTarget, bool) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Doc == nil || d.Name == nil || d.Name.Name == "_" {
			return declDocTarget{}, false
		}
		return declDocTarget{
			doc:      d.Doc,
			symName:  d.Name.Name,
			recvType: receiverTypeName(d.Recv),
		}, true
	case *ast.GenDecl:
		return extractGenDeclDocTarget(d)
	default:
		return declDocTarget{}, false
	}
}

func extractGenDeclDocTarget(gen *ast.GenDecl) (declDocTarget, bool) {
	if gen.Doc == nil || gen.Tok == token.IMPORT || len(gen.Specs) != 1 {
		return declDocTarget{}, false
	}
	switch s := gen.Specs[0].(type) {
	case *ast.TypeSpec:
		if s.Name == nil || s.Name.Name == "_" {
			return declDocTarget{}, false
		}
		return declDocTarget{
			doc:        gen.Doc,
			symName:    s.Name.Name,
			ownMembers: collectTypeMemberNames(s.Type),
		}, true
	case *ast.ValueSpec:
		if len(s.Names) != 1 || s.Names[0] == nil || s.Names[0].Name == "_" {
			return declDocTarget{}, false
		}
		return declDocTarget{
			doc:     gen.Doc,
			symName: s.Names[0].Name,
		}, true
	default:
		return declDocTarget{}, false
	}
}

func collectTypeMemberNames(expr ast.Expr) map[string]bool {
	var fields *ast.FieldList
	switch t := expr.(type) {
	case *ast.StructType:
		fields = t.Fields
	case *ast.InterfaceType:
		fields = t.Methods
	default:
		return nil
	}
	if fields == nil || len(fields.List) == 0 {
		return nil
	}
	members := make(map[string]bool)
	for _, f := range fields.List {
		for _, id := range f.Names {
			if id != nil && id.Name != "_" {
				members[id.Name] = true
			}
		}
	}
	return members
}

func receiverTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return unwrapIdentName(recv.List[0].Type)
}

func unwrapIdentName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return unwrapIdentName(t.X)
	case *ast.IndexExpr:
		return unwrapIdentName(t.X)
	case *ast.IndexListExpr:
		return unwrapIdentName(t.X)
	case *ast.Ident:
		return t.Name
	default:
		return ""
	}
}

func checkDeclDocSymbol(target declDocTarget, syms pkgSymbolIndex) (vetutil.Diag, bool) {
	firstLine, pos, end, ok := firstDocProseLine(target.doc)
	if !ok {
		return vetutil.Diag{}, false
	}
	word, member, nextByte := parseLeadingDocIdent(firstLine)
	if word == "" || nextByte == '-' || nextByte == '/' {
		return vetutil.Diag{}, false
	}
	if member != "" {
		return checkQualifiedDocSymbol(target, syms, word, member, pos, end)
	}
	if word == target.symName || target.ownMembers[word] {
		return vetutil.Diag{}, false
	}
	if isMismatchedDocIdent(word, syms) {
		return newDocMismatchDiag(pos, end, word, target.symName), true
	}
	return vetutil.Diag{}, false
}

func checkQualifiedDocSymbol(
	target declDocTarget,
	syms pkgSymbolIndex,
	word, member string,
	pos, end token.Pos,
) (vetutil.Diag, bool) {
	if target.recvType != "" {
		if word == target.recvType && member == target.symName {
			return vetutil.Diag{}, false
		}
		if word == target.recvType {
			return newDocMismatchDiag(pos, end, word+"."+member, target.recvType+"."+target.symName), true
		}
	} else if word == target.symName {
		return vetutil.Diag{}, false
	}
	if isMismatchedDocIdent(word, syms) {
		return newDocMismatchDiag(pos, end, word+"."+member, target.symName), true
	}
	return vetutil.Diag{}, false
}

func newDocMismatchDiag(pos, end token.Pos, got, want string) vetutil.Diag {
	return vetutil.Diag{
		Pos: pos,
		End: end,
		Msg: fmt.Sprintf("codebudget: 文档注释首词 %q 与目标声明 %q 不一致，疑似注释错位或残留旧符号名", got, want),
	}
}

func firstDocProseLine(doc *ast.CommentGroup) (string, token.Pos, token.Pos, bool) {
	for _, c := range doc.List {
		if isDocDirectiveComment(c) {
			continue
		}
		for _, line := range vetutil.ParseCommentLines(c) {
			if line != "" && !isDocDirectiveLine(line) {
				return line, c.Pos(), c.End(), true
			}
		}
	}
	return "", token.NoPos, token.NoPos, false
}

func isDocDirectiveComment(c *ast.Comment) bool {
	if c == nil || !strings.HasPrefix(c.Text, "//") {
		return false
	}
	t := c.Text
	return isMachineDirectiveLine(t) ||
		strings.HasPrefix(t, "//nolint") ||
		strings.HasPrefix(t, "//line ") ||
		strings.HasPrefix(t, "//export ") ||
		strings.HasPrefix(t, "//extern ") ||
		strings.HasPrefix(t, "//sys:")
}

func isDocDirectiveLine(line string) bool {
	return strings.HasPrefix(line, "go:") ||
		strings.HasPrefix(line, "xops:") ||
		strings.HasPrefix(line, "nolint") ||
		strings.HasPrefix(line, "+build")
}

func parseLeadingDocIdent(line string) (word, member string, nextByte byte) {
	w, rest := scanASCIIIdent(line)
	if w == "" {
		return "", "", 0
	}
	if len(rest) > 1 && rest[0] == '.' {
		if m, afterMember := scanASCIIIdent(rest[1:]); m != "" {
			if len(afterMember) > 0 {
				return w, m, afterMember[0]
			}
			return w, m, 0
		}
	}
	if len(rest) > 0 {
		return w, "", rest[0]
	}
	return w, "", 0
}

func scanASCIIIdent(s string) (ident, rest string) {
	if s == "" || !isASCIIIdentStart(s[0]) {
		return "", s
	}
	i := 1
	for i < len(s) && isASCIIIdentContinue(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func isASCIIIdentStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isASCIIIdentContinue(b byte) bool {
	return isASCIIIdentStart(b) || (b >= '0' && b <= '9')
}

func isMismatchedDocIdent(word string, syms pkgSymbolIndex) bool {
	if syms.local[word] && len(word) >= 2 && !isCommonSentenceWord(word) {
		return true
	}
	return isExportedCamelIdent(word) && !syms.imported[word] && !isKnownExternalCamelTerm(word)
}

func isExportedCamelIdent(word string) bool {
	if len(word) < 3 || word[0] < 'A' || word[0] > 'Z' {
		return false
	}
	upperPrefix := 0
	for upperPrefix < len(word) && word[upperPrefix] >= 'A' && word[upperPrefix] <= 'Z' {
		upperPrefix++
	}
	if upperPrefix == len(word) {
		return false
	}
	seenLower := false
	for i := upperPrefix; i < len(word); i++ {
		if word[i] >= 'a' && word[i] <= 'z' {
			seenLower = true
		} else if seenLower && word[i] >= 'A' && word[i] <= 'Z' {
			return true
		}
	}
	if upperPrefix < 2 {
		return false
	}
	lowerRun := 0
	for i := upperPrefix; i < len(word) && word[i] >= 'a' && word[i] <= 'z'; i++ {
		lowerRun++
	}
	return lowerRun >= 2
}

func isCommonSentenceWord(word string) bool {
	switch word {
	case "An", "As", "At", "By", "If", "In", "Is", "It", "No", "Of", "On", "Or", "To",
		"The", "For", "This", "That", "When", "With", "From", "Into", "Only", "Note":
		return true
	default:
		return false
	}
}

func isKnownExternalCamelTerm(word string) bool {
	switch word {
	case "OpenSSH", "ControlMaster", "ControlPersist", "ControlPath",
		"FreeDesktop", "PowerShell", "WinSock", "DirectTTY", "KeepAlive",
		"FreeBSD", "OpenBSD", "NetBSD", "MacOS", "GitHub", "GitLab",
		"JavaScript", "TypeScript", "GoDoc", "GoFmt", "DevOps":
		return true
	default:
		return false
	}
}
