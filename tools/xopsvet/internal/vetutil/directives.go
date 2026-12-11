package vetutil

import (
	"go/ast"
	"go/token"
	"strings"
)

type DirectiveKind uint8

const (
	DirectiveUnknown DirectiveKind = iota
	DirectiveOpaque
	DirectiveFailClosed
	DirectiveCanonicalHash
	DirectiveHashExclude
	DirectiveBorrowed
	DirectiveSyncClosure
	DirectiveSecretUse
	DirectiveDTO
	DirectiveBuildVar
)

type Directive struct {
	Kind DirectiveKind
	Arg  string
	Pos  token.Pos
	Raw  string
}

func ParseCommentLines(c *ast.Comment) []string {
	if c == nil {
		return nil
	}
	if strings.HasPrefix(c.Text, "//") {
		return []string{strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))}
	}
	body := strings.TrimSuffix(strings.TrimPrefix(c.Text, "/*"), "*/")
	var lines []string
	for raw := range strings.SplitSeq(body, "\n") {
		t := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(raw), "*"))
		if after, ok := strings.CutPrefix(t, "//"); ok {
			t = strings.TrimSpace(after)
		}
		lines = append(lines, t)
	}
	return lines
}

func ParseLineDirective(line string, pos token.Pos) (Directive, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), "xops:")
	if !ok {
		return Directive{}, false
	}
	if arg, ok := strings.CutPrefix(rest, "hash-exclude:"); ok {
		return Directive{Kind: DirectiveHashExclude, Arg: strings.TrimSpace(arg), Pos: pos, Raw: line}, true
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return Directive{}, false
	}
	kind := matchDirectiveToken(fields[0])
	if kind == DirectiveHashExclude {
		return Directive{Kind: kind, Arg: strings.TrimSpace(strings.TrimPrefix(rest, fields[0])), Pos: pos, Raw: line}, true
	}
	return Directive{Kind: kind, Pos: pos, Raw: line}, kind != DirectiveUnknown
}

func matchDirectiveToken(tok string) DirectiveKind {
	return map[string]DirectiveKind{
		"opaque":        DirectiveOpaque,
		"failclosed":    DirectiveFailClosed,
		"canonicalhash": DirectiveCanonicalHash,
		"hash-exclude":  DirectiveHashExclude,
		"borrowed":      DirectiveBorrowed,
		"syncclosure":   DirectiveSyncClosure,
		"secretuse":     DirectiveSecretUse,
		"dto":           DirectiveDTO,
		"buildvar":      DirectiveBuildVar,
	}[tok]
}

func ParseCommentGroup(cg *ast.CommentGroup) []Directive {
	if cg == nil {
		return nil
	}
	var out []Directive
	for _, c := range cg.List {
		if strings.HasPrefix(c.Text, "//") && !strings.HasPrefix(c.Text, "//xops:") {
			continue
		}
		for _, line := range ParseCommentLines(c) {
			if dir, ok := ParseLineDirective(line, c.Pos()); ok {
				out = append(out, dir)
			}
		}
	}
	return out
}

func FindDirective(cg *ast.CommentGroup, kind DirectiveKind) (Directive, bool) {
	for _, dir := range ParseCommentGroup(cg) {
		if dir.Kind == kind {
			return dir, true
		}
	}
	return Directive{}, false
}

func HasDirective(cg *ast.CommentGroup, kind DirectiveKind) bool {
	_, ok := FindDirective(cg, kind)
	return ok
}

func TypeSpecHasDirective(gen *ast.GenDecl, ts *ast.TypeSpec, kind DirectiveKind) bool {
	return ts != nil && (HasDirective(ts.Doc, kind) || HasDirective(ts.Comment, kind) ||
		(gen != nil && len(gen.Specs) == 1 && HasDirective(gen.Doc, kind)))
}

func FieldHasDirective(f *ast.Field, kind DirectiveKind) bool {
	return f != nil && (HasDirective(f.Doc, kind) || HasDirective(f.Comment, kind))
}

func FuncDeclHasDirective(fn *ast.FuncDecl, kind DirectiveKind) bool {
	return fn != nil && HasDirective(fn.Doc, kind)
}

func ParamFieldHasDirective(fset *token.FileSet, comments []*ast.CommentGroup, fl *ast.FieldList, idx int, kind DirectiveKind) bool {
	if fl == nil || idx < 0 || idx >= len(fl.List) {
		return false
	}
	f := fl.List[idx]
	if FieldHasDirective(f, kind) {
		return true
	}
	if fset == nil || len(comments) == 0 {
		return false
	}
	return paramCommentsHaveDirective(fset, comments, fl, idx, kind)
}

type paramCommentWindow struct {
	prevEnd, nextPos                token.Pos
	prevEndLine, startLine, endLine int
	sameLinePrev, sameLineNext      bool
}

func paramCommentsHaveDirective(fset *token.FileSet, comments []*ast.CommentGroup, fl *ast.FieldList, idx int, kind DirectiveKind) bool {
	f, prevEnd, nextPos, hasNext := fl.List[idx], fl.Opening, fl.Closing, idx+1 < len(fl.List)
	if idx > 0 {
		prevEnd = fl.List[idx-1].End()
	}
	if hasNext {
		nextPos = fl.List[idx+1].Pos()
	}
	prevLine, startLine, endLine := fset.Position(prevEnd).Line, fset.Position(f.Pos()).Line, fset.Position(f.End()).Line
	win := paramCommentWindow{
		prevEnd: prevEnd, nextPos: nextPos, prevEndLine: prevLine, startLine: startLine, endLine: endLine,
		sameLinePrev: idx > 0 && prevLine == startLine, sameLineNext: hasNext && fset.Position(nextPos).Line == endLine,
	}
	for _, cg := range comments {
		if HasDirective(cg, kind) && matchesParamComment(fset, cg, f, win) {
			return true
		}
	}
	return false
}

func matchesParamComment(fset *token.FileSet, cg *ast.CommentGroup, f *ast.Field, w paramCommentWindow) bool {
	startLine, endLine := fset.Position(cg.Pos()).Line, fset.Position(cg.End()).Line
	if cg.Pos() > w.prevEnd && cg.End() < f.Pos() && startLine > w.prevEndLine {
		return true
	}
	isBlock := len(cg.List) > 0 && strings.HasPrefix(cg.List[0].Text, "/*")
	if isBlock && cg.Pos() >= w.prevEnd && cg.End() <= f.Pos() && endLine == w.startLine {
		return !w.sameLinePrev || (f.Pos()-cg.End()) <= (cg.Pos()-w.prevEnd)
	}
	return cg.Pos() >= f.End() && cg.End() <= w.nextPos && startLine == w.endLine && endLine == w.endLine &&
		(!w.sameLineNext || (isBlock && (cg.Pos()-f.End()) < (w.nextPos-cg.End())))
}

func HasNolintComment(c *ast.Comment) bool {
	for _, line := range ParseCommentLines(c) {
		if rest, ok := strings.CutPrefix(line, "nolint"); ok &&
			(rest == "" || rest[0] == ':' || rest[0] == ' ' || rest[0] == '\t' || rest[0] == '/') {
			return true
		}
	}
	return false
}
