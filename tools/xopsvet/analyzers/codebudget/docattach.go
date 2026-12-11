package codebudget

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/wentf9/xops-cli/tools/xopsvet/internal/vetutil"
	"golang.org/x/tools/go/analysis"
)

type directiveTargets struct {
	attached   map[*ast.CommentGroup]bool
	paramLists []*ast.FieldList
}

func checkFileDocAttach(pass *analysis.Pass, file *ast.File, syms pkgSymbolIndex) []vetutil.Diag {
	if pass == nil || file == nil {
		return nil
	}
	var diags []vetutil.Diag
	diags = append(diags, checkFileDirectiveAttachment(pass.Fset, file)...)
	diags = append(diags, checkFileDocSymbolMatch(file, syms)...)
	return diags
}

func checkFileDirectiveAttachment(fset *token.FileSet, file *ast.File) []vetutil.Diag {
	targets := collectDirectiveTargets(file)
	var diags []vetutil.Diag
	for _, cg := range file.Comments {
		firstDir := firstXopsDirectiveComment(cg)
		if firstDir == nil {
			continue
		}
		diags = append(diags, checkDirectiveGroupSpacers(cg)...)
		if !targets.attached[cg] && !matchesAdjacentParamList(fset, cg, targets.paramLists) {
			diags = append(diags, vetutil.Diag{
				Pos: firstDir.Pos(),
				End: firstDir.End(),
				Msg: "codebudget: //xops 指令必须紧贴目标声明，禁止与声明之间存在空行或脱离声明孤立存在",
			})
		}
	}
	return diags
}

func collectDirectiveTargets(file *ast.File) directiveTargets {
	t := directiveTargets{attached: make(map[*ast.CommentGroup]bool)}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			addAttachedGroup(t.attached, x.Doc)
		case *ast.GenDecl:
			if x.Tok != token.IMPORT && len(x.Specs) == 1 {
				addAttachedGroup(t.attached, x.Doc)
			}
		case *ast.TypeSpec:
			addAttachedGroup(t.attached, x.Doc)
			addAttachedGroup(t.attached, x.Comment)
		case *ast.ValueSpec:
			addAttachedGroup(t.attached, x.Doc)
			addAttachedGroup(t.attached, x.Comment)
		case *ast.Field:
			addAttachedGroup(t.attached, x.Doc)
			addAttachedGroup(t.attached, x.Comment)
		case *ast.FuncType:
			if x.Params != nil && len(x.Params.List) > 0 {
				t.paramLists = append(t.paramLists, x.Params)
			}
		}
		return true
	})
	return t
}

func addAttachedGroup(dst map[*ast.CommentGroup]bool, cg *ast.CommentGroup) {
	if cg != nil {
		dst[cg] = true
	}
}

func firstXopsDirectiveComment(cg *ast.CommentGroup) *ast.Comment {
	if cg == nil {
		return nil
	}
	for _, c := range cg.List {
		if commentHasXopsDirective(c) {
			return c
		}
	}
	return nil
}

func commentHasXopsDirective(c *ast.Comment) bool {
	if c == nil {
		return false
	}
	if strings.HasPrefix(c.Text, "//") && !strings.HasPrefix(c.Text, "//xops:") {
		return false
	}
	for _, line := range vetutil.ParseCommentLines(c) {
		if _, ok := vetutil.ParseLineDirective(line, c.Pos()); ok {
			return true
		}
	}
	return false
}

func checkDirectiveGroupSpacers(cg *ast.CommentGroup) []vetutil.Diag {
	var diags []vetutil.Diag
	seenContent := false
	seenDirective := false
	prevBlank := false
	for _, c := range cg.List {
		if isBlankLineComment(c) {
			if !seenContent || seenDirective || prevBlank {
				diags = append(diags, vetutil.Diag{
					Pos: c.Pos(),
					End: c.End(),
					Msg: "codebudget: //xops 指令注释块禁止包含孤立或多余的空白 // 占位行",
				})
			}
			prevBlank = true
			continue
		}
		prevBlank = false
		if commentHasXopsDirective(c) {
			seenDirective = true
		} else {
			seenContent = true
		}
	}
	return diags
}

func isBlankLineComment(c *ast.Comment) bool {
	return c != nil &&
		strings.HasPrefix(c.Text, "//") &&
		strings.TrimSpace(strings.TrimPrefix(c.Text, "//")) == ""
}

func matchesAdjacentParamList(fset *token.FileSet, cg *ast.CommentGroup, lists []*ast.FieldList) bool {
	if fset == nil || cg == nil {
		return false
	}
	for _, fl := range lists {
		if cg.Pos() < fl.Opening || cg.End() > fl.Closing {
			continue
		}
		for idx := range fl.List {
			if matchesAdjacentParamField(fset, cg, fl, idx) {
				return true
			}
		}
	}
	return false
}

func matchesAdjacentParamField(fset *token.FileSet, cg *ast.CommentGroup, fl *ast.FieldList, idx int) bool {
	field := fl.List[idx]
	prevEnd := fl.Opening
	if idx > 0 {
		prevEnd = fl.List[idx-1].End()
	}
	nextPos := fl.Closing
	if idx+1 < len(fl.List) {
		nextPos = fl.List[idx+1].Pos()
	}
	cgStart := fset.PositionFor(cg.Pos(), false).Line
	cgEnd := fset.PositionFor(cg.End(), false).Line
	prevLine := fset.PositionFor(prevEnd, false).Line
	fStart := fset.PositionFor(field.Pos(), false).Line
	fEnd := fset.PositionFor(field.End(), false).Line
	if cg.Pos() > prevEnd && cg.End() < field.Pos() && cgStart > prevLine && cgEnd == fStart-1 {
		return true
	}
	isBlock := len(cg.List) > 0 && strings.HasPrefix(cg.List[0].Text, "/*")
	if isBlock && cg.Pos() >= prevEnd && cg.End() <= field.Pos() && cgEnd == fStart {
		return true
	}
	return cg.Pos() >= field.End() && cg.End() <= nextPos && cgStart == fEnd && cgEnd == fEnd
}
