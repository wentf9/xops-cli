// Package autotmpl 提供基于 text/template/parse 的零反射 Playbook 文本模板求值器。
package autotmpl

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"text/template/parse"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	maxExecDepth   = 10000
	maxExecSteps   = 100000
	maxPrintfWidth = 1 << 20
	maxAllocBytes  = 16 << 20
)

type execBudget struct {
	stepsLeft      int
	allocBytesLeft int64
}

type flowSignal uint8

const (
	flowNone flowSignal = iota
	flowBreak
	flowContinue
)

type variable struct {
	name  string
	value any
}

type execState struct {
	trees     map[string]*parse.Tree
	wr        io.Writer
	vars      []variable
	depth     int
	budget    *execBudget
	renderErr error
}

func Render(name, tmplText string, vars map[string]string, w io.Writer, renderErr error) error {
	trees, err := parse.Parse(name, tmplText, "{{", "}}", builtinNames())
	if err != nil {
		return domi18n.WrapSentinel(renderErr, err)
	}
	tree := trees[name]
	if tree == nil || tree.Root == nil {
		return domi18n.WrapSentinelDetail(renderErr, nil, fmt.Sprintf("template %q is empty", name))
	}
	st := &execState{
		trees:     trees,
		wr:        w,
		vars:      []variable{{name: "$", value: vars}},
		depth:     maxExecDepth,
		budget:    &execBudget{stepsLeft: maxExecSteps, allocBytesLeft: maxAllocBytes},
		renderErr: renderErr,
	}
	_, err = st.walk(vars, tree.Root)
	return err
}

func (s *execState) consumeStep() error {
	if s.budget == nil {
		return nil
	}
	if s.budget.stepsLeft <= 0 {
		return s.fail("exceeded maximum template execution steps (%d)", maxExecSteps)
	}
	s.budget.stepsLeft--
	return nil
}

func (s *execState) checkAlloc(est int64) error {
	if s.budget == nil {
		return nil
	}
	if est < 0 || est > s.budget.allocBytesLeft {
		return s.fail("template intermediate allocation exceeds limit (%d)", maxAllocBytes)
	}
	return nil
}

func (s *execState) chargeAlloc(n int64) error {
	if s.budget == nil || n <= 0 {
		return nil
	}
	if n > s.budget.allocBytesLeft {
		return s.fail("template intermediate allocation exceeds limit (%d)", maxAllocBytes)
	}
	s.budget.allocBytesLeft -= n
	return nil
}

func (s *execState) fail(format string, args ...any) error {
	return domi18n.WrapSentinelDetail(s.renderErr, nil, fmt.Sprintf(format, args...))
}

func (s *execState) push(name string, value any) {
	s.vars = append(s.vars, variable{name: name, value: value})
}

func (s *execState) mark() int {
	return len(s.vars)
}

func (s *execState) pop(mark int) {
	s.vars = s.vars[:mark]
}

func (s *execState) setVar(name string, value any) error {
	for i := len(s.vars) - 1; i >= 0; i-- {
		if s.vars[i].name == name {
			s.vars[i].value = value
			return nil
		}
	}
	return s.fail("undefined variable: %s", name)
}

func (s *execState) setTopVar(n int, value any) {
	s.vars[len(s.vars)-n].value = value
}

func (s *execState) varValue(name string) (any, error) {
	for i := len(s.vars) - 1; i >= 0; i-- {
		if s.vars[i].name == name {
			return s.vars[i].value, nil
		}
	}
	return nil, s.fail("undefined variable: %s", name)
}

func (s *execState) walk(dot any, node parse.Node) (flowSignal, error) {
	if err := s.consumeStep(); err != nil {
		return flowNone, err
	}
	switch n := node.(type) {
	case *parse.ActionNode:
		return flowNone, s.walkAction(dot, n)
	case *parse.BreakNode:
		return flowBreak, nil
	case *parse.CommentNode:
		return flowNone, nil
	case *parse.ContinueNode:
		return flowContinue, nil
	case *parse.IfNode:
		return s.walkIfOrWith(parse.NodeIf, dot, n.Pipe, n.List, n.ElseList)
	case *parse.ListNode:
		return s.walkList(dot, n)
	case *parse.RangeNode:
		return s.walkRange(dot, n)
	case *parse.TemplateNode:
		return flowNone, s.walkTemplate(dot, n)
	case *parse.TextNode:
		_, err := s.wr.Write(n.Text)
		return flowNone, err
	case *parse.WithNode:
		return s.walkIfOrWith(parse.NodeWith, dot, n.Pipe, n.List, n.ElseList)
	default:
		return flowNone, s.fail("unknown node: %s", node)
	}
}

func (s *execState) walkList(dot any, list *parse.ListNode) (flowSignal, error) {
	if list == nil {
		return flowNone, nil
	}
	for _, n := range list.Nodes {
		sig, err := s.walk(dot, n)
		if err != nil || sig != flowNone {
			return sig, err
		}
	}
	return flowNone, nil
}

func (s *execState) walkAction(dot any, n *parse.ActionNode) error {
	val, err := s.evalPipeline(dot, n.Pipe)
	if err != nil {
		return err
	}
	if len(n.Pipe.Decl) == 0 {
		return s.printValue(val)
	}
	return nil
}

func (s *execState) walkIfOrWith(typ parse.NodeType, dot any, pipe *parse.PipeNode, list, elseList *parse.ListNode) (flowSignal, error) {
	defer s.pop(s.mark())
	val, err := s.evalPipeline(dot, pipe)
	if err != nil {
		return flowNone, err
	}
	truth, ok := isTrue(val)
	if !ok {
		return flowNone, s.fail("if/with can't use %v", val)
	}
	if truth {
		if typ == parse.NodeWith {
			return s.walk(val, list)
		}
		return s.walk(dot, list)
	}
	if elseList != nil {
		return s.walk(dot, elseList)
	}
	return flowNone, nil
}

func (s *execState) walkRange(dot any, r *parse.RangeNode) (flowSignal, error) {
	defer s.pop(s.mark())
	val, err := s.evalPipeline(dot, r.Pipe)
	if err != nil {
		return flowNone, err
	}
	mark := s.mark()
	ran, err := s.iterateRangeValue(val, r, mark)
	if err != nil {
		return flowNone, err
	}
	if ran {
		return flowNone, nil
	}
	if r.ElseList != nil {
		return s.walk(dot, r.ElseList)
	}
	return flowNone, nil
}

type rangeInt interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr
}

func (s *execState) iterateRangeValue(val any, r *parse.RangeNode, mark int) (bool, error) {
	switch v := val.(type) {
	case nil:
		return false, nil
	case map[string]string:
		return s.rangeMap(v, r, mark)
	case int:
		return rangeInteger(s, v, r, mark)
	case int64:
		return rangeInteger(s, v, r, mark)
	case uint8:
		return rangeInteger(s, v, r, mark)
	case uint64:
		return rangeInteger(s, v, r, mark)
	default:
		return false, s.fail("range can't iterate over %v", val)
	}
}

func (s *execState) rangeMap(m map[string]string, r *parse.RangeNode, mark int) (bool, error) {
	if len(m) == 0 {
		return false, nil
	}
	keys := slices.Sorted(maps.Keys(m))
	for _, k := range keys {
		stopped, err := s.runRangeIter(r, mark, k, m[k])
		if err != nil {
			return true, err
		}
		if stopped {
			return true, nil
		}
	}
	return true, nil
}

func rangeInteger[T rangeInt](s *execState, n T, r *parse.RangeNode, mark int) (bool, error) {
	if len(r.Pipe.Decl) > 1 {
		return false, s.fail("can't use %d to iterate over more than one variable", n)
	}
	if n <= 0 {
		return false, nil
	}
	for i := T(0); i < n; i++ {
		stopped, err := s.runRangeIter(r, mark, nil, i)
		if err != nil {
			return true, err
		}
		if stopped {
			return true, nil
		}
	}
	return true, nil
}

func (s *execState) runRangeIter(r *parse.RangeNode, mark int, index, elem any) (bool, error) {
	if err := s.consumeStep(); err != nil {
		return false, err
	}
	if err := s.bindRangeVars(r.Pipe, index, elem); err != nil {
		return false, err
	}
	defer s.pop(mark)
	sig, err := s.walk(elem, r.List)
	if err != nil {
		return false, err
	}
	return sig == flowBreak, nil
}

func (s *execState) bindRangeVars(pipe *parse.PipeNode, index, elem any) error {
	if len(pipe.Decl) == 0 {
		return nil
	}
	if err := s.bindFirstRangeVar(pipe, index, elem); err != nil {
		return err
	}
	if len(pipe.Decl) > 1 {
		return s.bindSecondRangeVar(pipe, index, elem)
	}
	return nil
}

func (s *execState) bindFirstRangeVar(pipe *parse.PipeNode, index, elem any) error {
	if !pipe.IsAssign {
		s.setTopVar(1, elem)
		return nil
	}
	if len(pipe.Decl) > 1 {
		return s.setVar(pipe.Decl[0].Ident[0], index)
	}
	return s.setVar(pipe.Decl[0].Ident[0], elem)
}

func (s *execState) bindSecondRangeVar(pipe *parse.PipeNode, index, elem any) error {
	if pipe.IsAssign {
		return s.setVar(pipe.Decl[1].Ident[0], elem)
	}
	s.setTopVar(2, index)
	return nil
}

func (s *execState) walkTemplate(dot any, t *parse.TemplateNode) error {
	if err := s.consumeStep(); err != nil {
		return err
	}
	tree := s.trees[t.Name]
	if tree == nil || tree.Root == nil {
		return s.fail("template %q not defined", t.Name)
	}
	if s.depth == 0 {
		return s.fail("exceeded maximum template depth (%d)", maxExecDepth)
	}
	var subDot any
	if t.Pipe != nil {
		var err error
		subDot, err = s.evalPipeline(dot, t.Pipe)
		if err != nil {
			return err
		}
	}
	sub := &execState{
		trees:     s.trees,
		wr:        s.wr,
		vars:      []variable{{name: "$", value: subDot}},
		depth:     s.depth - 1,
		budget:    s.budget,
		renderErr: s.renderErr,
	}
	_, err := sub.walk(subDot, tree.Root)
	return err
}

func (s *execState) printValue(val any) error {
	_, err := fmt.Fprint(s.wr, printableValue(val))
	return err
}
