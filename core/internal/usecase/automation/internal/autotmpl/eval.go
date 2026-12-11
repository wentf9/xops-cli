package autotmpl

import (
	"strings"
	"text/template/parse"
)

type missingPipeVal struct{}

func isMissing(v any) bool {
	_, ok := v.(missingPipeVal)
	return ok
}

func (s *execState) evalPipeline(dot any, pipe *parse.PipeNode) (any, error) {
	if pipe == nil {
		return nil, nil
	}
	val, err := s.evalPipelineCmds(dot, pipe)
	if err != nil {
		return nil, err
	}
	for _, v := range pipe.Decl {
		if pipe.IsAssign {
			if err := s.setVar(v.Ident[0], val); err != nil {
				return nil, err
			}
		} else {
			s.push(v.Ident[0], val)
		}
	}
	return val, nil
}

func (s *execState) evalCommand(dot any, cmd *parse.CommandNode, final any) (any, error) {
	if len(cmd.Args) == 0 {
		return nil, s.fail("empty command")
	}
	first := cmd.Args[0]
	switch n := first.(type) {
	case *parse.FieldNode:
		return s.evalFieldChain(dot, n.Ident, cmd.Args, final)
	case *parse.ChainNode:
		return s.evalChainNode(dot, n, cmd.Args, final)
	case *parse.IdentifierNode:
		return s.evalFunction(dot, n.Ident, cmd.Args, final)
	case *parse.PipeNode:
		if err := s.notAFunction(cmd.Args, final); err != nil {
			return nil, err
		}
		return s.evalPipeline(dot, n)
	case *parse.VariableNode:
		return s.evalVariableNode(n, cmd.Args, final)
	default:
		return s.evalLiteralCommand(dot, first, cmd.Args, final)
	}
}

func (s *execState) evalLiteralCommand(dot any, first parse.Node, args []parse.Node, final any) (any, error) {
	if err := s.notAFunction(args, final); err != nil {
		return nil, err
	}
	switch n := first.(type) {
	case *parse.BoolNode:
		return n.True, nil
	case *parse.DotNode:
		return dot, nil
	case *parse.NilNode:
		return nil, s.fail("nil is not a command")
	case *parse.NumberNode:
		return s.idealConstant(n)
	case *parse.StringNode:
		return n.Text, nil
	default:
		return nil, s.fail("can't evaluate command %q", first)
	}
}

func (s *execState) evalPipelineCmds(dot any, pipe *parse.PipeNode) (any, error) {
	var val any = missingPipeVal{}
	var err error
	for _, cmd := range pipe.Cmds {
		val, err = s.evalCommand(dot, cmd, val)
		if err != nil {
			return nil, err
		}
	}
	if isMissing(val) {
		return nil, nil
	}
	return val, nil
}

func (s *execState) notAFunction(args []parse.Node, final any) error {
	if len(args) > 1 || !isMissing(final) {
		return s.fail("can't give argument to non-function %s", args[0])
	}
	return nil
}

func (s *execState) evalArg(dot any, n parse.Node) (any, error) {
	switch arg := n.(type) {
	case *parse.BoolNode:
		return arg.True, nil
	case *parse.ChainNode:
		return s.evalChainNode(dot, arg, nil, missingPipeVal{})
	case *parse.DotNode:
		return dot, nil
	case *parse.FieldNode:
		return s.evalFieldChain(dot, arg.Ident, nil, missingPipeVal{})
	case *parse.IdentifierNode:
		return s.evalFunction(dot, arg.Ident, nil, missingPipeVal{})
	case *parse.NilNode:
		return nil, nil
	case *parse.NumberNode:
		return s.idealConstant(arg)
	case *parse.PipeNode:
		return s.evalPipeline(dot, arg)
	case *parse.StringNode:
		return arg.Text, nil
	case *parse.VariableNode:
		return s.evalVariableNode(arg, nil, missingPipeVal{})
	default:
		return nil, s.fail("can't evaluate argument %s", n)
	}
}

func (s *execState) evalChainNode(dot any, chain *parse.ChainNode, args []parse.Node, final any) (any, error) {
	if len(chain.Field) == 0 {
		return nil, s.fail("internal error: no fields in evalChainNode")
	}
	if _, isNil := chain.Node.(*parse.NilNode); isNil {
		return nil, s.fail("indirection through explicit nil in %s", chain)
	}
	pipeVal, err := s.evalArg(dot, chain.Node)
	if err != nil {
		return nil, err
	}
	return s.evalFieldChain(pipeVal, chain.Field, args, final)
}

func (s *execState) evalVariableNode(v *parse.VariableNode, args []parse.Node, final any) (any, error) {
	val, err := s.varValue(v.Ident[0])
	if err != nil {
		return nil, err
	}
	if len(v.Ident) == 1 {
		if err := s.notAFunction(args, final); err != nil {
			return nil, err
		}
		return val, nil
	}
	return s.evalFieldChain(val, v.Ident[1:], args, final)
}

func (s *execState) evalFieldChain(receiver any, ident []string, args []parse.Node, final any) (any, error) {
	n := len(ident)
	cur := receiver
	var err error
	for i := range n - 1 {
		cur, err = s.evalField(ident[i], nil, missingPipeVal{}, cur)
		if err != nil {
			return nil, err
		}
	}
	return s.evalField(ident[n-1], args, final, cur)
}

func (s *execState) evalField(fieldName string, args []parse.Node, final, receiver any) (any, error) {
	if receiver == nil {
		return nil, s.fail("nil data; no entry for key %q", fieldName)
	}
	hasArgs := len(args) > 1 || !isMissing(final)
	if m, ok := receiver.(map[string]string); ok {
		if hasArgs {
			return nil, s.fail("%s is not a method but has arguments", fieldName)
		}
		val, exists := m[fieldName]
		if !exists {
			return nil, s.fail("map has no entry for key %q", fieldName)
		}
		return val, nil
	}
	return nil, s.fail("can't evaluate field %s in type %T", fieldName, receiver)
}

func (s *execState) idealConstant(c *parse.NumberNode) (any, error) {
	switch {
	case c.IsComplex:
		return c.Complex128, nil
	case c.IsFloat && !isHexInt(c.Text) && !isRuneInt(c.Text) && strings.ContainsAny(c.Text, ".eEpP"):
		return c.Float64, nil
	case c.IsInt:
		n := int(c.Int64)
		if int64(n) != c.Int64 {
			return nil, s.fail("%s overflows int", c.Text)
		}
		return n, nil
	case c.IsUint:
		return nil, s.fail("%s overflows int", c.Text)
	default:
		return nil, s.fail("invalid number constant %q", c.Text)
	}
}

func isRuneInt(s string) bool {
	return len(s) > 0 && s[0] == '\''
}

func isHexInt(s string) bool {
	return len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') && !strings.ContainsAny(s, "pP")
}

func isTrue(val any) (bool, bool) {
	switch v := val.(type) {
	case nil:
		return false, true
	case bool:
		return v, true
	case string:
		return len(v) > 0, true
	case map[string]string:
		return len(v) > 0, true
	case int:
		return v != 0, true
	case int64:
		return v != 0, true
	case uint8:
		return v != 0, true
	case uint64:
		return v != 0, true
	case float64:
		return v != 0, true
	case complex128:
		return v != 0, true
	default:
		return false, false
	}
}

func printableValue(val any) any {
	if val == nil {
		return "<no value>"
	}
	return val
}
