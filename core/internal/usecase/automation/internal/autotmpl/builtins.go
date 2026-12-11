package autotmpl

import (
	"fmt"
	"net/url"
	"text/template/parse"
)

func builtinNames() map[string]any {
	var present any = struct{}{}
	return map[string]any{
		"and": present, "call": present, "html": present, "index": present, "slice": present,
		"js": present, "len": present, "not": present, "or": present,
		"print": present, "printf": present, "println": present, "urlquery": present,
		"eq": present, "ge": present, "gt": present, "le": present, "lt": present, "ne": present,
	}
}

func (s *execState) evalFunction(dot any, name string, args []parse.Node, final any) (any, error) {
	var callArgs []parse.Node
	if len(args) > 0 {
		callArgs = args[1:]
	}
	if name == "and" || name == "or" {
		return s.evalShortCircuit(dot, name, callArgs, final)
	}
	argv, err := s.evalCallArgs(dot, callArgs, final)
	if err != nil {
		return nil, err
	}
	return s.dispatchBuiltin(name, argv)
}

func (s *execState) evalShortCircuit(dot any, name string, callArgs []parse.Node, final any) (any, error) {
	numIn := len(callArgs)
	if !isMissing(final) {
		numIn++
	}
	if numIn < 1 {
		return nil, s.fail("wrong number of args for %s: want at least 1 got 0", name)
	}
	wantTruth := name == "or"
	var v any
	var err error
	for _, arg := range callArgs {
		v, err = s.evalArg(dot, arg)
		if err != nil {
			return nil, err
		}
		if truth, _ := isTrue(v); truth == wantTruth {
			return v, nil
		}
	}
	if !isMissing(final) {
		return final, nil
	}
	return v, nil
}

func (s *execState) evalCallArgs(dot any, callArgs []parse.Node, final any) ([]any, error) {
	capN := len(callArgs)
	if !isMissing(final) {
		capN++
	}
	argv := make([]any, 0, capN)
	for _, arg := range callArgs {
		v, err := s.evalArg(dot, arg)
		if err != nil {
			return nil, err
		}
		argv = append(argv, v)
	}
	if !isMissing(final) {
		argv = append(argv, final)
	}
	return argv, nil
}

func (s *execState) dispatchBuiltin(name string, argv []any) (any, error) {
	switch name {
	case "not":
		return s.builtinNot(argv)
	case "len":
		return s.builtinLen(argv)
	case "index":
		return s.builtinIndex(argv)
	case "slice":
		return s.builtinSlice(argv)
	case "print":
		return fmt.Sprint(argv...), nil
	case "printf":
		return s.builtinPrintf(argv)
	case "println":
		return fmt.Sprintln(argv...), nil
	case "html":
		return htmlEscapeString(evalStringArgs(argv)), nil
	case "js":
		return jsEscapeString(evalStringArgs(argv)), nil
	case "urlquery":
		return url.QueryEscape(evalStringArgs(argv)), nil
	case "call":
		return s.builtinCall(argv)
	default:
		return s.dispatchComparison(name, argv)
	}
}

func (s *execState) builtinNot(argv []any) (any, error) {
	if len(argv) != 1 {
		return nil, s.fail("wrong number of args for not: want 1 got %d", len(argv))
	}
	truth, _ := isTrue(argv[0])
	return !truth, nil
}

func (s *execState) builtinLen(argv []any) (any, error) {
	if len(argv) != 1 {
		return nil, s.fail("wrong number of args for len: want 1 got %d", len(argv))
	}
	switch v := argv[0].(type) {
	case string:
		return len(v), nil
	case map[string]string:
		return len(v), nil
	default:
		return nil, s.fail("len of type %T", argv[0])
	}
}

func (s *execState) builtinPrintf(argv []any) (any, error) {
	if len(argv) < 1 {
		return nil, s.fail("wrong number of args for printf: want at least 1 got 0")
	}
	format, ok := argv[0].(string)
	if !ok {
		return nil, s.fail("wrong type for value; expected string; got %T", argv[0])
	}
	return fmt.Sprintf(format, argv[1:]...), nil
}

func (s *execState) builtinCall(argv []any) (any, error) {
	if len(argv) < 1 {
		return nil, s.fail("wrong number of args for call: want at least 1 got 0")
	}
	if argv[0] == nil {
		return nil, s.fail("call of nil")
	}
	return nil, s.fail("non-function of type %T", argv[0])
}

func (s *execState) builtinIndex(argv []any) (any, error) {
	if len(argv) < 1 {
		return nil, s.fail("wrong number of args for index: want at least 1 got 0")
	}
	item := argv[0]
	if item == nil {
		return nil, s.fail("index of untyped nil")
	}
	var err error
	for _, idx := range argv[1:] {
		item, err = s.indexStep(item, idx)
		if err != nil {
			return nil, err
		}
	}
	return item, nil
}

func (s *execState) indexStep(item, idx any) (any, error) {
	switch col := item.(type) {
	case map[string]string:
		key, ok := idx.(string)
		if !ok {
			return nil, s.fail("cannot index map with type %T", idx)
		}
		return col[key], nil
	case string:
		i, err := s.indexArg(idx, len(col)-1)
		if err != nil {
			return nil, err
		}
		return col[i], nil
	default:
		return nil, s.fail("can't index item of type %T", item)
	}
}

func (s *execState) builtinSlice(argv []any) (any, error) {
	if len(argv) < 1 {
		return nil, s.fail("wrong number of args for slice: want at least 1 got 0")
	}
	if argv[0] == nil {
		return nil, s.fail("slice of untyped nil")
	}
	indexes := argv[1:]
	if len(indexes) > 3 {
		return nil, s.fail("too many slice indexes: %d", len(indexes))
	}
	str, ok := argv[0].(string)
	if !ok {
		return nil, s.fail("can't slice item of type %T", argv[0])
	}
	if len(indexes) == 3 {
		return nil, s.fail("cannot 3-index slice a string")
	}
	bounds := [2]int{0, len(str)}
	for i, idx := range indexes {
		x, err := s.indexArg(idx, len(str))
		if err != nil {
			return nil, err
		}
		bounds[i] = x
	}
	if bounds[0] > bounds[1] {
		return nil, s.fail("invalid slice index: %d > %d", bounds[0], bounds[1])
	}
	return str[bounds[0]:bounds[1]], nil
}

func (s *execState) indexArg(idx any, maxVal int) (int, error) {
	var x int64
	switch v := idx.(type) {
	case int:
		x = int64(v)
	case int64:
		x = v
	case uint8:
		x = int64(v)
	case uint64:
		x = int64(v)
	case nil:
		return 0, s.fail("cannot index slice/array with nil")
	default:
		return 0, s.fail("cannot index slice/array with type %T", idx)
	}
	if x < 0 || int(x) < 0 || int(x) > maxVal {
		return 0, s.fail("index out of range: %d", x)
	}
	return int(x), nil
}
