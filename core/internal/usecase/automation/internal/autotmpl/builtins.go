package autotmpl

import (
	"fmt"
	"math"
	"net/url"
	"text/template/parse"
	"unicode/utf8"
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
		return s.builtinPrint(argv)
	case "printf":
		return s.builtinPrintf(argv)
	case "println":
		return s.builtinPrintln(argv)
	case "html":
		return s.builtinEscaped(argv, 5, htmlEscapeString)
	case "js":
		return s.builtinEscaped(argv, 6, jsEscapeString)
	case "urlquery":
		return s.builtinEscaped(argv, 3, url.QueryEscape)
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

func (s *execState) builtinPrint(argv []any) (any, error) {
	if err := s.checkAlloc(estimateArgsBytes(argv)); err != nil {
		return nil, err
	}
	out := fmt.Sprint(argv...)
	if err := s.chargeAlloc(int64(len(out))); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *execState) builtinPrintln(argv []any) (any, error) {
	if err := s.checkAlloc(saturatingAddInt64(estimateArgsBytes(argv), int64(len(argv))+1)); err != nil {
		return nil, err
	}
	out := fmt.Sprintln(argv...)
	if err := s.chargeAlloc(int64(len(out))); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *execState) builtinEscaped(argv []any, worstFactor int64, escape func(string) string) (any, error) {
	base := estimateArgsBytes(argv)
	if err := s.checkAlloc(saturatingMulInt64(base, worstFactor)); err != nil {
		return nil, err
	}
	out := escape(evalStringArgs(argv))
	if err := s.chargeAlloc(int64(len(out))); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *execState) builtinPrintf(argv []any) (any, error) {
	if len(argv) < 1 {
		return nil, s.fail("wrong number of args for printf: want at least 1 got 0")
	}
	format, ok := argv[0].(string)
	if !ok {
		return nil, s.fail("wrong type for value; expected string; got %T", argv[0])
	}
	args := argv[1:]
	if err := s.validatePrintfBudget(format, args); err != nil {
		return nil, err
	}
	out := fmt.Sprintf(format, args...)
	if err := s.chargeAlloc(int64(len(out))); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *execState) validatePrintfBudget(format string, args []any) error {
	var est int64
	argNum := 0
	reordered := false
	for i := 0; i < len(format); {
		nextPct := i
		for nextPct < len(format) && format[nextPct] != '%' {
			nextPct++
		}
		est = saturatingAddInt64(est, int64(nextPct-i))
		if err := s.checkAlloc(est); err != nil {
			return err
		}
		if nextPct >= len(format) {
			break
		}
		var verbEst int64
		var err error
		i, argNum, reordered, verbEst, err = s.scanPrintfVerb(format, nextPct+1, args, argNum, reordered)
		if err != nil {
			return err
		}
		est = saturatingAddInt64(est, verbEst)
		if err := s.checkAlloc(est); err != nil {
			return err
		}
	}
	if !reordered && argNum < len(args) {
		est = saturatingAddInt64(est, estimateArgsBytes(args[argNum:]))
		if err := s.checkAlloc(est); err != nil {
			return err
		}
	}
	return nil
}

func (s *execState) scanPrintfVerb(format string, i int, args []any, argNum int, reordered bool) (int, int, bool, int64, error) {
	for i < len(format) && isPrintfFlag(format[i]) {
		i++
	}
	var afterIdx bool
	argNum, i, afterIdx, reordered = parsePrintfArgIndex(format, i, argNum, reordered)
	wid, i, argNum, afterIdx, err := s.scanPrintfWidthOrPrec(format, i, args, argNum, afterIdx, true)
	if err != nil {
		return i, argNum, reordered, 0, err
	}
	var prec int64
	if i+1 < len(format) && format[i] == '.' {
		i++
		argNum, i, afterIdx, reordered = parsePrintfArgIndex(format, i, argNum, reordered)
		prec, i, argNum, afterIdx, err = s.scanPrintfWidthOrPrec(format, i, args, argNum, afterIdx, false)
		if err != nil {
			return i, argNum, reordered, 0, err
		}
	}
	if !afterIdx {
		argNum, i, _, reordered = parsePrintfArgIndex(format, i, argNum, reordered)
	}
	if i >= len(format) {
		return i, argNum, reordered, 16, nil
	}
	verb, size := utf8.DecodeRuneInString(format[i:])
	i += size
	if verb == '%' {
		return i, argNum, reordered, 1, nil
	}
	var argEst int64 = 32
	if argNum >= 0 && argNum < len(args) {
		argEst = saturatingMulInt64(estimateValueBytes(args[argNum]), printfVerbFactor(verb))
	}
	argNum++
	return i, argNum, reordered, max(wid, max(prec, argEst)), nil
}

func (s *execState) scanPrintfWidthOrPrec(format string, i int, args []any, argNum int, afterIdx, isWidth bool) (int64, int, int, bool, error) {
	if i < len(format) && format[i] == '*' {
		i++
		var val int64
		if argNum >= 0 && argNum < len(args) {
			v, ok, bad := printfStarBound(args[argNum], isWidth)
			if bad {
				return 0, i, argNum + 1, false, s.fail("printf width/precision exceeds limit (%d)", maxPrintfWidth)
			}
			if ok {
				val = v
			}
		}
		return val, i, argNum + 1, false, nil
	}
	var n int64
	for i < len(format) && format[i] >= '0' && format[i] <= '9' {
		n = n*10 + int64(format[i]-'0')
		if n > maxPrintfWidth {
			return 0, i, argNum, afterIdx, s.fail("printf width/precision exceeds limit (%d)", maxPrintfWidth)
		}
		i++
	}
	return n, i, argNum, afterIdx, nil
}

func printfStarBound(arg any, isWidth bool) (int64, bool, bool) {
	var v int64
	switch n := arg.(type) {
	case int:
		v = int64(n)
	case int64:
		v = n
	case uint8:
		v = int64(n)
	case uint64:
		if n > maxPrintfWidth {
			return 0, true, true
		}
		return int64(n), true, false
	default:
		return 0, false, false
	}
	if !isWidth && v < 0 {
		return 0, true, false
	}
	if v < -maxPrintfWidth || v > maxPrintfWidth {
		return 0, true, true
	}
	if v < 0 {
		v = -v
	}
	return v, true, false
}

func parsePrintfArgIndex(format string, i, argNum int, reordered bool) (int, int, bool, bool) {
	if i >= len(format) || format[i] != '[' {
		return argNum, i, false, reordered
	}
	j := i + 1
	var idx int
	overflow := false
	for j < len(format) && format[j] >= '0' && format[j] <= '9' {
		d := int(format[j] - '0')
		if idx > (math.MaxInt-d)/10 {
			overflow = true
		} else {
			idx = idx*10 + d
		}
		j++
	}
	if j > i+1 && j < len(format) && format[j] == ']' {
		if overflow || idx <= 0 {
			return -1, j + 1, true, true
		}
		return idx - 1, j + 1, true, true
	}
	return argNum, i, false, reordered
}

func isPrintfFlag(c byte) bool {
	return c == '#' || c == '0' || c == '+' || c == '-' || c == ' '
}

func printfVerbFactor(verb rune) int64 {
	switch verb {
	case 'q', 'v':
		return 4
	case 'x', 'X':
		return 2
	default:
		return 1
	}
}

func estimateArgsBytes(argv []any) int64 {
	var total int64
	for _, a := range argv {
		total = saturatingAddInt64(total, estimateValueBytes(a))
	}
	return total
}

func estimateValueBytes(v any) int64 {
	switch val := v.(type) {
	case string:
		return int64(len(val))
	case map[string]string:
		total := int64(5)
		for k, mv := range val {
			total = saturatingAddInt64(total, saturatingAddInt64(int64(len(k)), int64(len(mv))+2))
		}
		return total
	default:
		return 32
	}
}

func saturatingAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func saturatingMulInt64(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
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
	switch v := idx.(type) {
	case int:
		if v < 0 || v > maxVal {
			return 0, s.fail("index out of range: %d", v)
		}
		return v, nil
	case int64:
		if v < 0 || v > int64(maxVal) {
			return 0, s.fail("index out of range: %d", v)
		}
		return int(v), nil
	case uint8:
		if maxVal < 0 || int(v) > maxVal {
			return 0, s.fail("index out of range: %d", v)
		}
		return int(v), nil
	case uint64:
		if maxVal < 0 || v > uint64(maxVal) {
			return 0, s.fail("index out of range: %d", v)
		}
		return int(v), nil
	case nil:
		return 0, s.fail("cannot index slice/array with nil")
	default:
		return 0, s.fail("cannot index slice/array with type %T", idx)
	}
}
