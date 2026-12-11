package autotmpl

type basicValKind uint8

const (
	kindInvalid basicValKind = iota
	kindBool
	kindComplex
	kindInt
	kindFloat
	kindString
	kindUint
)

func (s *execState) dispatchComparison(name string, argv []any) (any, error) {
	switch name {
	case "eq":
		return s.builtinEq(argv)
	case "ne":
		return s.builtinBinaryCmp(name, argv, func(a, b any) (bool, error) {
			eq, err := s.eqPair(a, b)
			return !eq, err
		})
	case "lt":
		return s.builtinBinaryCmp(name, argv, s.ltPair)
	case "le":
		return s.builtinBinaryCmp(name, argv, s.lePair)
	case "gt":
		return s.builtinBinaryCmp(name, argv, func(a, b any) (bool, error) {
			le, err := s.lePair(a, b)
			return !le, err
		})
	case "ge":
		return s.builtinBinaryCmp(name, argv, func(a, b any) (bool, error) {
			lt, err := s.ltPair(a, b)
			return !lt, err
		})
	default:
		return nil, s.fail("%q is not a defined function", name)
	}
}

func (s *execState) builtinEq(argv []any) (any, error) {
	if len(argv) < 2 {
		return nil, s.fail("missing argument for comparison")
	}
	for _, rhs := range argv[1:] {
		ok, err := s.eqPair(argv[0], rhs)
		if err != nil {
			return nil, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func (s *execState) builtinBinaryCmp(name string, argv []any, fn func(a, b any) (bool, error)) (any, error) {
	if len(argv) != 2 {
		return nil, s.fail("wrong number of args for %s: want 2 got %d", name, len(argv))
	}
	return fn(argv[0], argv[1])
}

func classifyBasic(v any) basicValKind {
	switch v.(type) {
	case bool:
		return kindBool
	case int, int64:
		return kindInt
	case uint8, uint64:
		return kindUint
	case float64:
		return kindFloat
	case complex128:
		return kindComplex
	case string:
		return kindString
	default:
		return kindInvalid
	}
}

func asInt64(v any) int64 {
	if i, ok := v.(int); ok {
		return int64(i)
	}
	i, _ := v.(int64)
	return i
}

func asUint64(v any) uint64 {
	if u, ok := v.(uint8); ok {
		return uint64(u)
	}
	u, _ := v.(uint64)
	return u
}

func isNilVal(v any) bool {
	if v == nil {
		return true
	}
	m, ok := v.(map[string]string)
	return ok && m == nil
}

func (s *execState) eqPair(a, b any) (bool, error) {
	k1, k2 := classifyBasic(a), classifyBasic(b)
	if k1 != k2 {
		return s.eqCrossKind(a, b, k1, k2)
	}
	switch k1 {
	case kindBool:
		return a.(bool) == b.(bool), nil
	case kindInt:
		return asInt64(a) == asInt64(b), nil
	case kindUint:
		return asUint64(a) == asUint64(b), nil
	case kindFloat:
		return a.(float64) == b.(float64), nil
	case kindComplex:
		return a.(complex128) == b.(complex128), nil
	case kindString:
		return a.(string) == b.(string), nil
	default:
		return s.eqNonBasic(a, b)
	}
}

func (s *execState) eqCrossKind(a, b any, k1, k2 basicValKind) (bool, error) {
	if k1 == kindInt && k2 == kindUint {
		i := asInt64(a)
		return i >= 0 && uint64(i) == asUint64(b), nil
	}
	if k1 == kindUint && k2 == kindInt {
		i := asInt64(b)
		return i >= 0 && asUint64(a) == uint64(i), nil
	}
	if a != nil && b != nil {
		return false, s.fail("incompatible types for comparison: %T and %T", a, b)
	}
	return false, nil
}

func (s *execState) eqNonBasic(a, b any) (bool, error) {
	if isNilVal(a) || isNilVal(b) {
		return isNilVal(a) == isNilVal(b), nil
	}
	return false, s.fail("non-comparable types %T and %T", a, b)
}

func (s *execState) ltPair(a, b any) (bool, error) {
	k1, k2 := classifyBasic(a), classifyBasic(b)
	if k1 == kindInvalid || k2 == kindInvalid {
		return false, s.fail("invalid type for comparison")
	}
	if k1 != k2 {
		return s.ltCrossKind(a, b, k1, k2)
	}
	switch k1 {
	case kindInt:
		return asInt64(a) < asInt64(b), nil
	case kindUint:
		return asUint64(a) < asUint64(b), nil
	case kindFloat:
		return a.(float64) < b.(float64), nil
	case kindString:
		return a.(string) < b.(string), nil
	default:
		return false, s.fail("invalid type for comparison")
	}
}

func (s *execState) ltCrossKind(a, b any, k1, k2 basicValKind) (bool, error) {
	if k1 == kindInt && k2 == kindUint {
		i := asInt64(a)
		return i < 0 || uint64(i) < asUint64(b), nil
	}
	if k1 == kindUint && k2 == kindInt {
		i := asInt64(b)
		return i >= 0 && asUint64(a) < uint64(i), nil
	}
	return false, s.fail("incompatible types for comparison: %T and %T", a, b)
}

func (s *execState) lePair(a, b any) (bool, error) {
	less, err := s.ltPair(a, b)
	if less || err != nil {
		return less, err
	}
	return s.eqPair(a, b)
}
