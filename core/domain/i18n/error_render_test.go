package i18n

import (
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/i18n/internal/errchain"
)

type customCanceledLeaf struct {
	target error
	detail string
}

func (c customCanceledLeaf) Error() string        { return c.detail }
func (c customCanceledLeaf) Is(target error) bool { return target == c.target }

type cyclicLocalizable struct {
	sentinel error
	msg      Message
	cause    error
}

func (c *cyclicLocalizable) Error() string { return CanonicalError(c) }
func (c *cyclicLocalizable) LocalizableView() ErrorNode {
	return ErrorNode{Sentinel: c.sentinel, Message: c.msg, Cause: c.cause}
}

type catchAllLeaf struct {
	detail string
}

func (c catchAllLeaf) Error() string { return c.detail }
func (c catchAllLeaf) Is(error) bool { return true }

type suppressedCustomNode struct {
	sentinel   error
	msg        Message
	cause      error
	suppressed []error
	isSentinel bool
}

func (s *suppressedCustomNode) Error() string { return CanonicalError(s) }
func (s *suppressedCustomNode) LocalizableView() ErrorNode {
	return ErrorNode{
		Sentinel:            s.sentinel,
		Message:             s.msg,
		Cause:               s.cause,
		SuppressedSentinels: s.suppressed,
		IsSentinel:          s.isSentinel,
	}
}

func TestRenderErrorChainMultiSentinelAndNormalization(t *testing.T) {
	portsNotFound := SentinelWithFallback(MessageID("ports.not_found"), "ports: not found")
	ucinvNotFound := SentinelWithFallback(MessageID("ucinv.asset_not_found"), "ucinv: asset not found")
	portsPerm := SentinelWithFallback(MessageID("ports.permission_denied"), "ports: permission denied")
	engNotFound := SentinelWithFallback(MessageID("engine.not_found"), "engine: resource not found")
	engPerm := SentinelWithFallback(MessageID("engine.permission_denied"), "engine: permission denied")
	unlinkedSrc := SentinelWithFallback(MessageID("ports.unrelated"), "ports: unrelated")

	t.Run("multi_sentinel_chain_preserves_facades_and_folds_replaced", func(t *testing.T) {
		assertMultiSentinelChainFolding(t, portsNotFound, portsPerm, engNotFound, engPerm, unlinkedSrc)
	})
	t.Run("multi_source_normalization_folds_synonym_sentinels", func(t *testing.T) {
		multiSrc := WrapSentinel(engNotFound, errors.Join(portsNotFound, ucinvNotFound), portsNotFound, ucinvNotFound)
		if got := multiSrc.Error(); got != "engine: resource not found" {
			t.Fatalf("多源归一应折叠全部同义源哨兵: got=%q", got)
		}
	})
	t.Run("intermediate_wrap_propagates_suppression_without_hiding_context", func(t *testing.T) {
		ucWrapped := Wrap(portsNotFound, KeyCommonFieldValueInvalid, Str("field", "web-1"))
		facadeWrapped := WrapSentinel(engNotFound, ucWrapped, portsNotFound)
		wantMid := "engine: resource not found: web-1 is invalid"
		if got := facadeWrapped.Error(); got != wantMid {
			t.Fatalf("跨中间 Wrap 穿透抑制失败: got=%q, 期望 %q", got, wantMid)
		}
	})
}

func assertMultiSentinelChainFolding(t *testing.T, portsNotFound, portsPerm, engNotFound, engPerm, unlinkedSrc error) {
	t.Helper()
	joined := errors.Join(portsNotFound, portsPerm)
	mapped := WrapSentinel(
		engNotFound,
		WrapSentinel(engPerm, joined, portsPerm, unlinkedSrc),
		portsNotFound,
	)
	if !errors.Is(mapped, engNotFound) || !errors.Is(mapped, engPerm) || !errors.Is(mapped, portsNotFound) || !errors.Is(mapped, portsPerm) {
		t.Fatal("WrapSentinel 多哨兵链应完整保留全部门面与底层原因 errors.Is")
	}
	if errors.Is(mapped, unlinkedSrc) {
		t.Fatal("WrapSentinel.SuppressedSentinels 绝不得经 Unwrap 暴露导致 errors.Is 假阳性")
	}
	if len(UnwrapDirect(mapped)) != 2 {
		t.Fatalf("WrapSentinel.UnwrapDirect 应仅返回 [sentinel, cause], 实际=%d", len(UnwrapDirect(mapped)))
	}
	wantDual := "engine: resource not found: engine: permission denied"
	if got := mapped.Error(); got != wantDual || CanonicalError(mapped) != wantDual {
		t.Fatalf("多哨兵链折叠异常: got=%q, 期望 %q", got, wantDual)
	}
}

func TestRenderErrorChainJoinedBranchesAndTransitive(t *testing.T) {
	portsNotFound := SentinelWithFallback(MessageID("ports.not_found"), "ports: not found")
	portsPerm := SentinelWithFallback(MessageID("ports.permission_denied"), "ports: permission denied")
	engNotFound := SentinelWithFallback(MessageID("engine.not_found"), "engine: not found")
	engPerm := SentinelWithFallback(MessageID("engine.permission_denied"), "engine: denied")
	unmappedLeaf := errors.New("network unreachable")

	t.Run("mixed_joined_branches", func(t *testing.T) {
		mixed := errors.Join(
			portsNotFound,
			Wrap(portsPerm, KeyCommonFieldRequired, Str("field", "host")),
			unmappedLeaf,
		)
		mapped := WrapSentinel(engNotFound, WrapSentinel(engPerm, mixed, portsPerm), portsNotFound)
		wantMixed := "engine: not found: engine: denied: host is required\nnetwork unreachable"
		if got := mapped.Error(); got != wantMixed {
			t.Fatalf("errors.Join 混合分支折叠异常:\n got=%q\nwant=%q", got, wantMixed)
		}
	})
	t.Run("sibling_branch_suppression_isolation", func(t *testing.T) {
		siblingJoin := errors.Join(
			WrapSentinel(engNotFound, portsNotFound, portsNotFound, portsPerm),
			portsPerm,
		)
		wantSibling := "engine: not found\nports: permission denied"
		if got := CanonicalError(siblingJoin); got != wantSibling {
			t.Fatalf("errors.Join 兄弟分支抑制集合发生串扰: got=%q, 期望 %q", got, wantSibling)
		}
	})
	t.Run("single_child_join_transparent_unwrap", func(t *testing.T) {
		singleJoin := WrapSentinel(engNotFound, errors.Join(portsNotFound), portsNotFound)
		if got := singleJoin.Error(); got != "engine: not found" {
			t.Fatalf("单子错误 errors.Join 折叠异常: got=%q", got)
		}
	})
	t.Run("three_layer_transitive_mapping", func(t *testing.T) {
		sC := SentinelWithFallback(MessageID("layer.c"), "layer C")
		sB := SentinelWithFallback(MessageID("layer.b"), "layer B")
		sA := SentinelWithFallback(MessageID("layer.a"), "layer A")
		transBare := WrapSentinel(sA, WrapSentinel(sB, sC, sC), sB)
		if got := transBare.Error(); got != "layer A" {
			t.Fatalf("三层传递裸映射失败: got=%q", got)
		}
		transCtx := WrapSentinel(sA, WrapSentinel(sB, Wrap(sC, KeyCommonFieldRequired, Str("field", "k")), sC), sB)
		if got := transCtx.Error(); got != "layer A: k is required" {
			t.Fatalf("三层传递带上下文映射失败: got=%q", got)
		}
	})
}

func TestRenderErrorChainNoReplacedAndExactLeaf(t *testing.T) {
	portsNotFound := SentinelWithFallback(MessageID("ports.not_found"), "ports: not found")
	engPerm := SentinelWithFallback(MessageID("engine.permission_denied"), "engine: permission denied")
	stdCanceled := errors.New("context canceled")
	engCanceled := Sentinel(KeyCommonCanceled)

	t.Run("no_replaced_deduplicates_only_same_sentinel", func(t *testing.T) {
		noReplaceCross := WrapSentinel(engPerm, portsNotFound)
		if got := noReplaceCross.Error(); got != "engine: permission denied: ports: not found" {
			t.Fatalf("无 replaced 时不应跨类型误吞内层哨兵: got=%q", got)
		}
		noReplaceSame := WrapSentinel(engPerm, Wrap(engPerm, KeyCommonFieldRequired, Str("field", "id")))
		if got := noReplaceSame.Error(); got != "engine: permission denied: id is required" {
			t.Fatalf("无 replaced 时同哨兵应自动去重: got=%q", got)
		}
	})
	t.Run("exact_leaf_suppresses_bare_sentinel_but_preserves_custom_detail", func(t *testing.T) {
		assertExactLeafRendering(t, stdCanceled, engCanceled)
	})
	t.Run("unstructured_render_with_nil_bare_target_never_suppressed", func(t *testing.T) {
		panicSentinel := errors.New("task panicked")
		panicLeaf := customCanceledLeaf{target: panicSentinel, detail: "panic: boom"}
		panicHooks := ErrorRenderHooks{
			RenderUnstructured: func(err error, _ []error) (string, error, bool) {
				if errors.Is(err, panicSentinel) {
					return "recovered: boom", nil, true
				}
				return "", nil, false
			},
		}
		panicWrapped := WrapSentinel(Sentinel(KeyCommonInternalError), panicLeaf, panicSentinel)
		if got := RenderErrorChain(panicWrapped, panicHooks); got != "internal error: recovered: boom" {
			t.Fatalf("bareTarget==nil 的非结构化上下文节点不得被抑制: got=%q", got)
		}
	})
}

func assertExactLeafRendering(t *testing.T, stdCanceled, engCanceled error) {
	t.Helper()
	customLeaf := customCanceledLeaf{target: stdCanceled, detail: "peer aborted stream"}
	hooks := ErrorRenderHooks{
		RenderMessage: func(m Message) string {
			if m.ID() == KeyCommonCanceled {
				return "已取消"
			}
			return m.Canonical()
		},
		JoinCausal: func(head, tail string) string { return head + "：" + tail },
		RenderUnstructured: func(err error, children []error) (string, error, bool) {
			if len(children) == 0 && errors.Is(err, stdCanceled) && err.Error() == stdCanceled.Error() {
				return "上下文已取消", stdCanceled, true
			}
			return "", nil, false
		},
	}

	bareWrapped := WrapSentinel(engCanceled, stdCanceled, stdCanceled)
	if got := bareWrapped.Error(); got != "operation canceled" {
		t.Fatalf("规范英文应抑制精确匹配的裸叶子哨兵: got=%q", got)
	}
	if got := RenderErrorChain(bareWrapped, hooks); got != "已取消" {
		t.Fatalf("钩子模式应按 bareTarget 抑制裸叶子哨兵: got=%q", got)
	}
	if got := RenderErrorChain(stdCanceled, hooks); got != "上下文已取消" {
		t.Fatalf("未抑制的裸叶子应被 RenderUnstructured 本地化: got=%q", got)
	}

	customWrapped := WrapSentinel(engCanceled, customLeaf, stdCanceled)
	if got := customWrapped.Error(); got != "operation canceled: peer aborted stream" {
		t.Fatalf("自定义 Is(canceled) 叶子不得被规范折叠吞噬: got=%q", got)
	}
	if got := RenderErrorChain(customWrapped, hooks); got != "已取消：peer aborted stream" {
		t.Fatalf("自定义 Is(canceled) 叶子不得被钩子覆写或吞噬: got=%q", got)
	}
}

func TestRenderErrorChainCyclesDepthAndCustomNode(t *testing.T) {
	t.Run("nil_input_returns_empty", func(t *testing.T) {
		if CanonicalError(nil) != "" || RenderErrorChain(nil, ErrorRenderHooks{}) != "" {
			t.Fatal("nil error 渲染应返回空串")
		}
	})
	t.Run("empty_custom_localizable_node_no_reentry", func(t *testing.T) {
		emptyCustom := &cyclicLocalizable{}
		if got := emptyCustom.Error(); got != "" {
			t.Fatalf("空视图 LocalizableNode 应返回空串: got=%q", got)
		}
	})
	t.Run("self_and_mutual_cycles_terminate_deterministically", assertRenderSelfAndMutualCycles)
	t.Run("binary_facade_cycle_bounded_by_visit_budget", func(t *testing.T) {
		branchCycle := &cyclicLocalizable{}
		branchCycle.sentinel = branchCycle
		branchCycle.cause = branchCycle
		if got := branchCycle.Error(); got != "" {
			t.Fatalf("纯门面二叉环路应安全终止且输出空串: got=%q", got)
		}
	})
	t.Run("depth_beyond_max_truncates_deterministically", assertRenderDeepChainTruncation)
	t.Run("suppressed_sentinels_capped_at_max", assertSuppressedSentinelsCapped)
	t.Run("custom_node_with_suppressed_sentinels", assertCustomNodeWithSuppressedSentinels)
}

func assertRenderSelfAndMutualCycles(t *testing.T) {
	selfCycle := &cyclicLocalizable{msg: NewMessage(KeyCommonInternalError)}
	selfCycle.cause = selfCycle
	if got := selfCycle.Error(); got != "internal error" {
		t.Fatalf("自环 LocalizableNode 应折叠相邻重复段并安全终止: got=%q", got)
	}

	nodeA := &cyclicLocalizable{msg: NewMessage(KeyCommonNotFound)}
	nodeB := &cyclicLocalizable{msg: NewMessage(KeyCommonPermissionDeny), cause: nodeA}
	nodeA.cause = nodeB
	if got := nodeA.Error(); !strings.HasPrefix(got, "resource not found: permission denied") {
		t.Fatalf("互环 LocalizableNode 应确定性终止: got=%q", got)
	}
}

func assertRenderDeepChainTruncation(t *testing.T) {
	deep := Sentinel(KeyCommonNotFound)
	for range maxErrorRenderDepth + 16 {
		deep = Wrap(deep, KeyCommonTimeout)
	}
	if got := deep.Error(); got == "" {
		t.Fatal("超深链渲染不应返回空串")
	}
}

func assertSuppressedSentinelsCapped(t *testing.T) {
	many := make([]error, maxErrorSuppressed+10)
	for i := range many {
		many[i] = errors.New("src")
	}
	capped := WrapSentinel(Sentinel(KeyCommonInternalError), errors.New("leaf"), many...)
	if view, ok := InspectNode(capped); !ok || len(view.SuppressedSentinels) != maxErrorSuppressed {
		t.Fatalf("WrapSentinel 替换集应受 maxErrorSuppressed=%d 上限保护, 实际=%d", maxErrorSuppressed, len(view.SuppressedSentinels))
	}
}

func assertCustomNodeWithSuppressedSentinels(t *testing.T) {
	auditOp := &suppressedCustomNode{
		sentinel:   ErrInvalidParam,
		msg:        NewMessage(KeyCommonFieldRequired, Str("field", "op-1")),
		cause:      ErrInvalidParam,
		suppressed: []error{ErrInvalidParam},
	}
	if got := auditOp.Error(); got != "op-1 is required" {
		t.Fatalf("自定义节点 SuppressedSentinels 折叠默认占位哨兵失败: got=%q", got)
	}
	auditWithDisk := &suppressedCustomNode{
		sentinel:   ErrInvalidParam,
		msg:        NewMessage(KeyCommonFieldRequired, Str("field", "op-1")),
		cause:      errors.New("disk full"),
		suppressed: []error{ErrInvalidParam},
	}
	if got := auditWithDisk.Error(); got != "op-1 is required: disk full" {
		t.Fatalf("自定义节点应保留非哨兵真实根因: got=%q", got)
	}
}

func TestRenderErrorChainExactLeafO1AndAcyclicJoin(t *testing.T) {
	t.Run("self_suppressed_with_catch_all_leaf_o1", func(t *testing.T) {
		selfSuppressed := &suppressedCustomNode{
			msg:        NewMessage(KeyCommonInternalError),
			cause:      catchAllLeaf{detail: "catch-all leaf"},
			isSentinel: true,
		}
		selfSuppressed.suppressed = []error{selfSuppressed}
		if got := selfSuppressed.Error(); got != "internal error: catch-all leaf" {
			t.Fatalf("自指 SuppressedSentinels + catch-all 叶子应 O(1) 安全终止并保留叶子文本: got=%q", got)
		}
	})
	t.Run("deep_acyclic_wrap_and_join_bounded", func(t *testing.T) {
		leaf := catchAllLeaf{detail: "leaf"}
		cur := Sentinel(KeyCommonNotFound)
		for range 30 {
			cur = WrapSentinel(cur, errors.Join(leaf, leaf))
		}
		if got := cur.Error(); !strings.HasPrefix(got, "resource not found: ") {
			t.Fatalf("深层无环 WrapSentinel+Join 链应瞬时终止: got=%q", got)
		}
	})
	t.Run("composite_and_joined_containers_excluded_from_exact_leaf", func(t *testing.T) {
		ops := errchain.Ops[Message]{Inspect: inspectErrChainNode, CanonicalMessage: Message.Canonical}
		wrappedTarget := &suppressedCustomNode{sentinel: ErrInvalidParam, cause: errors.New("inner")}
		if errchain.IsExactLeafSentinel(catchAllLeaf{detail: wrappedTarget.Error()}, wrappedTarget, ops) {
			t.Fatal("复合 LocalizableNode 不得通过 IsExactLeafSentinel 裸叶子匹配")
		}
		joinedTarget := errors.Join(errors.New("a"), errors.New("b"))
		if errchain.IsExactLeafSentinel(catchAllLeaf{detail: joinedTarget.Error()}, joinedTarget, ops) {
			t.Fatal("带直接子错误的非结构化容器不得通过 IsExactLeafSentinel 裸叶子匹配")
		}
	})
}

func TestEnsureErrorMessageMissingPlaceholderMatrix(t *testing.T) {
	cases := []struct {
		name   string
		tmpl   string
		params []Param
		want   string
		wantID MessageID
	}{
		{
			name: "zero_params_backfill",
			tmpl: "host={host} port={port}",
			want: "host=<invalid> port=<invalid>",
		},
		{
			name:   "partial_valid_params_backfill",
			tmpl:   "host={host} port={port} user={user}",
			params: []Param{Str("host", "web-1"), Int("port", 22)},
			want:   "host=web-1 port=22 user=<invalid>",
		},
		{
			name:   "escaped_and_triple_braces",
			tmpl:   "{{escaped}} {{{k}}} {{{{lit}}}} {{{{{x}}}}}",
			params: []Param{Str("x", "ok")},
			want:   "{escaped} {<invalid>} {{lit}} {{ok}}",
		},
		{
			name:   "malformed_braces_mixed_with_valid_placeholders",
			tmpl:   "} bad {unclosed {a} {bad key} {b} {c{d}}",
			params: []Param{Str("b", "ok")},
			want:   "} bad {unclosed <invalid> {bad key} ok {c<invalid>}",
		},
		{
			name:   "excess_unrelated_params_prioritize_required",
			tmpl:   "req={r1},{r2},{r3}",
			params: makeUnrelatedParams(14),
			want:   "req=<invalid>,<invalid>,<invalid>",
		},
		{
			name:   "over_max_placeholders_degrades_to_invalid_arg",
			tmpl:   makeTooManyPlaceholdersTemplate(MaxMessageParams + 1),
			want:   "invalid argument",
			wantID: KeyCommonInvalidArgument,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := NewErrorWithFallback(nil, nil, MessageID("test.matrix"), tc.tmpl, tc.params...)
			if got := err.Error(); got != tc.want {
				t.Fatalf("got=%q, want=%q", got, tc.want)
			}
			if tc.wantID != MessageIDInvalid {
				if id, ok := ErrorID(err); !ok || id != tc.wantID {
					t.Fatalf("ErrorID = (%q, %v), want %q", id, ok, tc.wantID)
				}
			}
		})
	}
	assertNestedEnsureErrorMessageClosure(t)
	assertHasMissingPlaceholderZeroAllocs(t)
}

func assertNestedEnsureErrorMessageClosure(t *testing.T) {
	t.Helper()
	t.Run("nested_msg_recursive_backfill_preserves_plural_count", func(t *testing.T) {
		for depth := 2; depth <= int(MaxMessageDepth); depth++ {
			cur := NewPluralMessageWithFallback(MessageID("test.leaf"), "n={count} miss={leaf}", 7)
			for lvl := depth - 1; lvl >= 1; lvl-- {
				cur = NewMessageWithFallback(MessageID("test.mid"), "L={child} pad={m}", Msg("child", cur))
			}
			err := NewErrorWithFallback(nil, nil, MessageID("test.root"), "root={sub}", Msg("sub", cur))
			got := err.Error()
			if strings.Contains(got, "{leaf}") || strings.Contains(got, "{m}") || strings.Contains(got, "{count}") {
				t.Fatalf("depth=%d 嵌套消息泄露原始占位符: got=%q", depth, got)
			}
			if !strings.Contains(got, "n=7 miss=<invalid>") {
				t.Fatalf("depth=%d 嵌套复数计数或回填异常: got=%q", depth, got)
			}
		}
	})
	t.Run("nested_child_over_max_params_degrades_independently", func(t *testing.T) {
		badChild := NewMessageWithFallback(MessageID("test.badchild"), makeTooManyPlaceholdersTemplate(MaxMessageParams+1))
		parentErr := NewErrorWithFallback(nil, nil, MessageID("test.parent"), "outer={sub}", Msg("sub", badChild))
		if got := parentErr.Error(); got != "outer=invalid argument" {
			t.Fatalf("嵌套病态子消息降级异常: got=%q", got)
		}
	})
}

func assertHasMissingPlaceholderZeroAllocs(t *testing.T) {
	t.Helper()
	plain := NewMessage(KeyCommonNotFound)
	paramMsg := NewMessageWithFallback(MessageID("test.fast"), "host={host} port={port} ({{lit}})", Str("host", "h"), Int("port", 22))
	for name, msg := range map[string]Message{"plain": plain, "param": paramMsg} {
		allocs := testing.AllocsPerRun(50, func() {
			if hasMissingErrorPlaceholder(msg, MaxMessageDepth) {
				t.Fatalf("%s 完整消息不应判定为缺参", name)
			}
		})
		if allocs != 0 {
			t.Fatalf("hasMissingErrorPlaceholder(%s) 应为 0 堆分配, 实际=%.1f", name, allocs)
		}
	}
}

func makeUnrelatedParams(n int) []Param {
	out := make([]Param, n)
	for i := range n {
		out[i] = Int("u"+string(rune('a'+i)), i)
	}
	return out
}

func makeTooManyPlaceholdersTemplate(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("{k")
		b.WriteByte(byte('a' + i))
		b.WriteByte('}')
	}
	return b.String()
}
