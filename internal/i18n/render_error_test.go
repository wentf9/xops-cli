package i18n

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type customLocalizableError struct {
	sentinel   error
	msg        domi18n.Message
	cause      error
	suppressed []error
}

func (e *customLocalizableError) Error() string { return domi18n.CanonicalError(e) }

func (e *customLocalizableError) Unwrap() []error {
	var out []error
	if e.sentinel != nil {
		out = append(out, e.sentinel)
	}
	if e.cause != nil {
		out = append(out, e.cause)
	}
	return out
}

func (e *customLocalizableError) LocalizableView() domi18n.ErrorNode {
	return domi18n.ErrorNode{
		Sentinel:            e.sentinel,
		Message:             e.msg,
		Cause:               e.cause,
		SuppressedSentinels: e.suppressed,
	}
}

type rawWrapperError struct {
	prefix string
	inner  error
}

func (e *rawWrapperError) Error() string { return e.prefix + ": " + e.inner.Error() }
func (e *rawWrapperError) Unwrap() error { return e.inner }

type customIsLeafError struct {
	target error
	detail string
}

func (e customIsLeafError) Error() string        { return e.detail }
func (e customIsLeafError) Is(target error) bool { return target == e.target }

type cyclicLocalizableError struct {
	sentinel error
	msg      domi18n.Message
	cause    error
}

func (e *cyclicLocalizableError) Error() string { return domi18n.CanonicalError(e) }
func (e *cyclicLocalizableError) LocalizableView() domi18n.ErrorNode {
	return domi18n.ErrorNode{Sentinel: e.sentinel, Message: e.msg, Cause: e.cause}
}

func mustLoadBilingualLocalizers(t *testing.T) (enLoc, zhLoc *Localizer) {
	t.Helper()
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog() 失败: %v", err)
	}
	return cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
}

func assertCanonicalParity(t *testing.T, enLoc *Localizer, err error, wantEn string) {
	t.Helper()
	gotEn := enLoc.RenderError(err)
	raw := err.Error()
	if gotEn != wantEn {
		t.Fatalf("en RenderError = %q, 期望 %q", gotEn, wantEn)
	}
	if gotEn != raw {
		t.Fatalf("enLoc.RenderError(err) 与 err.Error() 不等价:\nRenderError: %q\nerr.Error(): %q", gotEn, raw)
	}
}

func assertBilingualParity(t *testing.T, enLoc, zhLoc *Localizer, err error, wantEn, wantZh string) {
	t.Helper()
	assertCanonicalParity(t, enLoc, err, wantEn)
	if gotZh := zhLoc.RenderError(err); gotZh != wantZh {
		t.Fatalf("zh RenderError = %q, 期望 %q", gotZh, wantZh)
	}
}

func TestRenderErrorNestedAndAdjacentDedup(t *testing.T) {
	enLoc, zhLoc := mustLoadBilingualLocalizers(t)

	outer := Wrap(domi18n.Wrap(errors.New("connection reset by peer"), domi18n.KeyCommonTimeout), KeyHostPathNotFound, Str("path", "nodes.yaml"))
	assertBilingualParity(t, enLoc, zhLoc, outer,
		"path nodes.yaml does not exist: operation timed out: connection reset by peer",
		"路径 nodes.yaml 不存在：操作超时：connection reset by peer",
	)

	dupChain := domi18n.Wrap(domi18n.Wrap(errors.New("i/o timeout"), domi18n.KeyCommonTimeout), domi18n.KeyCommonTimeout)
	assertBilingualParity(t, enLoc, zhLoc, dupChain, "operation timed out: i/o timeout", "操作超时：i/o timeout")

	prefixSimilar := domi18n.Wrap(domi18n.E(domi18n.KeyCommonValueInvalid, Str("value", "fr")), domi18n.KeyCommonInvalidArgument)
	assertBilingualParity(t, enLoc, zhLoc, prefixSimilar,
		"invalid argument: invalid value: fr",
		"参数无效：取值无效：fr",
	)
}

func TestRenderErrorUnifiedAlgebraTopologies(t *testing.T) {
	enLoc, zhLoc := mustLoadBilingualLocalizers(t)

	assertMultiSentinelAndNormalization(t, enLoc, zhLoc)
	assertJoinedBranchesAndSiblingIsolation(t, enLoc, zhLoc)
	assertTransitiveAndNoReplacedIsolation(t, enLoc, zhLoc)
}

func assertMultiSentinelAndNormalization(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	pubNotFound := domi18n.Sentinel(domi18n.KeyCommonNotFound)
	pubPerm := domi18n.Sentinel(domi18n.KeyCommonPermissionDeny)
	srcCorrupt := Sentinel(KeyHostAuditCorruptLog)
	srcEmpty := Sentinel(KeyHostStoreCSVEmpty)
	srcInvalidCSV := Sentinel(KeyHostStoreInvalidCSV)
	unattached := Sentinel(KeyHostOpenSSHInvalidConfig)

	t.Run("multi_sentinel_dual_facade_suppression", func(t *testing.T) {
		mappedDual := domi18n.WrapSentinel(
			pubNotFound,
			domi18n.WrapSentinel(pubPerm, errors.Join(srcCorrupt, srcEmpty), srcEmpty, unattached),
			srcCorrupt,
		)
		if !errors.Is(mappedDual, pubNotFound) || !errors.Is(mappedDual, pubPerm) ||
			!errors.Is(mappedDual, srcCorrupt) || !errors.Is(mappedDual, srcEmpty) {
			t.Fatal("多哨兵链应保留全部门面与底层原因 errors.Is 语义")
		}
		if errors.Is(mappedDual, unattached) {
			t.Fatal("SuppressedSentinels 不得经 Unwrap 暴露导致 errors.Is 假阳性")
		}
		assertBilingualParity(t, enLoc, zhLoc, mappedDual, "resource not found: permission denied", "资源不存在：权限不足")
	})

	t.Run("multi_source_normalization", func(t *testing.T) {
		multiSrc := domi18n.WrapSentinel(pubNotFound, errors.Join(srcCorrupt, srcInvalidCSV), srcCorrupt, srcInvalidCSV)
		assertBilingualParity(t, enLoc, zhLoc, multiSrc, "resource not found", "资源不存在")
	})

	t.Run("intermediate_wrap_propagates_suppression", func(t *testing.T) {
		facadeWrapped := domi18n.WrapSentinel(pubNotFound, Wrap(srcCorrupt, KeyHostPathNotFound, Str("path", "hosts.yaml")), srcCorrupt)
		assertBilingualParity(t, enLoc, zhLoc, facadeWrapped,
			"resource not found: path hosts.yaml does not exist",
			"资源不存在：路径 hosts.yaml 不存在",
		)
	})
}

func assertJoinedBranchesAndSiblingIsolation(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	pubNotFound := domi18n.Sentinel(domi18n.KeyCommonNotFound)
	pubPerm := domi18n.Sentinel(domi18n.KeyCommonPermissionDeny)
	srcCorrupt := Sentinel(KeyHostAuditCorruptLog)
	srcEmpty := Sentinel(KeyHostStoreCSVEmpty)

	t.Run("join_mixed_mapped_and_unmapped_std", func(t *testing.T) {
		mixedStd := errors.Join(srcCorrupt, Wrap(srcEmpty, KeyHostPathNotFound, Str("path", "nodes.yaml")), context.DeadlineExceeded)
		mappedStd := domi18n.WrapSentinel(pubNotFound, domi18n.WrapSentinel(pubPerm, mixedStd, srcEmpty), srcCorrupt)
		assertBilingualParity(t, enLoc, zhLoc, mappedStd,
			"resource not found: permission denied: path nodes.yaml does not exist\ncontext deadline exceeded",
			"资源不存在：权限不足：路径 nodes.yaml 不存在\n上下文已超时",
		)
	})

	t.Run("join_mixed_mapped_and_conc_sentinel", func(t *testing.T) {
		mappedConc := domi18n.WrapSentinel(pubNotFound, errors.Join(srcCorrupt, context.DeadlineExceeded, conc.ErrTaskPanicked), srcCorrupt)
		if got := enLoc.RenderError(mappedConc); got != "resource not found: context deadline exceeded\nconc: supervised goroutine panicked" {
			t.Fatalf("en mixed Join(conc.ErrTaskPanicked) = %q", got)
		}
		if got := zhLoc.RenderError(mappedConc); got != "资源不存在：上下文已超时\n受监督并发协程发生 panic" {
			t.Fatalf("zh mixed Join(conc.ErrTaskPanicked) = %q", got)
		}
		singleSurvivor := domi18n.WrapSentinel(pubNotFound, errors.Join(srcCorrupt, conc.ErrTaskPanicked), srcCorrupt)
		if got := enLoc.RenderError(singleSurvivor); got != "resource not found: conc: supervised goroutine panicked" {
			t.Fatalf("en single-survivor Join(conc.ErrTaskPanicked) = %q", got)
		}
		if got := zhLoc.RenderError(singleSurvivor); got != "资源不存在：受监督并发协程发生 panic" {
			t.Fatalf("zh single-survivor Join(conc.ErrTaskPanicked) = %q", got)
		}
	})

	t.Run("join_sibling_branch_suppression_isolation", func(t *testing.T) {
		siblingJoin := errors.Join(domi18n.WrapSentinel(pubNotFound, srcCorrupt, srcCorrupt, srcEmpty), srcEmpty)
		assertBilingualParity(t, enLoc, zhLoc, siblingJoin,
			"resource not found\nCSV input is empty or contains no data rows",
			"资源不存在\nCSV 输入为空或缺少数据行",
		)
	})
}

func assertTransitiveAndNoReplacedIsolation(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	s1 := domi18n.Sentinel(domi18n.KeyCommonPermissionDeny)
	s2 := domi18n.Sentinel(domi18n.KeyCommonNotFound)
	s3 := Sentinel(KeyHostAuditCorruptLog)

	t.Run("transitive_three_layer_mapping", func(t *testing.T) {
		assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(s1, domi18n.WrapSentinel(s2, s3, s3), s2), "permission denied", "权限不足")
		transCtx := domi18n.WrapSentinel(s1, domi18n.WrapSentinel(s2, Wrap(s3, KeyHostPathNotFound, Str("path", "zh.yaml")), s3), s2)
		assertBilingualParity(t, enLoc, zhLoc, transCtx,
			"permission denied: path zh.yaml does not exist",
			"权限不足：路径 zh.yaml 不存在",
		)
	})

	t.Run("unreplaced_sentinel_not_swallowed", func(t *testing.T) {
		assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(s1, s3),
			"permission denied: audit: audit log record is corrupt or malformed",
			"权限不足：审计日志记录损坏或格式非法",
		)
		assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(s1, Wrap(s1, KeyHostPathNotFound, Str("path", "a.yaml"))),
			"permission denied: path a.yaml does not exist",
			"权限不足：路径 a.yaml 不存在",
		)
		assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(s2, errors.New("enoent")),
			"resource not found: enoent",
			"资源不存在：enoent",
		)
	})
}

func TestRenderErrorStdConcSentinelsAndExactLeaf(t *testing.T) {
	enLoc, zhLoc := mustLoadBilingualLocalizers(t)

	cases := []struct {
		name        string
		err         error
		wantEn      string
		wantZh      string
		checkParity bool
	}{
		{"context.Canceled", context.Canceled, "context canceled", "上下文已取消", true},
		{"context.DeadlineExceeded", context.DeadlineExceeded, "context deadline exceeded", "上下文已超时", true},
		{"conc.ErrTaskPanicked", conc.ErrTaskPanicked, "conc: supervised goroutine panicked", "受监督并发协程发生 panic", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.checkParity {
				assertBilingualParity(t, enLoc, zhLoc, tc.err, tc.wantEn, tc.wantZh)
				return
			}
			if got := enLoc.RenderError(tc.err); got != tc.wantEn {
				t.Fatalf("en RenderError(%s) = %q, 期望 %q", tc.name, got, tc.wantEn)
			}
			if got := zhLoc.RenderError(tc.err); got != tc.wantZh {
				t.Fatalf("zh RenderError(%s) = %q, 期望 %q", tc.name, got, tc.wantZh)
			}
		})
	}

	for _, internalErr := range []error{
		conc.ErrNurseryNotInitialized,
		conc.ErrNurseryClosed,
		conc.ErrNilTask,
		conc.ErrMutexNotInitialized,
		conc.ErrNilContext,
	} {
		if gotEn, gotZh := enLoc.RenderError(internalErr), zhLoc.RenderError(internalErr); gotEn != internalErr.Error() || gotZh != internalErr.Error() {
			t.Fatalf("内部编程错误哨兵 %q 应原样透传英文: en=%q zh=%q", internalErr.Error(), gotEn, gotZh)
		}
	}

	assertExactLeafContract(t, enLoc, zhLoc)
}

func assertExactLeafContract(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	canceledFacade := domi18n.Sentinel(domi18n.KeyCommonCanceled)
	internalFacade := domi18n.Sentinel(domi18n.KeyCommonInternalError)

	assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(canceledFacade, context.Canceled, context.Canceled), "operation canceled", "操作已取消")

	customCancel := customIsLeafError{target: context.Canceled, detail: "peer aborted stream"}
	assertBilingualParity(t, enLoc, zhLoc, customCancel, "peer aborted stream", "peer aborted stream")
	assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(canceledFacade, customCancel, context.Canceled),
		"operation canceled: peer aborted stream",
		"操作已取消：peer aborted stream",
	)

	customPanicLeaf := customIsLeafError{target: conc.ErrTaskPanicked, detail: "worker panic summary"}
	assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(internalFacade, customPanicLeaf, conc.ErrTaskPanicked),
		"internal error: worker panic summary",
		"内部错误：worker panic summary",
	)
}

func TestRenderErrorPanicCustomNodeAndCycles(t *testing.T) {
	enLoc, zhLoc := mustLoadBilingualLocalizers(t)

	assertNonNilPanicRendering(t, enLoc, zhLoc)
	assertTypedNilAndZeroPanicSuppression(t, enLoc, zhLoc)
	assertCustomNodeAndJoinTree(t, enLoc, zhLoc)
	assertCycleAndDepthSafety(t, enLoc, zhLoc)
}

func assertNonNilPanicRendering(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	panicErr := conc.RunWait(context.Background(), func(_ context.Context, _ *conc.Nursery) error {
		panic("boom")
	})
	if panicErr == nil {
		t.Fatal("预期 conc.RunWait 捕获 panic")
	}

	if got := enLoc.RenderError(panicErr); got != "conc: supervised goroutine panicked: boom" {
		t.Fatalf("en PanicError RenderError = %q", got)
	}
	if got := zhLoc.RenderError(panicErr); got != "受监督并发协程发生 panic：boom" {
		t.Fatalf("zh PanicError RenderError = %q", got)
	}

	suppressedNonNil := domi18n.WrapSentinel(domi18n.Sentinel(domi18n.KeyCommonInternalError), panicErr, conc.ErrTaskPanicked)
	if got := enLoc.RenderError(suppressedNonNil); got != "internal error: conc: supervised goroutine panicked: boom" {
		t.Fatalf("en 非空 *conc.PanicError 不得被抑制: %q", got)
	}
	if got := zhLoc.RenderError(suppressedNonNil); got != "内部错误：受监督并发协程发生 panic：boom" {
		t.Fatalf("zh 非空 *conc.PanicError 不得被抑制: %q", got)
	}

	hugeInvalid := strings.Repeat("p", domi18n.MaxParamStringBytes+128) + string([]byte{0xff, 0xfe})
	hugePanic := conc.RunWait(context.Background(), func(_ context.Context, _ *conc.Nursery) error {
		panic(hugeInvalid)
	})
	gotHuge := zhLoc.RenderError(hugePanic)
	if !utf8.ValidString(gotHuge) || strings.Contains(gotHuge, "{value}") || !strings.HasPrefix(gotHuge, "受监督并发协程发生 panic：") {
		t.Fatalf("超长/非法 UTF-8 panic 渲染异常: len=%d valid=%v", len(gotHuge), utf8.ValidString(gotHuge))
	}

	rawOuter := &rawWrapperError{prefix: "thirdparty", inner: panicErr}
	if got := zhLoc.RenderError(rawOuter); !strings.HasPrefix(got, "thirdparty: ") {
		t.Fatalf("第三方外层包装应保留前缀上下文: %q", got)
	}
}

func assertTypedNilAndZeroPanicSuppression(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	internalFacade := domi18n.Sentinel(domi18n.KeyCommonInternalError)
	var nilPanic *conc.PanicError
	var zeroPanic conc.PanicError

	for _, pe := range []error{nilPanic, &zeroPanic} {
		if got := enLoc.RenderError(pe); got != "conc: supervised goroutine panicked" {
			t.Fatalf("en 空值 *conc.PanicError = %q", got)
		}
		if got := zhLoc.RenderError(pe); got != "受监督并发协程发生 panic" {
			t.Fatalf("zh 空值 *conc.PanicError = %q", got)
		}
	}

	assertBilingualParity(t, enLoc, zhLoc, domi18n.WrapSentinel(internalFacade, nilPanic, conc.ErrTaskPanicked), "internal error", "内部错误")
	suppressedZero := domi18n.WrapSentinel(internalFacade, &zeroPanic, conc.ErrTaskPanicked)
	if enLoc.RenderError(suppressedZero) != "internal error" || zhLoc.RenderError(suppressedZero) != "内部错误" {
		t.Fatalf("零值 *conc.PanicError 应遵守抑制集: en=%q zh=%q", enLoc.RenderError(suppressedZero), zhLoc.RenderError(suppressedZero))
	}

	unsuppressedNil := domi18n.WrapSentinel(internalFacade, nilPanic, domi18n.ErrInvalidParam)
	if enLoc.RenderError(unsuppressedNil) != "internal error: conc: supervised goroutine panicked" ||
		zhLoc.RenderError(unsuppressedNil) != "内部错误：受监督并发协程发生 panic" {
		t.Fatalf("未命中抑制集的 typed-nil PanicError 不得被吞噬: en=%q zh=%q", enLoc.RenderError(unsuppressedNil), zhLoc.RenderError(unsuppressedNil))
	}
}

func assertCustomNodeAndJoinTree(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	auditSentinel := Sentinel(KeyHostAuditCorruptLog)
	custom := &customLocalizableError{
		sentinel: auditSentinel,
		msg:      NewMessage(KeyHostAuditLineUnmarshalFailed, Int("line", 42)),
		cause:    errors.New("disk read fault"),
	}
	assertBilingualParity(t, enLoc, zhLoc, custom,
		"failed to unmarshal audit log line 42: disk read fault",
		"审计日志第 42 行反序列化失败：disk read fault",
	)

	customFolded := &customLocalizableError{
		sentinel:   auditSentinel,
		msg:        NewMessage(KeyHostPathNotFound, Str("path", "zh.yaml")),
		cause:      auditSentinel,
		suppressed: []error{auditSentinel},
	}
	assertBilingualParity(t, enLoc, zhLoc, customFolded,
		"path zh.yaml does not exist",
		"路径 zh.yaml 不存在",
	)

	joined := errors.Join(domi18n.E(domi18n.KeyCommonTimeout), errors.Join(context.Canceled, conc.ErrNilTask), custom)
	wantZh := strings.Join([]string{"操作超时", "上下文已取消", conc.ErrNilTask.Error(), "审计日志第 42 行反序列化失败：disk read fault"}, "\n")
	if got := zhLoc.RenderError(joined); got != wantZh {
		t.Fatalf("zh errors.Join 树渲染异常:\ngot:\n%s\nwant:\n%s", got, wantZh)
	}

	wrappedJoin := Wrap(errors.Join(context.Canceled, context.DeadlineExceeded), KeyHostPathNotFound, Str("path", "zh.yaml"))
	assertBilingualParity(t, enLoc, zhLoc, wrappedJoin,
		"path zh.yaml does not exist: context canceled\ncontext deadline exceeded",
		"路径 zh.yaml 不存在：上下文已取消\n上下文已超时",
	)
}

func assertCycleAndDepthSafety(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	t.Run("self_cycle_converges", func(t *testing.T) {
		selfCycle := &cyclicLocalizableError{msg: domi18n.NewMessage(domi18n.KeyCommonInternalError)}
		selfCycle.cause = selfCycle
		assertBilingualParity(t, enLoc, zhLoc, selfCycle, "internal error", "内部错误")
	})

	t.Run("mutual_cycle_terminates", func(t *testing.T) {
		nodeA := &cyclicLocalizableError{msg: domi18n.NewMessage(domi18n.KeyCommonNotFound)}
		nodeB := &cyclicLocalizableError{msg: domi18n.NewMessage(domi18n.KeyCommonPermissionDeny), cause: nodeA}
		nodeA.cause = nodeB
		gotMutualEn := enLoc.RenderError(nodeA)
		if !strings.HasPrefix(gotMutualEn, "resource not found: permission denied") || gotMutualEn != nodeA.Error() {
			t.Fatalf("互环 LocalizableNode 英文渲染或等价性异常: got=%q raw=%q", gotMutualEn, nodeA.Error())
		}
		if gotMutualZh := zhLoc.RenderError(nodeA); !strings.HasPrefix(gotMutualZh, "资源不存在：权限不足") {
			t.Fatalf("互环 LocalizableNode 中文渲染异常: %q", gotMutualZh)
		}
	})

	t.Run("dual_branch_cycle_converges_empty", func(t *testing.T) {
		branchCycle := &cyclicLocalizableError{}
		branchCycle.sentinel = branchCycle
		branchCycle.cause = branchCycle
		assertBilingualParity(t, enLoc, zhLoc, branchCycle, "", "")
	})

	t.Run("depth_limit_truncates_deterministically", func(t *testing.T) {
		assertDeepChainTruncation(t, enLoc, zhLoc)
	})
}

func assertDeepChainTruncation(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	deep := domi18n.Sentinel(domi18n.KeyCommonNotFound)
	for i := range 80 {
		if i%2 == 0 {
			deep = domi18n.Wrap(deep, domi18n.KeyCommonTimeout)
		} else {
			deep = domi18n.Wrap(deep, domi18n.KeyCommonPermissionDeny)
		}
	}
	if gotDeepEn := enLoc.RenderError(deep); gotDeepEn == "" || gotDeepEn != deep.Error() {
		t.Fatalf("超深链渲染或等价性异常: enLen=%d rawLen=%d", len(gotDeepEn), len(deep.Error()))
	}
	if gotDeepZh := zhLoc.RenderError(deep); !strings.HasPrefix(gotDeepZh, "权限不足：操作超时") {
		t.Fatalf("超深链中文渲染异常: %q", gotDeepZh)
	}
}

func TestRenderErrorLongSegmentsRawBytesAndNestedPanicJoin(t *testing.T) {
	enLoc, zhLoc := mustLoadBilingualLocalizers(t)

	t.Run("full_4k_bound_str_not_retruncated", func(t *testing.T) {
		full4K := strings.Repeat("a", domi18n.MaxParamStringBytes)
		wrappedFull := domi18n.Wrap(domi18n.E(domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", full4K)), domi18n.KeyCommonTimeout)
		assertBilingualParity(t, enLoc, zhLoc, wrappedFull, "operation timed out: invalid value: "+full4K, "操作超时：取值无效："+full4K)
	})

	t.Run("over_4k_chain_and_join_preserve_segments", func(t *testing.T) {
		segA, segB := strings.Repeat("x", 2500), strings.Repeat("y", 2500)
		multiOver4K := domi18n.Wrap(
			domi18n.Wrap(errors.New("tail-leaf"), domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", segB)),
			domi18n.KeyCommonValueInvalid,
			domi18n.BoundStr("value", segA),
		)
		assertBilingualParity(t, enLoc, zhLoc, multiOver4K, "invalid value: "+segA+": invalid value: "+segB+": tail-leaf", "取值无效："+segA+"：取值无效："+segB+"：tail-leaf")

		joinOver4K := domi18n.Wrap(errors.Join(errors.New(segA), errors.New(segB)), domi18n.KeyCommonTimeout)
		assertBilingualParity(t, enLoc, zhLoc, joinOver4K, "operation timed out: "+segA+"\n"+segB, "操作超时："+segA+"\n"+segB)
	})

	t.Run("raw_non_utf8_leaf_preserved", func(t *testing.T) {
		rawBadUTF8 := domi18n.Wrap(errors.New("bad\xff"), domi18n.KeyCommonTimeout)
		assertBilingualParity(t, enLoc, zhLoc, rawBadUTF8, "operation timed out: bad\xff", "操作超时：bad\xff")
	})

	t.Run("nested_join_panic_error_localized", func(t *testing.T) {
		panicErr := conc.RunWait(context.Background(), func(_ context.Context, _ *conc.Nursery) error { panic("nested-boom") })
		nestedJoin := Wrap(errors.Join(context.Canceled, errors.Join(panicErr, conc.ErrNilTask)), KeyHostPathNotFound, Str("path", "p.yaml"))
		if gotEn := enLoc.RenderError(nestedJoin); gotEn != "path p.yaml does not exist: context canceled\nconc: supervised goroutine panicked: nested-boom\n"+conc.ErrNilTask.Error() {
			t.Fatalf("en nested Join+PanicError = %q", gotEn)
		}
		if gotZh := zhLoc.RenderError(nestedJoin); gotZh != "路径 p.yaml 不存在：上下文已取消\n受监督并发协程发生 panic：nested-boom\n"+conc.ErrNilTask.Error() {
			t.Fatalf("zh nested Join+PanicError = %q", gotZh)
		}
	})

	t.Run("ambiguous_target_sentinel_bilingual_parity", func(t *testing.T) {
		ambSentinel := domi18n.Sentinel(domi18n.KeyUCInvAmbiguousTarget)
		assertBilingualParity(t, enLoc, zhLoc, ambSentinel,
			"usecase/inventory: ambiguous target specification",
			"目标规格存在歧义，匹配多个托管节点",
		)
		ambErr := domi18n.EF(
			ambSentinel,
			domi18n.KeyUCInvAmbiguousTargetDetail,
			domi18n.BoundStr("target", "root@10.0.0.1:10039"),
			domi18n.BoundStr("nodes", "node-a, node-b"),
		)
		assertBilingualParity(t, enLoc, zhLoc, ambErr,
			"target root@10.0.0.1:10039 matches multiple managed nodes (node-a, node-b); specify an explicit node ID or alias",
			"目标 root@10.0.0.1:10039 匹配多个托管节点（node-a, node-b），请指定明确的节点 ID 或别名",
		)
	})
}
