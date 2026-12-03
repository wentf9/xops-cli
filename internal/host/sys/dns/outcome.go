package dns

import (
	"context"
	"errors"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/ports"
)

// outcomeKind 表示统一 DNS 解析五态错误代数中的离散终态；零值 outcomeInvalid 恒为未初始化失败关闭态。
// 非命中态构成全序严重度半格：
//
//	outcomeInvalid < outcomeAbsence < outcomeHardError < outcomeInvalidInput < outcomeCanceled
//
// outcomeHit 为正交成功命中态（包含权威 NODATA 应答）。
//
//xops:failclosed
type outcomeKind uint8

const (
	// outcomeInvalid 表示未初始化零值（半格底元素，失败关闭）。
	outcomeInvalid outcomeKind = iota
	// outcomeAbsence 表示语义缺失（NXDOMAIN、目标地址族无记录或系统侧无可用服务器）。
	outcomeAbsence
	// outcomeHardError 表示传输故障、单次尝试超时、非零 RCODE、报文损坏或跳数超限。
	outcomeHardError
	// outcomeInvalidInput 表示调用方入参非法或解析器已关闭，须立即短路绝不回退。
	outcomeInvalidInput
	// outcomeCanceled 表示调用方上下文已取消或到达截止时间，具最高短路优先级。
	outcomeCanceled
	// outcomeHit 表示查询命中合法结果（含权威空应答 NODATA）。
	outcomeHit
)

// queryOutcome 封装单次 DNS 查询或回退步骤的五态代数结果：
// 命中时承载合法值 value；非命中时承载 kind、根因错误 err 与 noSystemServers 标记
// （仅当系统侧无可用 SSHFP 服务器时置 true，严禁在内部将无服务器态捏造为 outcomeHit）。
type queryOutcome[T any] struct {
	kind            outcomeKind
	value           T
	err             error
	noSystemServers bool
}

func hitOutcome[T any](v T) queryOutcome[T] {
	return queryOutcome[T]{kind: outcomeHit, value: v}
}

func absenceOutcome[T any](err error, noSystemServers bool) queryOutcome[T] {
	if err == nil {
		err = ports.ErrNotFound
	}
	return queryOutcome[T]{kind: outcomeAbsence, err: err, noSystemServers: noSystemServers}
}

func hardErrorOutcome[T any](err error) queryOutcome[T] {
	if err == nil {
		err = ports.ErrDialFailed
	}
	return queryOutcome[T]{kind: outcomeHardError, err: err}
}

func canceledOutcome[T any](err error) queryOutcome[T] {
	if err == nil {
		err = context.Canceled
	}
	return queryOutcome[T]{kind: outcomeCanceled, err: err}
}

// classifyOutcome 将非 nil 查询错误按上下文与错误哨兵分类至五态代数（无命中态）：
// 调用方取消/过期优先归入 outcomeCanceled，入参非法/已关闭归入 outcomeInvalidInput，
// ports.ErrNotFound 归入 outcomeAbsence，其余故障均归入 outcomeHardError。
func classifyOutcome[T any](ctx context.Context, err error) queryOutcome[T] {
	if cErr := callerContextErr(ctx); cErr != nil {
		return canceledOutcome[T](cErr)
	}
	if err == nil {
		return hardErrorOutcome[T](ports.ErrDialFailed)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return canceledOutcome[T](err)
	}
	if errors.Is(err, ports.ErrInvalidArgument) || errors.Is(err, ports.ErrNilContext) || errors.Is(err, ports.ErrClosed) {
		return queryOutcome[T]{kind: outcomeInvalidInput, err: err}
	}
	if errors.Is(err, ports.ErrNotFound) {
		return absenceOutcome[T](err, false)
	}
	return hardErrorOutcome[T](err)
}

// shouldStopChain 判定当前结果是否须立即终止后续备服轮询与系统回退：
// 命中（Hit）、入参非法（InvalidInput）与调用方取消（Canceled）一律立即短路。
func shouldStopChain(kind outcomeKind) bool {
	return kind == outcomeHit || kind == outcomeInvalidInput || kind == outcomeCanceled
}

// joinNonHit 在非命中严重度半格上合并两个结果：
// 取严重度更高者；同等严重度保留 primary 根因（若同为 outcomeAbsence 则合并 noSystemServers 标记）。
func joinNonHit[T any](primary, secondary queryOutcome[T]) queryOutcome[T] {
	if primary.kind == outcomeHit {
		return primary
	}
	if secondary.kind == outcomeHit {
		return secondary
	}
	if primary.kind == outcomeInvalid {
		return secondary
	}
	if secondary.kind == outcomeInvalid {
		return primary
	}
	if secondary.kind > primary.kind {
		return secondary
	}
	if primary.kind > secondary.kind {
		return primary
	}
	if primary.kind == outcomeAbsence && secondary.noSystemServers {
		primary.noSystemServers = true
	}
	return primary
}

// combineFallbackOutcome 合并主层（自定义 DNS）与回退层（系统 DNS）结果：
// 仅当回退层真实命中（outcomeHit）时采纳 fallback，否则经 joinNonHit 保真更高严重度根因
// （确保主层 HardError 绝不被系统侧 NXDOMAIN 或 noSystemServers 覆盖）。
func combineFallbackOutcome[T any](primary, fallback queryOutcome[T]) queryOutcome[T] {
	if fallback.kind == outcomeHit {
		return fallback
	}
	return joinNonHit(primary, fallback)
}

// runOnServers 在有序服务器列表上按五态短路与半格折叠律执行查询：
// 任一服务器返回 Hit/InvalidInput/Canceled 立即终止；Absence 与 HardError 经 joinNonHit 累积。
func runOnServers[T any](
	ctx context.Context,
	servers []domdns.ServerSpec,
	queryFn func(context.Context, domdns.ServerSpec) queryOutcome[T],
) queryOutcome[T] {
	var acc queryOutcome[T]
	for _, srv := range servers {
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return canceledOutcome[T](ctxErr)
		}
		out := queryFn(ctx, srv)
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return canceledOutcome[T](ctxErr)
		}
		if shouldStopChain(out.kind) {
			return out
		}
		acc = joinNonHit(acc, out)
	}
	if acc.kind == outcomeInvalid {
		return absenceOutcome[T](ports.ErrNotFound, false)
	}
	return acc
}

func transferNonHit[Dst, Src any](src queryOutcome[Src]) queryOutcome[Dst] {
	return queryOutcome[Dst]{
		kind:            src.kind,
		err:             src.err,
		noSystemServers: src.noSystemServers,
	}
}

func (o queryOutcome[T]) toResult() (T, error) {
	if o.kind == outcomeHit {
		return o.value, nil
	}
	if o.err != nil {
		return zeroVal[T](), o.err
	}
	if o.kind == outcomeAbsence {
		return zeroVal[T](), ports.ErrNotFound
	}
	return zeroVal[T](), ports.ErrDialFailed
}
