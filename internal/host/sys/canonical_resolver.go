package sys

import (
	"context"
	"net"
	"slices"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// CanonicalResolverBackend 定义可注入的底层 DNS 主机与 CNAME 解析后端（生产默认使用 net.DefaultResolver）。
type CanonicalResolverBackend interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// CanonicalResolverOption 是构造 SystemCanonicalResolver 时的函数式可选配置项。
type CanonicalResolverOption func(*SystemCanonicalResolver)

// WithCanonicalResolverBackend 为 SystemCanonicalResolver 替换底层 DNS 查询后端；
// 传入 nil 时保持默认 net.DefaultResolver，便于离线单元测试与 TCK 确定性驱动。
func WithCanonicalResolverBackend(backend CanonicalResolverBackend) CanonicalResolverOption {
	return func(r *SystemCanonicalResolver) {
		if r != nil && backend != nil {
			r.backend = backend
		}
	}
}

// SystemCanonicalResolver 实现 ports.CanonicalResolverPort（ADR-019 E1），
// 基于 net.DefaultResolver 或注入后端提供只读主机与 CNAME 规范化解析；零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type SystemCanonicalResolver struct {
	backend CanonicalResolverBackend
	valid   bool
}

// 编译期接口契约断言。
var _ ports.CanonicalResolverPort = (*SystemCanonicalResolver)(nil)

// NewCanonicalResolver 构造基于 net.DefaultResolver（或通过可选 CanonicalResolverOption 覆写）的本机 DNS 规范化解析器。
func NewCanonicalResolver(opts ...CanonicalResolverOption) *SystemCanonicalResolver {
	r := &SystemCanonicalResolver{
		backend: net.DefaultResolver,
		valid:   true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// LookupHost 解析主机名对应的地址列表，强制执行参数与上下文守卫并返回独立切片副本。
func (r *SystemCanonicalResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if err := r.checkLookupArgs(ctx, host); err != nil {
		return nil, err
	}
	addrs, err := r.backend.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, ports.ErrNotFound
	}
	return slices.Clone(addrs), nil
}

// LookupCNAME 查询主机名对应的规范名称，并按 CanonicalResolverPort 契约统一去除末尾 DNS 根点 '.'。
func (r *SystemCanonicalResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if err := r.checkLookupArgs(ctx, host); err != nil {
		return "", err
	}
	raw, err := r.backend.LookupCNAME(ctx, host)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSuffix(raw, ".")
	if !isValidLookupHost(trimmed) || strings.HasSuffix(trimmed, ".") {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "cname"))
	}
	return trimmed, nil
}

func (r *SystemCanonicalResolver) checkLookupArgs(ctx context.Context, host string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if r == nil || !r.valid || r.backend == nil {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "SystemCanonicalResolver"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !isValidLookupHost(host) {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "host"))
	}
	return nil
}

func isValidLookupHost(host string) bool {
	if host == "" || strings.TrimRight(host, ".") == "" {
		return false
	}
	for _, ch := range host {
		if ch <= 0x20 || ch == 0x7f || unicode.IsSpace(ch) {
			return false
		}
	}
	return true
}
