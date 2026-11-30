package simports

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sim/simstate"
	"github.com/wentf9/xops-cli/core/ports"
)

// OpenSSHConfigSource 实现 ports.OpenSSHConfigSource 与具名可选接口 ports.CanonicalOpenSSHConfigSource
// 的虚拟主机与两轮 Tier-4 选项折叠仿真器。
//
//xops:opaque
//xops:failclosed
type OpenSSHConfigSource struct {
	simBase
	hosts           []ports.OpenSSHVirtualHost
	canonHosts      []ports.OpenSSHVirtualHost
	lastResolveOpts ports.Tier4ResolveOptions
	resolveCount    int
}

// NewOpenSSHConfigSource 创建预置虚拟主机的 OpenSSHConfigSource 仿真器。
func NewOpenSSHConfigSource(hosts ...ports.OpenSSHVirtualHost) *OpenSSHConfigSource {
	return &OpenSSHConfigSource{simBase: newSimBase(), hosts: slices.DeleteFunc(slices.Clone(hosts), func(h ports.OpenSSHVirtualHost) bool { return !h.IsValid() })}
}

// SetCanonicalHosts 配置仅在 CanonicalPass == true（OpenSSH post_canon=1）轮次参与折叠的虚拟主机规则。
func (s *OpenSSHConfigSource) SetCanonicalHosts(hosts ...ports.OpenSSHVirtualHost) {
	cleaned := slices.DeleteFunc(slices.Clone(hosts), func(h ports.OpenSSHVirtualHost) bool { return !h.IsValid() })
	s.withLock(func() { s.canonHosts = cleaned })
}

// LastResolveOptions 与 ResolveCount 返回最近一次 Tier-4 折叠选项与调用次数（供单测观测）。
func (s *OpenSSHConfigSource) LastResolveOptions() ports.Tier4ResolveOptions {
	return withLockRet(&s.simBase, ports.Tier4ResolveOptions{}, func() ports.Tier4ResolveOptions { return s.lastResolveOpts })
}
func (s *OpenSSHConfigSource) ResolveCount() int {
	return withLockRet(&s.simBase, 0, func() int { return s.resolveCount })
}

func (s *OpenSSHConfigSource) ListVirtualHosts(ctx context.Context) ([]ports.OpenSSHVirtualHost, error) {
	if err := s.check(ctx, "openssh.list"); err != nil {
		return nil, err
	}
	return withLockRet(&s.simBase, nil, func() []ports.OpenSSHVirtualHost { return slices.Clone(s.hosts) }), nil
}
func (s *OpenSSHConfigSource) ResolveTier4(ctx context.Context, target option.OriginalHostSpec, endpoint algebraic.Option[netaddr.Endpoint]) (out option.OptionLayer, err error) {
	return s.ResolveTier4WithOptions(ctx, target, endpoint, ports.Tier4ResolveOptions{})
}

// ResolveTier4WithOptions 实现 ports.CanonicalOpenSSHConfigSource，支持 CanonicalPass=true 轮次折叠。
func (s *OpenSSHConfigSource) ResolveTier4WithOptions(
	ctx context.Context,
	target option.OriginalHostSpec,
	endpoint algebraic.Option[netaddr.Endpoint],
	opts ports.Tier4ResolveOptions,
) (out option.OptionLayer, err error) {
	ep, hasReqEP := endpoint.Get()
	if err = s.check(ctx, "openssh.resolve", target.IsValid(), !hasReqEP || ep.IsValid()); err != nil {
		return out, err
	}
	return withLockRet(&s.simBase, option.UnsetOptionLayer(), func() option.OptionLayer {
		s.lastResolveOpts = opts
		s.resolveCount++
		base := simstate.ResolveSimTier4(s.hosts, target, endpoint)
		if opts.CanonicalPass && len(s.canonHosts) > 0 {
			return base.Compose(simstate.ResolveSimTier4(s.canonHosts, target, endpoint))
		}
		return base
	}), nil
}
