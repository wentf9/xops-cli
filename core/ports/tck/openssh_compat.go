package tck

// 本文件承载 CanonicalResolverPort、DiagnosticSink 与 OpenSSH Tier4 规范化扩展的 TCK 契约；
// 交互/终端/传输/多路复用相关的 OpenSSH 兼容可选扩展校验已随其主套件下沉至 internal/tckinteract 与 internal/tcktransport。

import (
	"context"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
)

// CanonicalResolverFixture 描述 CanonicalResolverPort（ADR-019 E1）契约测试夹具。
type CanonicalResolverFixture struct {
	NewResolver   func(t *testing.T) ports.CanonicalResolverPort
	KnownHost     string
	CNAMEAlias    string
	ExpectedCNAME string
	UnknownHost   string
}

// DiagnosticSinkFixture 描述 DiagnosticSink（ADR-019 C3）契约测试夹具。
type DiagnosticSinkFixture struct {
	NewSink func(t *testing.T) (ports.DiagnosticSink, func() []ports.DiagnosticRecord)
}

// RunCanonicalResolverSuite 验证 CanonicalResolverPort 的参数守卫、主机解析、CNAME 查询与未知主机拒绝契约。
func RunCanonicalResolverSuite(t *testing.T, fx CanonicalResolverFixture) {
	t.Helper()
	requireTrue(t, fx.NewResolver != nil && fx.KnownHost != "", "CanonicalResolverFixture 缺少必需字段")
	t.Run("ValidationHostAndCNAME", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		res := fx.NewResolver(t)
		var nilCtx context.Context
		_, err := res.LookupHost(nilCtx, fx.KnownHost)
		requireErrIs(t, err, ports.ErrNilContext, "LookupHost(nil ctx)")
		_, err = res.LookupCNAME(nilCtx, fx.KnownHost)
		requireErrIs(t, err, ports.ErrNilContext, "LookupCNAME(nil ctx)")
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = res.LookupHost(canceled, fx.KnownHost)
		requireErrIs(t, err, context.Canceled, "LookupHost(canceled)")
		_, err = res.LookupHost(ctx, "")
		requireErr(t, err, "LookupHost(empty)")
		_, err = res.LookupCNAME(ctx, "bad host")
		requireErr(t, err, "LookupCNAME(whitespace)")
		addrs, err := res.LookupHost(ctx, fx.KnownHost)
		requireNoErr(t, err, "LookupHost(known)")
		requireTrue(t, len(addrs) > 0, "LookupHost(known) 须返回至少 1 个地址")
		if fx.CNAMEAlias != "" {
			cname, cErr := res.LookupCNAME(ctx, fx.CNAMEAlias)
			requireNoErr(t, cErr, "LookupCNAME(alias)")
			requireTrue(t, cname != "" && !strings.HasSuffix(cname, "."), "LookupCNAME(alias) 须返回非空且不含末尾 DNS 根点 '.' 的规范名")
			if fx.ExpectedCNAME != "" {
				requireTrue(t, cname == fx.ExpectedCNAME, "LookupCNAME 返回目标与夹具预期不符")
			}
		}
		if fx.UnknownHost != "" {
			_, uErr := res.LookupHost(ctx, fx.UnknownHost)
			requireErr(t, uErr, "LookupHost(unknown) 必须返回错误")
		}
	})
}

// RunDiagnosticSinkSuite 验证 DiagnosticSink 对零值/无效记录的安全静默、正常记录交付与并发写入无泄漏契约。
func RunDiagnosticSinkSuite(t *testing.T, fx DiagnosticSinkFixture) {
	t.Helper()
	requireTrue(t, fx.NewSink != nil, "DiagnosticSinkFixture.NewSink 不能为 nil")
	t.Run("ValidationAndConcurrentEmit", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		sink, observe := fx.NewSink(t)
		var nilCtx context.Context
		var zeroRec ports.DiagnosticRecord
		r1, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 1, Scope: "dial", HostLabel: "web-01", Message: "dialing endpoint"})
		requireNoErr(t, err, "NewDiagnosticRecord(1)")
		r2, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 3, Scope: "auth", Message: "trying publickey"})
		requireNoErr(t, err, "NewDiagnosticRecord(3)")
		sink.Emit(nilCtx, r1)
		sink.Emit(ctx, zeroRec)
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		sink.Emit(canceled, r1)
		sink.Emit(ctx, r1)
		sink.Emit(ctx, r2)
		if observe != nil {
			got := observe()
			requireTrue(t, len(got) >= 2 && got[0].Equal(r1) && got[1].Equal(r2), "DiagnosticSink 须保序接收有效诊断并忽略无效输入")
		}
		err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			for range 4 {
				if gErr := n.Go(func(c context.Context) error {
					sink.Emit(c, r1)
					return nil
				}); gErr != nil {
					return gErr
				}
			}
			return nil
		})
		requireNoErr(t, err, "DiagnosticSink 并发 Emit")
	})
}

func verifyCanonicalOpenSSHExtension(t *testing.T, src ports.OpenSSHConfigSource, fx OpenSSHConfigFixture) {
	t.Helper()
	var nilCtx context.Context
	_, err := ports.ResolveTier4WithOptions(nilCtx, src, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{})
	requireErrIs(t, err, ports.ErrNilContext, "ResolveTier4WithOptions(nil ctx)")
	_, err = ports.ResolveTier4WithOptions(context.Background(), nil, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{})
	requireErrIs(t, err, ports.ErrInvalidArgument, "ResolveTier4WithOptions(nil src)")
	l1, err := ports.ResolveTier4WithOptions(context.Background(), src, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{CanonicalPass: false})
	requireNoErr(t, err, "ResolveTier4WithOptions(pass1)")
	requireNoErr(t, l1.Validate(), "ResolveTier4WithOptions(pass1).Validate")
	l2, err := ports.ResolveTier4WithOptions(context.Background(), src, fx.TargetHost, algebraic.Some(fx.Endpoint), ports.Tier4ResolveOptions{CanonicalPass: true})
	requireNoErr(t, err, "ResolveTier4WithOptions(pass2)")
	requireNoErr(t, l2.Validate(), "ResolveTier4WithOptions(pass2).Validate")
}
