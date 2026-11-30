package sesspriv

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// ProbePrivilegeOuterDialect 经 ShellProbePort 探测并校验远端提权外层登录壳方言，对非 Unix 受支持方言失败关闭。
func ProbePrivilegeOuterDialect(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	lease *pool.Lease,
) (execution.LaunchDialect, error) {
	raw, err := shellProbe.ProbeShell(ctx, lease)
	if err != nil {
		return execution.DialectUnknown, err
	}
	norm, err := sessplan.NormalizeShellProbeResult(raw)
	if err != nil {
		return execution.DialectUnknown, err
	}
	if err := ValidatePrivilegeOuterDialect(norm.Dialect()); err != nil {
		return norm.Dialect(), err
	}
	return norm.Dialect(), nil
}

// ProbeAutoPrivilegeOnLease 在已获取的连接池租约上执行 method=auto 远端提权工具探针（优先级 sudo > doas > su）。
func ProbeAutoPrivilegeOnLease(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	lease *pool.Lease,
	hintDialect execution.LaunchDialect,
) (ports.PrivilegeMethod, execution.LaunchDialect, error) {
	dialect := hintDialect
	if dialect == execution.DialectUnknown && shellProbe != nil {
		probed, err := ProbePrivilegeOuterDialect(ctx, shellProbe, lease)
		if err != nil {
			return ports.PrivilegeMethodInvalid, execution.DialectUnknown, err
		}
		dialect = probed
	}
	probePlan, err := BuildPrivilegeAutoProbePlan(dialect)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	sess, err := lease.OpenSession(ctx)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	defer func() { _ = sess.Close() }()
	outBuf := NewBoundedBuffer(MaxAutoPrivilegeProbeBytes)
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: outBuf, Stderr: io.Discard}); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	if _, err := sess.Wait(ctx); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	method, err := ParsePrivilegeAutoProbeOutput(outBuf.String())
	return method, dialect, err
}
