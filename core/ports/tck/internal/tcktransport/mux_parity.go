package tcktransport

import (
	"context"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

type MuxPolicyParityFixture struct {
	Name               string
	OpenDeniedSession  func(t *testing.T) ports.TransportConn
	OpenAllowedSession func(t *testing.T) ports.TransportConn
}

func RunMuxPolicyParitySuite(t *testing.T, fx MuxPolicyParityFixture) {
	t.Helper()
	tckutil.RequireTrue(t, fx.Name != "", "MuxPolicyParityFixture.Name 不能为空")
	if fx.OpenDeniedSession != nil {
		t.Run(fx.Name+"/DeniedSessionFailClosed", func(t *testing.T) {
			defer tckutil.VerifyNoLeaks(t)
			ctx := context.Background()
			conn := fx.OpenDeniedSession(t)
			sess, err := conn.OpenSession(ctx)
			if err == nil {
				plan, pErr := execution.NewCommandPlan(execution.CommandPlanSpec{
					Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
				})
				tckutil.RequireNoErr(t, pErr, "NewCommandPlan")
				err = sess.Start(ctx, plan, ports.ExecStreams{})
				_ = sess.Close()
			}
			tckutil.RequireErr(t, err, fx.Name+" 未授权会话必须失败关闭")
			_ = conn.Close()
		})
	}
	if fx.OpenAllowedSession != nil {
		t.Run(fx.Name+"/SubsystemRejectMatrix", func(t *testing.T) {
			defer tckutil.VerifyNoLeaks(t)
			ctx := context.Background()
			conn := fx.OpenAllowedSession(t)
			sess, err := conn.OpenSession(ctx)
			tckutil.RequireNoErr(t, err, fx.Name+" OpenSession")
			if sub, ok := sess.(ports.SubsystemRemoteSession); ok {
				for _, bad := range []string{"", " ", "sftp ", "sf tp", "sftp\n", "sftp\x00", "子系统", strings.Repeat("a", 129)} {
					tckutil.RequireErr(t, sub.StartSubsystem(ctx, bad, ports.ExecStreams{}), fx.Name+" 必须拒绝非法子系统 "+bad)
				}
			}
			_ = sess.Close()
			_ = conn.Close()
		})
	}
}
