package sftpshell

import (
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestFormatCommandError_ApprovalBilingual(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)

	cases := []struct {
		name   string
		err    error
		wantEn string
		wantZh string
	}{
		{
			name:   "approval_required",
			err:    engine.ErrApprovalRequired,
			wantEn: "operation requires human approval confirmation",
			wantZh: "操作需要人工审批确认",
		},
		{
			name:   "approval_canceled",
			err:    engine.ErrApprovalCanceled,
			wantEn: "gate: operator canceled approval challenge",
			wantZh: "操作员取消了审批确认请求",
		},
		{
			name:   "approval_expired",
			err:    engine.ErrApprovalExpired,
			wantEn: "gate: approval challenge envelope expired or not yet active",
			wantZh: "审批信封已过期或尚未生效",
		},
		{
			name:   "approval_rejected",
			err:    engine.ErrApprovalRejected,
			wantEn: "operator rejected approval confirmation",
			wantZh: "操作者拒绝了审批确认",
		},
	}

	for _, tc := range cases {
		if got := sftpparse.FormatCommandError(enLoc, tc.err, ErrCommandCanceled); got != tc.wantEn {
			t.Errorf("[%s] en FormatCommandError = %q, want %q", tc.name, got, tc.wantEn)
		}
		if got := sftpparse.FormatCommandError(zhLoc, tc.err, ErrCommandCanceled); got != tc.wantZh {
			t.Errorf("[%s] zh FormatCommandError = %q, want %q", tc.name, got, tc.wantZh)
		}
	}
}
