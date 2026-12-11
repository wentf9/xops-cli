package sshfmt_test

import (
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
)

func TestParseForwardFlagSpec_TCPUnixIPv6DynamicAndTUN(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name     string
		dir      engine.ForwardDirection
		raw      string
		wantBind string
		wantDst  string
		wantErr  bool
	}{
		{name: "local_port_only", dir: engine.ForwardLocal, raw: "8080:10.0.0.2:80", wantBind: "127.0.0.1:8080", wantDst: "10.0.0.2:80"},
		{name: "local_wildcard", dir: engine.ForwardLocal, raw: "*:8080:web.internal:443", wantBind: "0.0.0.0:8080", wantDst: "web.internal:443"},
		{name: "local_ipv6_brackets", dir: engine.ForwardLocal, raw: "[::1]:8080:[::1]:80", wantBind: "[::1]:8080", wantDst: "[::1]:80"},
		{name: "local_ipv6_noncanonical_normalized", dir: engine.ForwardLocal, raw: "[2001:0db8::1]:8080:[2001:0db8::2]:80", wantBind: "[2001:db8::1]:8080", wantDst: "[2001:db8::2]:80"},
		{name: "local_ipv6_zero_bind_port", dir: engine.ForwardLocal, raw: "[::1]:0:127.0.0.1:80", wantBind: "[::1]:0", wantDst: "127.0.0.1:80"},
		{name: "remote_port_zero", dir: engine.ForwardRemote, raw: "0:127.0.0.1:3000", wantBind: "127.0.0.1:0", wantDst: "127.0.0.1:3000"},
		{name: "local_unix_to_tcp", dir: engine.ForwardLocal, raw: "/tmp/local.sock:127.0.0.1:5432", wantBind: "/tmp/local.sock", wantDst: "127.0.0.1:5432"},
		{name: "local_tcp_to_unix", dir: engine.ForwardLocal, raw: "127.0.0.1:8080:/var/run/app.sock", wantBind: "127.0.0.1:8080", wantDst: "/var/run/app.sock"},
		{name: "local_port_to_unix", dir: engine.ForwardLocal, raw: "8080:/var/run/app.sock", wantBind: "127.0.0.1:8080", wantDst: "/var/run/app.sock"},
		{name: "remote_port_to_unix", dir: engine.ForwardRemote, raw: "9090:/tmp/svc.sock", wantBind: "127.0.0.1:9090", wantDst: "/tmp/svc.sock"},
		{name: "local_unix_to_unix", dir: engine.ForwardLocal, raw: "/tmp/a.sock:/var/run/b.sock", wantBind: "/tmp/a.sock", wantDst: "/var/run/b.sock"},
		{name: "dynamic_port_only", dir: engine.ForwardDynamic, raw: "1080", wantBind: "127.0.0.1:1080", wantDst: ""},
		{name: "dynamic_port_zero", dir: engine.ForwardDynamic, raw: "0", wantBind: "127.0.0.1:0", wantDst: ""},
		{name: "dynamic_ipv6_port_zero", dir: engine.ForwardDynamic, raw: "[::1]:0", wantBind: "[::1]:0", wantDst: ""},
		{name: "dynamic_ipv6", dir: engine.ForwardDynamic, raw: "[::1]:1080", wantBind: "[::1]:1080", wantDst: ""},
		{name: "err_empty", dir: engine.ForwardLocal, raw: "  ", wantErr: true},
		{name: "err_bad_segments", dir: engine.ForwardLocal, raw: "1:2:3:4:5", wantErr: true},
		{name: "err_two_non_unix", dir: engine.ForwardLocal, raw: "8080:80", wantErr: true},
		{name: "err_zero_target_port", dir: engine.ForwardLocal, raw: "8080:127.0.0.1:0", wantErr: true},
		{name: "err_leading_zero_bind_port", dir: engine.ForwardLocal, raw: "08080:127.0.0.1:80", wantErr: true},
		{name: "err_leading_zero_target_port", dir: engine.ForwardLocal, raw: "8080:127.0.0.1:080", wantErr: true},
		{name: "err_leading_zero_both_ports", dir: engine.ForwardLocal, raw: "08080:127.0.0.1:080", wantErr: true},
		{name: "err_double_zero_bind_port", dir: engine.ForwardLocal, raw: "00:127.0.0.1:80", wantErr: true},
		{name: "err_remote_double_zero_bind", dir: engine.ForwardRemote, raw: "00:127.0.0.1:3000", wantErr: true},
		{name: "err_remote_leading_zero_target", dir: engine.ForwardRemote, raw: "0:127.0.0.1:03000", wantErr: true},
		{name: "err_dynamic_double_zero", dir: engine.ForwardDynamic, raw: "00", wantErr: true},
		{name: "err_dynamic_leading_zero", dir: engine.ForwardDynamic, raw: "01080", wantErr: true},
		{name: "err_dynamic_ipv6_double_zero", dir: engine.ForwardDynamic, raw: "[::1]:00", wantErr: true},
		{name: "err_dynamic_bracketed_ipv4", dir: engine.ForwardDynamic, raw: "[127.0.0.1]:1080", wantErr: true},
		{name: "err_dynamic_too_many", dir: engine.ForwardDynamic, raw: "127.0.0.1:1080:extra", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertForwardFlagSpecCase(t, tc.dir, tc.raw, tc.wantBind, tc.wantDst, tc.wantErr)
		})
	}

	tunSpec, err := sshfmt.ParseTUNForwardSpec(engine.TUNModeEthernet, "2:any")
	if err != nil {
		t.Fatalf("ParseTUNForwardSpec 失败: %v", err)
	}
	if tunSpec.Direction() != engine.ForwardTUN {
		t.Fatalf("Direction=%v，期望 ForwardTUN", tunSpec.Direction())
	}
	if _, err := sshfmt.ParseTUNForwardSpec(engine.TUNModePointToPoint, "bad:0"); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("非法 TUN 编号应返回 ErrUsage，实际=%v", err)
	}
}

func assertForwardFlagSpecCase(t *testing.T, dir engine.ForwardDirection, raw, wantBind, wantDst string, wantErr bool) {
	t.Helper()
	spec, err := sshfmt.ParseForwardFlagSpec(dir, raw)
	if wantErr {
		if err == nil {
			t.Fatalf("期望错误，实际 spec=%v", spec)
		}
		return
	}
	if err != nil {
		t.Fatalf("ParseForwardFlagSpec(%s, %q) 失败: %v", dir, raw, err)
	}
	if spec.BindAddr() != wantBind || spec.TargetAddr() != wantDst {
		t.Fatalf("got bind=%q dst=%q, want bind=%q dst=%q", spec.BindAddr(), spec.TargetAddr(), wantBind, wantDst)
	}
}
