package option_test

import (
	"encoding"
	jsonv2 "encoding/json/v2"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

type textValCodec interface {
	encoding.TextAppender
	encoding.TextMarshaler
}

type textFullCodec interface {
	textValCodec
	encoding.TextUnmarshaler
}

type jsonFullCodec interface {
	jsonv2.MarshalerTo
	jsonv2.UnmarshalerFrom
}

var (
	_ textFullCodec      = (*option.PathEntry)(nil)
	_ textFullCodec      = (*option.HopTarget)(nil)
	_ textFullCodec      = (*option.SanitizedCmd)(nil)
	_ textFullCodec      = (*option.ControlMasterMode)(nil)
	_ textFullCodec      = (*option.ControlPersistSpec)(nil)
	_ textFullCodec      = (*option.OptionKey)(nil)
	_ textFullCodec      = (*option.StrictHostKeyCheckingMode)(nil)
	_ textFullCodec      = (*option.Username)(nil)
	_ textFullCodec      = (*option.HostNameSpec)(nil)
	_ textFullCodec      = (*option.OriginalHostSpec)(nil)
	_ textFullCodec      = (*option.OriginKind)(nil)
	_ textFullCodec      = (*option.AddressFamily)(nil)
	_ textFullCodec      = (*option.VerifyHostKeyDNSMode)(nil)
	_ textFullCodec      = (*option.GatewayPortsMode)(nil)
	_ textFullCodec      = (*option.TunnelMode)(nil)
	_ textFullCodec      = (*option.RequestTTYMode)(nil)
	_ textFullCodec      = (*option.SessionTypeMode)(nil)
	_ textFullCodec      = (*option.ForwardEndpoint)(nil)
	_ textFullCodec      = (*option.ForwardSpec)(nil)
	_ textFullCodec      = (*option.StreamLocalBindMask)(nil)
	_ textFullCodec      = (*option.TunnelDeviceSpec)(nil)
	_ textFullCodec      = (*option.IdentityAgentSpec)(nil)
	_ textFullCodec      = (*option.PreferredAuthList)(nil)
	_ textFullCodec      = (*option.EscapeCharSpec)(nil)
	_ textFullCodec      = (*option.RemoteCommandSpec)(nil)
	_ textFullCodec      = (*option.ForwardAgentSpec)(nil)
	_ jsonFullCodec      = (*option.ForwardAgentSpec)(nil)
	_ textFullCodec      = (*option.XAuthLocationSpec)(nil)
	_ jsonFullCodec      = (*option.XAuthLocationSpec)(nil)
	_ jsonFullCodec      = (*option.PathList)(nil)
	_ jsonFullCodec      = (*option.KnownHostsList)(nil)
	_ jsonFullCodec      = (*option.AlgoPolicy)(nil)
	_ jsonFullCodec      = (*option.EnvFilter)(nil)
	_ jsonFullCodec      = (*option.EnvSet)(nil)
	_ jsonFullCodec      = (*option.ForwardList)(nil)
	_ jsonFullCodec      = (*option.DynamicForwardList)(nil)
	_ jsonFullCodec      = (*option.ControlPolicy)(nil)
	_ jsonFullCodec      = (*option.OptionLayer)(nil)
	_ jsonFullCodec      = (*option.EffectivePolicy)(nil)
	_ jsonv2.MarshalerTo = (*option.ProxyUnset)(nil)
	_ jsonv2.MarshalerTo = (*option.ProxyDisabled)(nil)
	_ jsonv2.MarshalerTo = (*option.ProxyJumpChain)(nil)
	_ jsonv2.MarshalerTo = (*option.ProxyCommandSpec)(nil)
	_ option.ProxyRoute  = (*option.ProxyUnset)(nil)
	_ option.ProxyRoute  = (*option.ProxyDisabled)(nil)
	_ option.ProxyRoute  = (*option.ProxyJumpChain)(nil)
	_ option.ProxyRoute  = (*option.ProxyCommandSpec)(nil)
)

func assertValueTextCodec[T textValCodec]()       {}
func assertValueJSONCodec[T jsonv2.MarshalerTo]() {}

func TestExternalValueReceiverCodecs(_ *testing.T) {
	assertValueTextCodec[option.PathEntry]()
	assertValueTextCodec[option.HopTarget]()
	assertValueTextCodec[option.SanitizedCmd]()
	assertValueTextCodec[option.ControlMasterMode]()
	assertValueTextCodec[option.ControlPersistSpec]()
	assertValueTextCodec[option.OptionKey]()
	assertValueTextCodec[option.StrictHostKeyCheckingMode]()
	assertValueTextCodec[option.Username]()
	assertValueTextCodec[option.HostNameSpec]()
	assertValueTextCodec[option.OriginalHostSpec]()
	assertValueTextCodec[option.OriginKind]()
	assertValueTextCodec[option.AddressFamily]()
	assertValueTextCodec[option.VerifyHostKeyDNSMode]()
	assertValueTextCodec[option.GatewayPortsMode]()
	assertValueTextCodec[option.TunnelMode]()
	assertValueTextCodec[option.RequestTTYMode]()
	assertValueTextCodec[option.SessionTypeMode]()
	assertValueTextCodec[option.ForwardEndpoint]()
	assertValueTextCodec[option.ForwardSpec]()
	assertValueTextCodec[option.StreamLocalBindMask]()
	assertValueTextCodec[option.TunnelDeviceSpec]()
	assertValueTextCodec[option.IdentityAgentSpec]()
	assertValueTextCodec[option.PreferredAuthList]()
	assertValueTextCodec[option.EscapeCharSpec]()
	assertValueTextCodec[option.RemoteCommandSpec]()
	assertValueTextCodec[option.ForwardAgentSpec]()
	assertValueTextCodec[option.XAuthLocationSpec]()

	assertValueJSONCodec[option.ForwardAgentSpec]()
	assertValueJSONCodec[option.XAuthLocationSpec]()
	assertValueJSONCodec[option.PathList]()
	assertValueJSONCodec[option.KnownHostsList]()
	assertValueJSONCodec[option.AlgoPolicy]()
	assertValueJSONCodec[option.EnvFilter]()
	assertValueJSONCodec[option.EnvSet]()
	assertValueJSONCodec[option.ForwardList]()
	assertValueJSONCodec[option.DynamicForwardList]()
	assertValueJSONCodec[option.ControlPolicy]()
	assertValueJSONCodec[option.OptionLayer]()
	assertValueJSONCodec[option.EffectivePolicy]()
	assertValueJSONCodec[option.ProxyUnset]()
	assertValueJSONCodec[option.ProxyDisabled]()
	assertValueJSONCodec[option.ProxyJumpChain]()
	assertValueJSONCodec[option.ProxyCommandSpec]()
}

func TestExternalSealedProxyRouteExhaustiveSwitch(t *testing.T) {
	jump, err := option.ParseProxyJump("alice@bastion.example.com:2222")
	if err != nil {
		t.Fatalf("ParseProxyJump 失败: %v", err)
	}
	cmd, err := option.ParseProxyCommand("ssh -W %h:%p gateway.example.com")
	if err != nil {
		t.Fatalf("ParseProxyCommand 失败: %v", err)
	}

	routes := []struct {
		route option.ProxyRoute
		want  string
	}{
		{option.NewProxyUnset(), "unset"},
		{option.NewProxyDisabled(), "disabled:all"},
		{option.NewProxyJumpDisabled(), "disabled:jump"},
		{jump, "jump:alice@bastion.example.com:2222"},
		{cmd, "cmd:ssh -W %h:%p gateway.example.com"},
	}
	for _, tc := range routes {
		got := classifyProxyRouteExt(t, tc.route)
		if got != tc.want {
			t.Fatalf("ProxyRoute 分类错误: got=%q want=%q", got, tc.want)
		}
	}
}

func classifyProxyRouteExt(t *testing.T, route option.ProxyRoute) string {
	t.Helper()
	switch v := route.(type) {
	case *option.ProxyUnset:
		return "unset"
	case *option.ProxyDisabled:
		if v.IsJumpOnly() {
			return "disabled:jump"
		}
		return "disabled:all"
	case *option.ProxyJumpChain:
		head, ok := v.Hops().Head()
		if !ok {
			t.Fatalf("ProxyJumpChain.Hops().Head() 返回空")
		}
		return "jump:" + head.String()
	case *option.ProxyCommandSpec:
		return "cmd:" + v.Command().String()
	default:
		t.Fatalf("未处理的 ProxyRoute 变体: %T", route)
		return ""
	}
}

func TestExternalResolveEffectivePolicyEndToEnd(t *testing.T) {
	ep, err := netaddr.ParseEndpoint("db01.internal:22")
	if err != nil {
		t.Fatalf("ParseEndpoint 失败: %v", err)
	}
	cliOpts, err := option.ParseOptionLayer("Port 2222", "User dba")
	if err != nil {
		t.Fatalf("ParseOptionLayer(cli) 失败: %v", err)
	}
	nodeOpts, err := option.ParseOptionLayer("BatchMode yes")
	if err != nil {
		t.Fatalf("ParseOptionLayer(node) 失败: %v", err)
	}
	profileOpts, err := option.ParseOptionLayer("ControlMaster auto", "ControlPath ~/.ssh/cm-%C", "ProxyJump bastion.example.com")
	if err != nil {
		t.Fatalf("ParseOptionLayer(profile) 失败: %v", err)
	}
	globalOpts, err := option.ParseOptionLayer("StrictHostKeyChecking yes", "UserKnownHostsFile ~/.ssh/xops_pinned")
	if err != nil {
		t.Fatalf("ParseOptionLayer(global) 失败: %v", err)
	}
	polManaged, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cliOpts, nodeOpts, profileOpts, globalOpts)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged) 失败: %v", err)
	}
	if !polManaged.IsValid() || polManaged.Endpoint().String() != "db01.internal:2222" || !polManaged.Control().IsEnabled() ||
		polManaged.StrictHostKeyChecking() != option.StrictHostKeyCheckingYes || !polManaged.BatchMode() ||
		classifyProxyRouteExt(t, polManaged.Proxy()) != "jump:bastion.example.com" {
		t.Fatalf("OriginManaged 外部求解结果异常: ep=%s ctrl=%v batch=%v", polManaged.Endpoint(), polManaged.Control().IsEnabled(), polManaged.BatchMode())
	}
	polAdHoc, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, cliOpts, nodeOpts, profileOpts, globalOpts)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginAdHoc) 失败: %v", err)
	}
	if polAdHoc.BatchMode() || !polAdHoc.Control().IsEnabled() || polAdHoc.StrictHostKeyChecking() != option.StrictHostKeyCheckingYes {
		t.Fatalf("OriginAdHoc 必须忽略 nodeOpts 并保留 profileOpts > globalOpts")
	}
}
