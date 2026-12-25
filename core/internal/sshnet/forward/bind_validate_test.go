package forward

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestResolveEffectiveOptions_PeerPolicyAndFallback(t *testing.T) {
	mask0177, _ := option.NewStreamLocalBindMask(0o177)
	mask0077, _ := option.NewStreamLocalBindMask(0o077)
	mask0117, _ := option.NewStreamLocalBindMask(0o117)
	mask0000, _ := option.NewStreamLocalBindMask(0o000)
	mask0777, _ := option.NewStreamLocalBindMask(0o777)

	fwdDefault := NewForwarder(Config{})

	var zeroOpts ports.ForwardBindOptions
	if _, err := fwdDefault.resolveEffectiveOptions(zeroOpts); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 ForwardBindOptions 须返回 ErrInvalidArgument，实际 %v", err)
	}

	cases := []struct {
		name       string
		fwd        *Forwarder
		optsSpec   ports.ForwardBindOptionsSpec
		wantGW     option.GatewayPortsMode
		wantUnlink bool
		wantPerm   fs.FileMode
		wantPolicy osfs.SocketPeerPolicy
	}{
		{
			name:       "DefaultStrictOwnerOnly0600",
			fwd:        fwdDefault,
			optsSpec:   ports.ForwardBindOptionsSpec{},
			wantGW:     option.GatewayPortsNo,
			wantUnlink: false,
			wantPerm:   0o600,
			wantPolicy: osfs.SocketPeerOwnerOnly,
		},
		{
			name:       "Explicit0177KeepsOwnerOnly",
			fwd:        fwdDefault,
			optsSpec:   ports.ForwardBindOptionsSpec{StreamLocalBindMask: algebraic.Some(mask0177)},
			wantGW:     option.GatewayPortsNo,
			wantPerm:   0o600,
			wantPolicy: osfs.SocketPeerOwnerOnly,
		},
		{
			name:       "OwnerOnly0077KeepsOwnerOnly",
			fwd:        fwdDefault,
			optsSpec:   ports.ForwardBindOptionsSpec{StreamLocalBindMask: algebraic.Some(mask0077)},
			wantGW:     option.GatewayPortsNo,
			wantPerm:   0o700,
			wantPolicy: osfs.SocketPeerOwnerOnly,
		},
		{
			name: "Mask0117SwitchesToFilesystemPerm",
			fwd:  fwdDefault,
			optsSpec: ports.ForwardBindOptionsSpec{
				GatewayPorts:          option.GatewayPortsClientSpecified,
				StreamLocalBindUnlink: algebraic.Some(true),
				StreamLocalBindMask:   algebraic.Some(mask0117),
			},
			wantGW:     option.GatewayPortsClientSpecified,
			wantUnlink: true,
			wantPerm:   0o660,
			wantPolicy: osfs.SocketPeerFilesystemPerm,
		},
		{
			name:       "Mask0000SwitchesToFilesystemPerm",
			fwd:        fwdDefault,
			optsSpec:   ports.ForwardBindOptionsSpec{StreamLocalBindMask: algebraic.Some(mask0000)},
			wantGW:     option.GatewayPortsNo,
			wantPerm:   0o777,
			wantPolicy: osfs.SocketPeerFilesystemPerm,
		},
		{
			name: "ConfigFallbackWhenOptNone",
			fwd: NewForwarder(Config{
				StreamLocalBindUnlink: true,
				StreamLocalBindMask:   algebraic.Some(mask0117),
			}),
			optsSpec:   ports.ForwardBindOptionsSpec{},
			wantGW:     option.GatewayPortsNo,
			wantUnlink: true,
			wantPerm:   0o660,
			wantPolicy: osfs.SocketPeerFilesystemPerm,
		},
		{
			name: "OptsOverridesConfigFallback",
			fwd: NewForwarder(Config{
				StreamLocalBindUnlink: true,
				StreamLocalBindMask:   algebraic.Some(mask0117),
			}),
			optsSpec: ports.ForwardBindOptionsSpec{
				GatewayPorts:          option.GatewayPortsYes,
				StreamLocalBindUnlink: algebraic.Some(false),
				StreamLocalBindMask:   algebraic.Some(mask0177),
			},
			wantGW:     option.GatewayPortsYes,
			wantUnlink: false,
			wantPerm:   0o600,
			wantPolicy: osfs.SocketPeerOwnerOnly,
		},
		{
			name: "AllowGatewayPortsTrueFallbackWhenOptUnset",
			fwd: NewForwarder(Config{
				AllowGatewayPorts: true,
			}),
			optsSpec:   ports.ForwardBindOptionsSpec{},
			wantGW:     option.GatewayPortsYes,
			wantUnlink: false,
			wantPerm:   0o600,
			wantPolicy: osfs.SocketPeerOwnerOnly,
		},
		{
			name: "ExplicitGatewayPortsNoOverridesAllowGatewayPortsTrue",
			fwd: NewForwarder(Config{
				AllowGatewayPorts: true,
			}),
			optsSpec: ports.ForwardBindOptionsSpec{
				GatewayPorts: option.GatewayPortsNo,
			},
			wantGW:     option.GatewayPortsNo,
			wantUnlink: false,
			wantPerm:   0o600,
			wantPolicy: osfs.SocketPeerOwnerOnly,
		},
		{
			name: "ConfigGatewayPortsClientSpecifiedFallbackWhenOptUnset",
			fwd: NewForwarder(Config{
				GatewayPorts: option.GatewayPortsClientSpecified,
			}),
			optsSpec:   ports.ForwardBindOptionsSpec{},
			wantGW:     option.GatewayPortsClientSpecified,
			wantUnlink: false,
			wantPerm:   0o600,
			wantPolicy: osfs.SocketPeerOwnerOnly,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := ports.NewForwardBindOptions(tc.optsSpec)
			if err != nil {
				t.Fatalf("NewForwardBindOptions: %v", err)
			}
			eff, err := tc.fwd.resolveEffectiveOptions(opts)
			if err != nil {
				t.Fatalf("resolveEffectiveOptions: %v", err)
			}
			if eff.gatewayPorts != tc.wantGW || eff.streamLocalBindUnlink != tc.wantUnlink ||
				eff.streamLocalFilePerm != tc.wantPerm || eff.streamLocalPeerPolicy != tc.wantPolicy {
				t.Fatalf("结果不匹配: got=%+v want=(gw=%v unlink=%v perm=%04o policy=%v)",
					eff, tc.wantGW, tc.wantUnlink, tc.wantPerm, tc.wantPolicy)
			}
		})
	}

	fwd0777 := NewForwarder(Config{StreamLocalBindMask: algebraic.Some(mask0777)})
	if _, err := fwd0777.resolveEffectiveOptions(ports.DefaultForwardBindOptions()); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Config 0777 掩码须返回 ErrInvalidArgument，实际 %v", err)
	}
}

func TestResolveEffectiveOptions_AddressFamily(t *testing.T) {
	fwdBadAF := NewForwarder(Config{AddressFamily: option.AddressFamily(99)})
	if _, err := fwdBadAF.resolveEffectiveOptions(ports.DefaultForwardBindOptions()); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Config 非法 AddressFamily 须返回 ErrInvalidArgument，实际 %v", err)
	}
	fwdInet := NewForwarder(Config{AddressFamily: option.AddressFamilyInet})
	effDef, err := fwdInet.resolveEffectiveOptions(ports.DefaultForwardBindOptions())
	if err != nil || effDef.addressFamily != option.AddressFamilyInet {
		t.Fatalf("继承 Config.AddressFamily 失败: eff=%+v err=%v", effDef, err)
	}
	optsInet6, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: option.AddressFamilyInet6})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(inet6): %v", err)
	}
	effOvr, err := fwdInet.resolveEffectiveOptions(optsInet6)
	if err != nil || effOvr.addressFamily != option.AddressFamilyInet6 {
		t.Fatalf("单次 ForwardBindOptions 覆写 AddressFamily 失败: eff=%+v err=%v", effOvr, err)
	}
}

func TestValidateRemoteTCPBind_NormalizesWildcard(t *testing.T) {
	got, err := validateRemoteTCPBind("*:9090")
	if err != nil || got != ":9090" {
		t.Fatalf("validateRemoteTCPBind(*:9090) = (%q, %v), want (\":9090\", nil)", got, err)
	}
}

func TestValidateLocalTCPBind_RejectsUnicodeLocalhostFold(t *testing.T) {
	if _, _, err := validateLocalTCPBindWithMode("localho\u017ft:8080", option.GatewayPortsNo); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("GatewayPortsNo(localho\\u017ft:8080) = %v, want ErrPermissionDenied", err)
	}
	_, reqLoopASCII, err := validateLocalTCPBindWithMode("LOCALHOST:8080", option.GatewayPortsClientSpecified)
	if err != nil || !reqLoopASCII {
		t.Fatalf("GatewayPortsClientSpecified(LOCALHOST:8080) = (reqLoop=%v, err=%v), want (true, nil)", reqLoopASCII, err)
	}
	_, reqLoopUnicode, err := validateLocalTCPBindWithMode("localho\u017ft:8080", option.GatewayPortsClientSpecified)
	if err != nil || reqLoopUnicode {
		t.Fatalf("GatewayPortsClientSpecified(localho\\u017ft:8080) must not match ASCII localhost: reqLoop=%v err=%v", reqLoopUnicode, err)
	}
}
