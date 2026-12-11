//go:build linux

package sys_test

import (
	"io"
	"maps"
	"os"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"go.uber.org/goleak"
)

type linuxColorEnvPort struct {
	vars map[string]string
}

func (e linuxColorEnvPort) LookupEnv(key string) (string, bool) {
	v, ok := e.vars[key]
	return v, ok
}

func (e linuxColorEnvPort) Environ() map[string]string {
	return maps.Clone(e.vars)
}

func (e linuxColorEnvPort) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	var zero ports.LocalIdentityInfo
	return zero, ports.ErrInvalidArgument
}

func TestLinuxRealPTY_ProbeStreamColorCapsUnwrap(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, slave := openLinuxPTYPair(t)

	wantTTY := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if got := sys.ProbeStreamColorCaps(slave); got != wantTTY {
		t.Fatalf("ProbeStreamColorCaps(slave) = %+v, want %+v", got, wantTTY)
	}
	for _, hops := range []int{1, 8} {
		if got := sys.ProbeStreamColorCaps(wrapStreamHops(slave, hops)); got != wantTTY {
			t.Fatalf("%d 跳包装真实 PTY ProbeStreamColorCaps = %+v, want %+v", hops, got, wantTTY)
		}
	}
	if got := sys.ProbeStreamColorCaps(wrapStreamHops(slave, 9)); got != (termstyle.StreamCaps{}) {
		t.Fatalf("9 跳超深包装真实 PTY ProbeStreamColorCaps = %+v, want zero", got)
	}
}

func TestLinuxRealPTY_PrepareConsoleColorIndependentStreams(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, slave := openLinuxPTYPair(t)

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()

	env := linuxColorEnvPort{vars: map[string]string{
		"TERM":      "xterm-256color",
		"COLORTERM": "truecolor",
	}}
	wantTTY := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}

	assertPreparedColorCase(t, env, wrapStreamHops(slave, 8), wPipe, wantTTY, termstyle.StreamCaps{}, termstyle.ProfileTrueColor, termstyle.ProfileNone)
	assertPreparedColorCase(t, env, wPipe, wrapStreamHops(slave, 1), termstyle.StreamCaps{}, wantTTY, termstyle.ProfileNone, termstyle.ProfileTrueColor)
}

func assertPreparedColorCase(
	t *testing.T,
	env ports.EnvPort,
	stdout, stderr io.Writer,
	wantOut, wantErr termstyle.StreamCaps,
	wantOutProfile, wantErrProfile termstyle.Profile,
) {
	t.Helper()
	caps, restore := sys.PrepareConsoleColor(env, stdout, stderr)
	if restore == nil {
		t.Fatal("restore 不得为 nil")
	}
	defer restore()
	if caps.Stdout != wantOut || caps.Stderr != wantErr {
		t.Fatalf("HostCaps = (stdout:%+v stderr:%+v), want (stdout:%+v stderr:%+v)", caps.Stdout, caps.Stderr, wantOut, wantErr)
	}
	pol := termstyle.Policy{Host: caps}
	if pol.ResolveStdout() != wantOutProfile || pol.ResolveStderr() != wantErrProfile {
		t.Fatalf("Policy 独立裁决 = (stdout:%v stderr:%v), want (stdout:%v stderr:%v)", pol.ResolveStdout(), pol.ResolveStderr(), wantOutProfile, wantErrProfile)
	}
	restore()
	restore()
}
