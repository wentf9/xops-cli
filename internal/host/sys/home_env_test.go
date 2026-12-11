package sys_test

import (
	"errors"
	"maps"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

type stubEnv struct {
	vars map[string]string
	id   ports.LocalIdentityInfo
}

func (s *stubEnv) LookupEnv(key string) (string, bool) {
	v, ok := s.vars[key]
	return v, ok
}
func (s *stubEnv) Environ() map[string]string                            { return maps.Clone(s.vars) }
func (s *stubEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) { return s.id, nil }

func TestHomeAwareEnv_OverrideAndFailClosed(t *testing.T) {
	nilEnv := sys.NewHomeAwareEnv(nil)
	if _, ok := nilEnv.LookupEnv("HOME"); ok {
		t.Fatal("nil base HomeAwareEnv must fail closed on LookupEnv")
	}
	if _, err := nilEnv.LookupLocalIdentity(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil base LookupLocalIdentity err = %v, want ErrInvalidArgument", err)
	}

	tmp := t.TempDir()
	defHome := filepath.Join(tmp, "default")
	ovrHome := filepath.Join(tmp, "override")
	baseID, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "host",
		LocalUser: "user",
		LocalUID:  "1000",
		HomeDir:   defHome,
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	env := sys.NewHomeAwareEnv(&stubEnv{
		vars: map[string]string{"HOME": ovrHome, "USERPROFILE": ovrHome},
		id:   baseID,
	})
	gotID, err := env.LookupLocalIdentity()
	if err != nil {
		t.Fatalf("LookupLocalIdentity: %v", err)
	}
	if gotID.HomeDir() != ovrHome {
		t.Fatalf("HomeDir = %q, want %q", gotID.HomeDir(), ovrHome)
	}

	sigs := sys.ShutdownSignals()
	if len(sigs) == 0 {
		t.Fatal("ShutdownSignals must not be empty")
	}
	termSigs := sys.TerminationSignals()
	if runtime.GOOS == "windows" && len(termSigs) != 0 {
		t.Fatalf("Windows TerminationSignals = %v, want empty", termSigs)
	}
	if runtime.GOOS != "windows" && len(termSigs) == 0 {
		t.Fatalf("Unix TerminationSignals should include SIGTERM")
	}
}
