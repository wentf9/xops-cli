//go:build unix

package x11

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
)

func TestUntrustedRealTempScriptProcessAndUnixSocketDial(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	tmp := t.TempDir()
	stateDir, err := pathalg.ParseLocalDir(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	// Use a short /tmp dir for the AF_UNIX listener to stay well under macOS/BSD 104-byte sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "x11-*")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "org.xquartz:0")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix, %q): %v", sockPath, err)
	}
	defer func() { _ = ln.Close() }()
	acceptN, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := acceptN.Go(func(context.Context) error {
		c, aErr := ln.Accept()
		if aErr != nil {
			return nil
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("unix-x11-ok"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Pre-bake a binary .Xauthority payload that our fake xauth shell script copies into -f <tmpPath>.
	wantCookie := bytes.Repeat([]byte{0x5a}, 16)
	xauthPayload := encodeTestXAuthEntry(xauthFamilyLocal, []byte("real-unix-host"), []byte("0"), []byte(x11AuthProtoMIT), wantCookie)
	payloadFile := filepath.Join(tmp, "payload.bin")
	if err := os.WriteFile(payloadFile, xauthPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	argsLogFile := filepath.Join(tmp, "args.log")

	fakeXAuth := filepath.Join(tmp, "fake-xauth.sh")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
printf '%%s\n' "$@" > %q
tmpfile=""
if [ "$1" = "-f" ]; then
  tmpfile="$2"
fi
cp %q "$tmpfile"
printf 'lock' > "${tmpfile}-c"
printf 'lock' > "${tmpfile}-l"
printf 'lock' > "${tmpfile}-n"
`, argsLogFile, payloadFile)
	if err := os.WriteFile(fakeXAuth, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	xauthLoc, err := option.ParseXAuthLocation(fakeXAuth)
	if err != nil {
		t.Fatal(err)
	}

	fwd, err := NewSystemX11Forward(Spec{
		Env:      stubEnv{host: "real-unix-host", homeDir: tmp},
		Process:  sys.NewSystemProcess(),
		ReadFS:   osfs.NewOperatorReadFS(),
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: algebraic.Some(stateDir),
		Entropy:  sys.NewCryptoEntropy(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pass screen .2 so DISPLAY is <sockPath>.2 while actual socket dialed is <sockPath>.
	req := mustNewX11Spec(t, ports.X11ForwardSpecInput{
		Trusted:       false,
		Strict:        true,
		Timeout:       algebraic.FromStdDuration(10 * time.Minute),
		Display:       algebraic.Some(sockPath + ".2"),
		XAuthLocation: algebraic.Some(xauthLoc),
	})
	binding, err := fwd.PrepareX11(ctx, req)
	if err != nil {
		t.Fatalf("PrepareX11(real script): %v", err)
	}
	defer func() { _ = binding.Close() }()

	if binding.ScreenNumber() != 2 || !binding.HasRealAuth() || binding.AuthProtocol() != x11AuthProtoMIT {
		t.Fatalf("unexpected binding: scr=%d has=%v proto=%q", binding.ScreenNumber(), binding.HasRealAuth(), binding.AuthProtocol())
	}
	if err := binding.WithRealAuthData(func(box *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(wantCookie), func(wantBox *secret.SecretBox) error {
			if !box.Equal(wantBox) {
				return errors.New("cookie mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}

	assertX11RunDirClean0700(t, tmp, argsLogFile, sockPath)

	// Verify DialDisplay dials the stripped Unix socket path.
	conn, err := binding.DialDisplay(ctx)
	if err != nil {
		t.Fatalf("DialDisplay(unix path): %v", err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	_ = acceptN.Close()
	if err != nil || string(got) != "unix-x11-ok" {
		t.Fatalf("unix socket read = (%q, %v), want unix-x11-ok", string(got), err)
	}

	assertTrustedRealScriptXAuthList(t, ctx, fwd, tmp, sockPath)
}

func assertX11RunDirClean0700(t *testing.T, tmp, argsLogFile, sockPath string) {
	t.Helper()
	rawArgs, err := os.ReadFile(argsLogFile)
	if err != nil {
		t.Fatalf("ReadFile(argsLogFile): %v", err)
	}
	wantSuffix := fmt.Sprintf("generate\n%s.2\nMIT-MAGIC-COOKIE-1\nuntrusted\ntimeout\n660\n", sockPath)
	if !bytes.HasSuffix(rawArgs, []byte(wantSuffix)) {
		t.Fatalf("recorded xauth args = %q, want suffix %q", string(rawArgs), wantSuffix)
	}

	x11Dir := filepath.Join(tmp, "state", "run", "x11")
	fi, err := os.Stat(x11Dir)
	if err != nil {
		t.Fatalf("stat x11 run dir: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("x11 run dir perm = %o, want 0700", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(x11Dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", x11Dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected all temp xauth files cleaned up, remaining: %d", len(entries))
	}
}

func assertTrustedRealScriptXAuthList(t *testing.T, ctx context.Context, fwd *SystemX11Forward, tmp, sockPath string) {
	t.Helper()
	listScript := filepath.Join(tmp, "fake-xauth-list.sh")
	listCookie := bytes.Repeat([]byte{0x3c}, 16)
	if err := os.WriteFile(listScript, []byte(fmt.Sprintf("#!/bin/sh\necho 'host/unix:0  MIT-MAGIC-COOKIE-1  %s'\n", hex.EncodeToString(listCookie))), 0o700); err != nil {
		t.Fatal(err)
	}
	listLoc, err := option.ParseXAuthLocation(listScript)
	if err != nil {
		t.Fatal(err)
	}
	trustedReq := mustNewX11Spec(t, ports.X11ForwardSpecInput{
		Trusted:       true,
		Display:       algebraic.Some(sockPath),
		XAuthLocation: algebraic.Some(listLoc),
	})
	tb, err := fwd.PrepareX11(ctx, trustedReq)
	if err != nil {
		t.Fatalf("PrepareX11(trusted real script): %v", err)
	}
	defer func() { _ = tb.Close() }()
	if !tb.HasRealAuth() {
		t.Fatal("expected trusted binding to obtain cookie via fake xauth list script")
	}
	if err := tb.WithRealAuthData(func(box *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(listCookie), func(wantBox *secret.SecretBox) error {
			if !box.Equal(wantBox) {
				return errors.New("trusted list cookie mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}
