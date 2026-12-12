package x11

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
)

func defaultXAuthCandidates() [4]string {
	return [4]string{
		"xauth",
		"/usr/bin/xauth",
		"/usr/local/bin/xauth",
		"/opt/X11/bin/xauth",
	}
}

func resolveXAuthBinary(
	customOpt algebraic.Option[option.XAuthLocationSpec],
	env ports.EnvPort,
	lookPath func(string) (string, error),
) (string, error) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if custom, hasCustom := customOpt.Get(); hasCustom {
		if !custom.IsValid() {
			return "", ports.ErrInvalidArgument
		}
		candidate, err := expandXAuthLocation(custom.String(), env)
		if err != nil {
			return "", err
		}
		resolved, err := lookPath(candidate)
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return "", domi18n.WrapSentinel(ports.ErrNotFound, err)
			}
			return "", err
		}
		if strings.TrimSpace(resolved) == "" {
			return "", ports.ErrNotFound
		}
		return resolved, nil
	}
	for _, cand := range defaultXAuthCandidates() {
		resolved, err := lookPath(cand)
		if err == nil && strings.TrimSpace(resolved) != "" {
			return resolved, nil
		}
	}
	return "", ports.ErrNotFound
}

func expandXAuthLocation(raw string, env ports.EnvPort) (string, error) {
	if !strings.HasPrefix(raw, "~/") && !strings.HasPrefix(raw, `~\`) {
		return raw, nil
	}
	if env == nil {
		return "", ports.ErrNotFound
	}
	id, err := env.LookupLocalIdentity()
	if err != nil || !id.IsValid() || strings.TrimSpace(id.HomeDir()) == "" {
		return "", ports.ErrNotFound
	}
	return filepath.FromSlash(strings.TrimRight(id.HomeDir(), `/\`) + "/" + strings.ReplaceAll(raw[2:], `\`, "/")), nil
}

func (f *SystemX11Forward) generateUntrustedCookie(
	ctx context.Context,
	spec ports.X11ForwardSpec,
	disp Display,
	localHost string,
) (*secret.EphemeralBox, error) {
	stateDir, hasStateDir := f.stateDir.Get()
	if f.scopedFS == nil || !hasStateDir || !stateDir.IsValid() {
		return nil, untrustedFailedErr(nil)
	}
	xauthBin, err := resolveXAuthBinary(spec.XAuthLocation(), f.env, f.lookPath)
	if err != nil {
		return nil, untrustedFailedErr(err)
	}
	x11Dir, err := ensureX11RunDir(f.scopedFS, stateDir)
	if err != nil {
		return nil, untrustedFailedErr(err)
	}
	tmpDest, cleanupDests, err := createExclusiveTempXAuthFile(f.scopedFS, x11Dir, f.entropy)
	if err != nil {
		return nil, untrustedFailedErr(err)
	}
	defer cleanupXAuthTempFiles(f.scopedFS, x11Dir, cleanupDests)

	tmpNativePath := filepath.FromSlash(pathwire.JoinLocalDirDestString(x11Dir, tmpDest))
	timeoutSec := computeUntrustedXAuthTimeoutSeconds(spec.Timeout())
	procSpec, err := f.buildXAuthGenerateSpec(xauthBin, tmpNativePath, disp.Raw(), timeoutSec, spec.XAuthority())
	if err != nil {
		return nil, untrustedFailedErr(err)
	}
	runCtx, cancel := context.WithTimeout(ctx, xauthExecTimeout)
	defer cancel()
	res, err := f.process.Run(runCtx, procSpec, nil)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, untrustedFailedErr(err)
	}
	if !res.IsValid() || !res.Succeeded() {
		return nil, untrustedFailedErr(nil)
	}
	rawAuth, err := readGeneratedTempXAuth(f.scopedFS, x11Dir, tmpDest)
	defer clear(rawAuth)
	if err != nil {
		return nil, untrustedFailedErr(err)
	}
	sealed, found, err := sealMatchedXAuthorityBytes(rawAuth, disp, localHost, f.entropy, true)
	if err != nil || !found || sealed == nil {
		return nil, untrustedFailedErr(err)
	}
	return sealed, nil
}

// computeUntrustedXAuthTimeoutSeconds returns the explicit integer seconds argument
// for `xauth generate ... untrusted timeout <sec>`.
// CRITICAL: when timeout == 0 (disabled), returns 0 so caller explicitly passes
// "timeout", "0" (omitting timeout causes xauth to default to 60s).
// For positive timeouts, adds 60s slack capped at option.MaxForwardX11Timeout.
func computeUntrustedXAuthTimeoutSeconds(timeout algebraic.Duration) int64 {
	if timeout.IsZero() {
		return 0
	}
	effective := min(timeout.Std()+xauthTimeoutSlack, option.MaxForwardX11Timeout)
	return int64(effective / time.Second)
}

func ensureX11RunDir(scopedFS ports.ScopedRootFS, stateDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	runDir, err := stateDir.JoinComponent("run")
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	x11Dir, err := runDir.JoinComponent("x11")
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	if err := scopedFS.EnsureRoot(x11Dir, 0o700); err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	return x11Dir, nil
}

func createExclusiveTempXAuthFile(
	scopedFS ports.ScopedRootFS,
	x11Dir pathalg.LocalDir,
	entropy ports.Entropy,
) (pathalg.LocalRootedDest, [4]pathalg.LocalRootedDest, error) {
	var (
		randBuf [16]byte
		cleanup [4]pathalg.LocalRootedDest
	)
	if _, err := io.ReadFull(entropy, randBuf[:]); err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), cleanup, err
	}
	baseName := "xauth-" + hex.EncodeToString(randBuf[:])
	tmpDest, err := pathalg.ParseLocalRootedDest(baseName)
	if err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), cleanup, err
	}
	cleanup[0] = tmpDest
	for i, suffix := range [3]string{"-c", "-l", "-n"} {
		d, pErr := pathalg.ParseLocalRootedDest(baseName + suffix)
		if pErr != nil {
			return algebraic.Zero[pathalg.LocalRootedDest](), cleanup, pErr
		}
		cleanup[i+1] = d
	}
	err = scopedFS.WithRoot(x11Dir, func(root ports.RootHandle) error {
		return root.CreateExclusive(tmpDest, 0o600, func(io.Writer) error { return nil })
	})
	if err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), cleanup, err
	}
	return tmpDest, cleanup, nil
}

func cleanupXAuthTempFiles(scopedFS ports.ScopedRootFS, x11Dir pathalg.LocalDir, dests [4]pathalg.LocalRootedDest) {
	_ = scopedFS.WithRoot(x11Dir, func(root ports.RootHandle) error {
		for _, dest := range dests {
			if dest.IsValid() {
				_ = root.Remove(dest)
			}
		}
		return nil
	})
}

func readGeneratedTempXAuth(scopedFS ports.ScopedRootFS, x11Dir pathalg.LocalDir, tmpDest pathalg.LocalRootedDest) ([]byte, error) {
	limits, err := ports.NewReadLimits(maxXAuthorityBytes)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = scopedFS.WithRoot(x11Dir, func(root ports.RootHandle) error {
		var rErr error
		raw, rErr = root.ReadAllBounded(tmpDest, limits)
		return rErr
	})
	if err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

func (f *SystemX11Forward) buildXAuthGenerateSpec(
	xauthBin, tmpNativePath, rawDisplay string,
	timeoutSec int64,
	xauthorityOpt algebraic.Option[pathalg.LocalSourcePath],
) (ports.ProcessSpec, error) {
	procEnv := map[string]string{
		envDisplay: rawDisplay,
	}
	if xa, hasXA := xauthorityOpt.Get(); hasXA && xa.IsValid() {
		procEnv[envXAuthority] = filepath.FromSlash(xa.String())
	} else if envXA, ok := f.env.LookupEnv(envXAuthority); ok && strings.TrimSpace(envXA) != "" {
		procEnv[envXAuthority] = strings.TrimSpace(envXA)
	}
	return ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: xauthBin,
		Args: []string{
			"-f", tmpNativePath,
			"generate", rawDisplay, x11AuthProtoMIT, "untrusted",
			"timeout", strconv.FormatInt(timeoutSec, 10),
		},
		Env:            procEnv,
		Timeout:        algebraic.Some(algebraic.FromStdDuration(xauthExecTimeout)),
		MaxOutputBytes: algebraic.Some(uint64(xauthMaxOutputBytes)),
	})
}

func (f *SystemX11Forward) listTrustedCookieViaXAuth(
	ctx context.Context,
	spec ports.X11ForwardSpec,
	disp Display,
	xauthPath algebraic.Option[pathalg.LocalSourcePath],
) (*secret.EphemeralBox, bool, error) {
	xauthBin, err := resolveXAuthBinary(spec.XAuthLocation(), f.env, f.lookPath)
	if err != nil {
		return nil, false, nil
	}
	args := make([]string, 0, 4)
	procEnv := map[string]string{
		envDisplay: disp.Raw(),
	}
	if xa, hasXA := xauthPath.Get(); hasXA && xa.IsValid() {
		nativeXA := filepath.FromSlash(xa.String())
		args = append(args, "-f", nativeXA)
		procEnv[envXAuthority] = nativeXA
	}
	args = append(args, "list", disp.Raw())
	procSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        xauthBin,
		Args:           args,
		Env:            procEnv,
		Timeout:        algebraic.Some(algebraic.FromStdDuration(xauthExecTimeout)),
		MaxOutputBytes: algebraic.Some(uint64(xauthMaxOutputBytes)),
	})
	if err != nil {
		return nil, false, nil
	}
	runCtx, cancel := context.WithTimeout(ctx, xauthExecTimeout)
	defer cancel()
	res, err := f.process.Run(runCtx, procSpec, nil)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, false, ctxErr
		}
		return nil, false, nil
	}
	if !res.IsValid() || !res.Succeeded() {
		return nil, false, nil
	}
	stdout := res.Stdout()
	defer clear(stdout)
	cookie, err := parseXAuthListOutput(stdout)
	defer clear(cookie)
	if err != nil || len(cookie) == 0 {
		return nil, false, nil
	}
	sealed, err := sealCookie(f.entropy, cookie)
	if err != nil {
		return nil, false, err
	}
	return sealed, true, nil
}

func parseXAuthListOutput(stdout []byte) ([]byte, error) {
	protoBytes := []byte(x11AuthProtoMIT)
	for line := range bytes.SplitSeq(stdout, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) < 3 || !bytes.Equal(fields[1], protoBytes) {
			continue
		}
		rawHex := fields[2]
		if len(rawHex) == 0 || len(rawHex)%2 != 0 {
			continue
		}
		decoded := make([]byte, hex.DecodedLen(len(rawHex)))
		n, err := hex.Decode(decoded, rawHex)
		if err != nil || n == 0 {
			clear(decoded)
			continue
		}
		return decoded[:n], nil
	}
	return nil, ports.ErrNotFound
}

func untrustedFailedErr(cause error) error {
	if cause == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyUCSessForwardX11UntrustedFailed)
	}
	return domi18n.WrapS(ports.ErrUnsupported, cause, domi18n.KeyUCSessForwardX11UntrustedFailed)
}
