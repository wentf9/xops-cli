package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestSlice4_RealEngine_IdentityQuickAddAndEnrollPasswordE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	srv := startMCPUnlockLoopbackSSH(t, "verops", "ver-pass-ok")
	defer srv.Close()
	sshDir, err := homeDir.JoinComponent(".ssh")
	if err != nil {
		t.Fatalf("JoinComponent(.ssh): %v", err)
	}
	khPath := writeOwnerOnlySecretFile(t, sshDir, "known_hosts", []byte(srv.knownHostsLine(t)))
	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_s4", "off_s4", "s4.key", map[string]string{
		"shared_pw": "init-shared-secret",
		"excl_pw":   "init-excl-secret",
		"id_old_pw": "init-id-old-secret",
	})
	writeConfigYAML(t, xopsHome, buildSlice4ConfigYAML(kfPath, khPath))

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertSlice4IdentityAndQuickAddE2E(t, ctx, cat, xopsHome, srv.portString(t))
	assertSlice4EnrollAndAliasUpdateE2E(t, ctx, cat, xopsHome)
	assertZeroRemainingLocks(t, xopsHome)
}

func buildSlice4ConfigYAML(kfPath, khPath string) string {
	return fmt.Sprintf(`version: 2
revision: 1
options:
  strict_host_key_checking: "yes"
  user_known_hosts_files:
    state: set
    items:
      - %q
vault:
  default_store: off_s4
  stores:
    off_s4:
      kind: offline_aead
      path: vault_s4
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
inventory:
  known_stores: [off_s4]
  hosts:
    h-a:
      address: 10.80.0.1
      port: 22
    h-b:
      address: 10.80.0.2
      port: 22
    h-excl:
      address: 10.80.0.3
      port: 22
    h-upd:
      address: 10.80.0.4
      port: 22
  identities:
    id-agent:
      user: ops
      auth:
        kind: agent
      description: orig agent
      tags: [prod]
    id-shared:
      user: sharedops
      auth:
        kind: password
        password_ref:
          store: off_s4
          item: shared_pw
    id-excl:
      user: exclops
      auth:
        kind: password
        password_ref:
          store: off_s4
          item: excl_pw
      description: excl desc
      tags: [db]
    id-upd:
      user: updops
      auth:
        kind: password
        password_ref:
          store: off_s4
          item: id_old_pw
  nodes:
    n-agent:
      host: h-a
      identity: id-agent
    n-sh1:
      host: h-a
      identity: id-shared
    n-sh2:
      host: h-b
      identity: id-shared
    n-excl:
      host: h-excl
      identity: id-excl
      aliases: [excl-alias]
    n-upd:
      host: h-upd
      identity: id-upd
      aliases: [upd-alias]
    n-caller:
      host: h-a
      identity: id-agent
      proxy:
        kind: jump
        hops: [upd-alias]
`, filepath.ToSlash(khPath), filepath.ToSlash(kfPath))
}

func runSlice4Hosts(
	t *testing.T,
	ctx context.Context,
	cat *i18n.Catalog,
	pwInput string,
	tty bool,
	interactive bool,
	args ...string,
) (string, string, int) {
	t.Helper()
	eng, cleanup := wireSlice4Engine(t, ctx, pwInput, interactive)
	defer cleanup()
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		Hooks: clikit.SubEntryHooks{StdinIsTTY: func() bool { return tty }},
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := clikit.NewEngineHandle(eng)
			h.Close = func(context.Context) error { return nil }
			return h, nil
		},
	}
	code := cmdasset.RunHosts(ctx, rt, args)
	return outBuf.String(), errBuf.String(), code
}

func runSlice4Vault(
	t *testing.T,
	ctx context.Context,
	cat *i18n.Catalog,
	pwInput string,
	interactive bool,
	args ...string,
) (string, string, int) {
	t.Helper()
	eng, cleanup := wireSlice4Engine(t, ctx, pwInput, interactive)
	defer cleanup()
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := clikit.NewEngineHandle(eng)
			h.Close = func(context.Context) error { return nil }
			return h, nil
		},
	}
	code := cmdasset.RunVault(ctx, rt, args)
	return outBuf.String(), errBuf.String(), code
}

func wireSlice4Engine(t *testing.T, ctx context.Context, input string, interactive bool) (*engine.Engine, func()) {
	t.Helper()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime: %v", err)
	}
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In: strings.NewReader(input), Out: io.Discard, Interactive: interactive,
	})
	if err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("NewStreamInteraction: %v", err)
	}
	cfg := rt.engineCfg
	cfg.Runtime.Interaction = ui
	if err := rt.engine.Close(ctx); err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("close initial engine: %v", err)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		_ = rt.Close(ctx)
		t.Fatalf("engine.New: %v", err)
	}
	rt.engine = eng
	return eng, func() {
		_ = eng.Close(ctx)
		_ = rt.Close(ctx)
	}
}

func assertSlice4IdentityAndQuickAddE2E(t *testing.T, ctx context.Context, cat *i18n.Catalog, _ pathalg.LocalDir, sshPort string) {
	t.Helper()
	// 1. Missing identity update with --user fails with ErrNotFound and zero writes.
	if out, errStr, code := runSlice4Hosts(
		t, ctx, cat, "pw-never\n", true, true,
		"identity", "update", "ghost-id", "--user", "ops", "--auth-kind", "password", "--enroll", "--json",
	); code != clikit.ExitGeneral || !strings.Contains(out, "not_found") {
		t.Fatalf("missing identity update with --user must return not_found: code=%d out=%q err=%q", code, out, errStr)
	}

	// 2. Non-interactive explicit --enroll/--store fails closed with interaction_unavailable.
	if out, errStr, code := runSlice4Hosts(
		t, ctx, cat, "", false, false,
		"identity", "add", "id-ni", "--user", "ops", "--auth-kind", "password", "--enroll", "--json",
	); code != clikit.ExitGeneral || !strings.Contains(out, "interaction_unavailable") {
		t.Fatalf("non-interactive --enroll must fail closed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 3. hosts identity add --enroll and --json fallback.
	if out, errStr, code := runSlice4Hosts(
		t, ctx, cat, "pw-ident-1\n", true, true,
		"identity", "add", "id-tty", "--user", "deploy", "--auth-kind", "password", "--enroll", "--json",
	); code != clikit.ExitOK || errStr != "" {
		t.Fatalf("hosts identity add --enroll failed: code=%d out=%q err=%q", code, out, errStr)
	}
	if out, errStr, code := runSlice4Hosts(
		t, ctx, cat, "", true, true,
		"identity", "add", "id-json-prompt", "--user", "deploy", "--auth-kind", "password", "--json",
	); code != clikit.ExitOK || errStr != "" {
		t.Fatalf("hosts identity add --json fallback failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 4. hosts add --auth-kind password on TTY creates Host + Identity + Node atomically.
	if out, errStr, code := runSlice4Hosts(
		t, ctx, cat, "pw-quick-1\n", true, true,
		"add", "web-qa", "webops@10.80.0.10:2222", "--auth-kind", "password",
	); code != clikit.ExitOK || !strings.Contains(out, "off_s4/") {
		t.Fatalf("hosts add TTY failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 5. hosts add --auth-kind password --verify against real loopback SSH (success & compensation).
	verOut, verErr, verCode := runSlice4Hosts(
		t, ctx, cat, "ver-pass-ok\n", true, true,
		"add", "ver-ok", "verops@127.0.0.1:"+sshPort, "--auth-kind", "password", "--enroll", "--verify", "--json",
	)
	if verCode != clikit.ExitOK || verErr != "" {
		t.Fatalf("hosts add --verify success failed: code=%d out=%q err=%q", verCode, verOut, verErr)
	}
	var verJSON struct {
		OK       bool   `json:"ok"`
		Verified bool   `json:"verified"`
		FP       string `json:"host_key_fingerprint"`
		NewRef   string `json:"new_ref"`
	}
	if err := jsonv2.Unmarshal([]byte(verOut), &verJSON); err != nil || !verJSON.OK || !verJSON.Verified || verJSON.FP == "" || verJSON.NewRef == "" {
		t.Fatalf("verify enroll JSON mismatch: err=%v out=%q", err, verOut)
	}
	assertSecretPresence(t, ctx, verJSON.NewRef, true)

	badOut, _, badCode := runSlice4Hosts(
		t, ctx, cat, "wrong-pass\n", true, true,
		"add", "ver-bad", "verops@127.0.0.1:"+sshPort, "--auth-kind", "password", "--enroll", "--verify", "--json",
	)
	if badCode != clikit.ExitGeneral {
		t.Fatalf("hosts add --verify wrong pass must fail: code=%d out=%q", badCode, badOut)
	}
	var badJSON struct {
		Compensated bool   `json:"compensated"`
		NewRef      string `json:"new_ref"`
	}
	if err := jsonv2.Unmarshal([]byte(badOut), &badJSON); err != nil || !badJSON.Compensated || badJSON.NewRef == "" {
		t.Fatalf("verify failure must compensate new vault secret: err=%v out=%q", err, badOut)
	}
	assertSecretPresence(t, ctx, badJSON.NewRef, false)
}

func assertSlice4EnrollAndAliasUpdateE2E(t *testing.T, ctx context.Context, cat *i18n.Catalog, xopsHome pathalg.LocalDir) {
	t.Helper()
	// 1. creds enroll-password upgrades secretless id-agent in place without --replace.
	if out, errStr, code := runSlice4Vault(t, ctx, cat, "pw-upgraded-1\n", true, "enroll-password", "--id", "id-agent", "--json"); code != clikit.ExitOK {
		t.Fatalf("in-place id-agent upgrade failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 2. creds enroll-password --id on secret-bearing id-excl: reject without --replace, recycle old secret with --replace.
	if out, _, code := runSlice4Vault(t, ctx, cat, "pw-dup\n", true, "enroll-password", "--id", "id-excl", "--json"); code != clikit.ExitGeneral || !strings.Contains(out, "already_exists") {
		t.Fatalf("secret-bearing --id without --replace must fail: code=%d out=%q", code, out)
	}
	if out, errStr, code := runSlice4Vault(t, ctx, cat, "pw-excl-v2\n", true, "enroll-password", "--node", "excl-alias", "--replace", "--json"); code != clikit.ExitOK {
		t.Fatalf("exclusive --node alias --replace failed: code=%d out=%q err=%q", code, out, errStr)
	}
	assertSecretPresence(t, ctx, "off_s4/excl_pw", false)

	// 3. creds enroll-password --node n-sh1 forks id-n-sh1 reusing sharedops and keeps shared secret alive.
	if out, errStr, code := runSlice4Vault(t, ctx, cat, "pw-forked-1\n", true, "enroll-password", "--node", "n-sh1", "--json"); code != clikit.ExitOK {
		t.Fatalf("shared --node fork failed: code=%d out=%q err=%q", code, out, errStr)
	}
	assertSecretPresence(t, ctx, "off_s4/shared_pw", true)

	// 4. hosts node update by alias: referenced alias removal fails without --cascade-refs.
	if out, _, code := runSlice4Hosts(
		t, ctx, cat, "pw-alias-fail\n", true, true,
		"node", "update", "upd-alias", "--address", "10.80.0.44:22", "--user", "updops", "--auth-kind", "password", "--enroll", "--alias", "", "--json",
	); code != clikit.ExitGeneral || !strings.Contains(out, "still_referenced") {
		t.Fatalf("clearing referenced alias without --cascade-refs must fail: code=%d out=%q", code, out)
	}

	// 5. hosts node update by alias binds canonical ID, recycles old secret, and switches host pruning orphan h-upd.
	updOut, updErr, updCode := runSlice4Hosts(
		t, ctx, cat, "pw-upd-v2\n", true, true,
		"node", "update", "upd-alias", "--host", "h-upd-new", "--address", "10.80.0.45:22", "--user", "updops", "--auth-kind", "password", "--enroll", "--json",
	)
	if updCode != clikit.ExitOK || updErr != "" {
		t.Fatalf("node update by alias failed: code=%d out=%q err=%q", updCode, updOut, updErr)
	}
	var updJSON struct {
		ID         string `json:"id"`
		OldDeleted bool   `json:"old_deleted"`
	}
	if err := jsonv2.Unmarshal([]byte(updOut), &updJSON); err != nil || updJSON.ID != "n-upd" || !updJSON.OldDeleted {
		t.Fatalf("node update by alias JSON mismatch: err=%v out=%q", err, updOut)
	}
	assertSecretPresence(t, ctx, "off_s4/id_old_pw", false)
	assertSlice4FinalDiskState(t, ctx, xopsHome)
}

func assertSlice4FinalDiskState(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir) {
	t.Helper()
	g := loadGraphFromDisk(t, ctx, xopsHome)
	if pw, ok := mustFindIdentByID(t, g, "id-tty").Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsNone() {
		t.Fatalf("id-tty --enroll must store vault password ref")
	}
	if pw, ok := mustFindIdentByID(t, g, "id-json-prompt").Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsSome() {
		t.Fatalf("id-json-prompt must stay password_prompt")
	}
	agIdent := mustFindIdentByID(t, g, "id-agent")
	if agIdent.Auth().Kind() != inventory.AuthMethodKindPassword || agIdent.Description() != "orig agent" || len(agIdent.Tags()) != 1 {
		t.Fatalf("id-agent in-place upgrade mismatch: %+v", agIdent)
	}
	exclIdent := mustFindIdentByID(t, g, "id-excl")
	if exclIdent.Description() != "excl desc" || len(exclIdent.Tags()) != 1 || exclIdent.User().String() != "exclops" {
		t.Fatalf("id-excl --replace lost metadata: %+v", exclIdent)
	}
	if gotID, ok := mustFindNodeByID(t, g, "n-sh1").IdentityRef().Get(); !ok || gotID.String() != "id-n-sh1" {
		t.Fatalf("n-sh1 not rebound to id-n-sh1")
	}
	if mustFindIdentByID(t, g, "id-n-sh1").User().String() != "sharedops" {
		t.Fatalf("id-n-sh1 user mismatch")
	}
	_ = mustFindNodeByID(t, g, "web-qa")
	_ = mustFindNodeByID(t, g, "ver-ok")
	for _, n := range g.Nodes() {
		if n.ID().String() == "ver-bad" {
			t.Fatalf("ver-bad must not be persisted after failed --verify")
		}
	}
	for _, it := range g.Identities() {
		if it.ID().String() == "ghost-id" || it.ID().String() == "id-ni" {
			t.Fatalf("unexpected identity %s persisted", it.ID())
		}
	}
	for _, h := range g.Hosts() {
		if h.ID().String() == "h-upd" {
			t.Fatalf("orphaned host h-upd must be pruned after switching n-upd to h-upd-new")
		}
	}
}

func assertSecretPresence(t *testing.T, ctx context.Context, rawRef string, wantPresent bool) {
	t.Helper()
	ref, err := secret.ParseRef(rawRef)
	if err != nil {
		t.Fatalf("ParseRef(%s): %v", rawRef, err)
	}
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(secret check): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()
	err = rt.engine.Vault().WithSecret(ctx, engine.WithSecretRequest{Ref: ref}, func(*secret.SecretBox) error {
		return nil
	})
	if wantPresent && err != nil {
		t.Fatalf("expected secret %s present, got err=%v", rawRef, err)
	}
	if !wantPresent && !errors.Is(err, engine.ErrSecretNotFound) {
		t.Fatalf("expected secret %s deleted (ErrSecretNotFound), got err=%v", rawRef, err)
	}
}

func mustFindIdentByID(t *testing.T, g inventory.Graph, raw string) inventory.Identity {
	t.Helper()
	for _, it := range g.Identities() {
		if it.ID().String() == raw {
			return it
		}
	}
	t.Fatalf("identity %s not found in graph", raw)
	var zero inventory.Identity
	return zero
}
