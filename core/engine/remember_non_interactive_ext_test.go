package engine_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

func TestEngine_ExplicitRemember_NonInteractiveAndGates(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	assertExplicitNonInteractiveSave(t, ctx, "NilInteraction", rememberRigOpt{
		rememberMode: engine.RememberNever, nilInteraction: true,
	}, "127.0.0.1:22961", "headless-nil")
	assertExplicitNonInteractiveSave(t, ctx, "NonInteractiveTTY", rememberRigOpt{
		rememberMode: engine.RememberNever, nonInteractiveUI: true,
	}, "127.0.0.1:22962", "headless-notty")
	assertExplicitNonInteractiveCacheHit(t, ctx)
	assertExplicitNonInteractiveStillBlockedByHardGates(t, ctx)
	assertExplicitNonInteractiveValidationAndBoundedSecretID(t, ctx)
}

func assertExplicitNonInteractiveSave(t *testing.T, ctx context.Context, name string, opt rememberRigOpt, addr, alias string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		srv := newRememberSSHStub(t, "unused", "unused")
		rig := newRememberRig(t, srv, opt)
		defer rig.close(t)

		pub, keyPath := writeTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_headless")
		srv.authorizedPubs = append(srv.authorizedPubs, pub)

		out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
			TargetSpec: "deploy@" + addr, CLIOptions: keyCLIOpts(t, keyPath),
			Command: "id", RememberMode: algebraic.Some(engine.RememberAlways),
			RememberAllowNonInteractive: true, RememberAlias: alias,
		})
		assertExecOK(t, out, err, name)

		nodes, _, err := rig.eng.Inventory().ListNodes(ctx, engine.InventoryQueryRequest{})
		if err != nil || len(nodes) != 1 || nodes[0].ID().String() != alias {
			t.Fatalf("%s 期望保存受管节点 %q，实际 nodes=%d err=%v", name, alias, len(nodes), err)
		}
		if rig.ui != nil {
			if texts, secrets := rig.ui.recordedCounts(); texts != 0 || secrets != 0 {
				t.Fatalf("%s 不得触发任何交互提示: texts=%d secrets=%d", name, texts, secrets)
			}
		}
	})
}

func assertExplicitNonInteractiveCacheHit(t *testing.T, ctx context.Context) {
	t.Helper()
	t.Run("NonInteractivePoolCacheHit", func(t *testing.T) {
		srv := newRememberSSHStub(t, "unused", "unused")
		rig := newRememberRig(t, srv, rememberRigOpt{
			rememberMode: engine.RememberNever, nilInteraction: true,
		})
		defer rig.close(t)

		pub, keyPath := writeTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_cachehit")
		srv.authorizedPubs = append(srv.authorizedPubs, pub)
		cliOpts := keyCLIOpts(t, keyPath)

		out1, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
			TargetSpec: "deploy@127.0.0.1:22963", CLIOptions: cliOpts, Command: "id",
		})
		assertExecOK(t, out1, err, "warmup")
		out2, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
			TargetSpec: "deploy@127.0.0.1:22963", CLIOptions: cliOpts, Command: "id",
			RememberMode: algebraic.Some(engine.RememberAlways), RememberAllowNonInteractive: true,
			RememberAlias: "headless-cache-hit",
		})
		assertExecOK(t, out2, err, "cache-hit")

		nodes, _, err := rig.eng.Inventory().ListNodes(ctx, engine.InventoryQueryRequest{})
		if err != nil || len(nodes) != 1 || nodes[0].ID().String() != "headless-cache-hit" {
			t.Fatalf("非交互池复用兜底建档失败: nodes=%d err=%v", len(nodes), err)
		}
	})
}

func assertExplicitNonInteractiveStillBlockedByHardGates(t *testing.T, ctx context.Context) {
	t.Helper()
	cases := []struct {
		name      string
		opt       rememberRigOpt
		attachMCP bool
		batchMode bool
		noHostKey bool
	}{
		{name: "StrictAgent", opt: rememberRigOpt{profile: engine.PolicyProfileStrictAgent, nilInteraction: true}},
		{name: "AttachedMCP", opt: rememberRigOpt{nilInteraction: true}, attachMCP: true},
		{name: "BatchMode", opt: rememberRigOpt{nilInteraction: true}, batchMode: true},
		{name: "StrictHostKeyCheckingNo", opt: rememberRigOpt{nilInteraction: true}, noHostKey: true},
	}
	for _, tc := range cases {
		t.Run("Blocked_"+tc.name, func(t *testing.T) {
			srv := newRememberSSHStub(t, "unused", "unused")
			rig := newRememberRig(t, srv, tc.opt)
			defer rig.close(t)

			pub, keyPath := writeTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_blocked")
			srv.authorizedPubs = append(srv.authorizedPubs, pub)
			if tc.attachMCP {
				defer mustAttachTestMCPServer(t, ctx, rig)()
			}
			cliOpts := keyCLIOpts(t, keyPath)
			if tc.batchMode {
				cliOpts = cliOpts.WithBatchMode(true)
			}
			if tc.noHostKey {
				cliOpts = cliOpts.WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo)
			}
			out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
				TargetSpec: "deploy@127.0.0.1:22964", CLIOptions: cliOpts, Command: "id",
				RememberMode: algebraic.Some(engine.RememberAlways), RememberAllowNonInteractive: true,
				RememberAlias: "must-not-save",
			})
			assertExecOK(t, out, err, tc.name)
			assertNoRememberPromptsOrMutations(t, ctx, tc.name, rig)
		})
	}
}

func assertExplicitNonInteractiveValidationAndBoundedSecretID(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := newRememberSSHStub(t, "bounded-pw", "unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)

	for _, mode := range []algebraic.Option[engine.RememberPromptedMode]{
		algebraic.None[engine.RememberPromptedMode](),
		algebraic.Some(engine.RememberAsk),
		algebraic.Some(engine.RememberNever),
	} {
		if _, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
			TargetSpec: "deploy@127.0.0.1:22965", CLIOptions: acceptNewCLIOpts(), Command: "id",
			RememberMode: mode, RememberAllowNonInteractive: true,
		}); !errors.Is(err, engine.ErrInvalidRequest) {
			t.Fatalf("RememberAllowNonInteractive=true 搭配 mode=%v 期望 ErrInvalidRequest，实际=%v", mode, err)
		}
	}

	longAlias := "n-" + strings.Repeat("x", 124)
	rig.ui.pushSecret("bounded-pw")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22966", CLIOptions: acceptNewCLIOpts(),
		Command: "id", RememberAlias: longAlias,
	})
	assertExecOK(t, out, err, "bounded-secret-id")

	nodes, _, err := rig.eng.Inventory().ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil || len(nodes) != 1 || nodes[0].ID().String() != longAlias {
		t.Fatalf("超长别名带密码记档失败: nodes=%d err=%v", len(nodes), err)
	}
	identID, hasIdent := nodes[0].IdentityRef().Get()
	if !hasIdent || len(nodes[0].HostRef().String()) > 128 || len(identID.String()) > 128 {
		t.Fatalf("派生 Host/Identity ID 超出 128 字节上限: host=%q ident=%q", nodes[0].HostRef(), identID)
	}
}
