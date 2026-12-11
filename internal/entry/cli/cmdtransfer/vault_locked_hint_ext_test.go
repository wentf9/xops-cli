package cmdtransfer_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestRunSCP_SingleAndBatchVaultLockedHintAndJSONIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat := loadUXCatalog(t)
	assertSingleSCPVaultLockedHint(t, cat)
	assertBatchSCPVaultLockedHint(t, cat)
}

func assertSingleSCPVaultLockedHint(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	singleStub := &uxTransferStub{uploadErr: errors.Join(engine.ErrAuthFailed, engine.ErrVaultLocked)}
	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		wantHint := cat.For(loc).T(i18n.KeyCLIHintVaultLocked)
		rt, _, errBuf := newUXRuntime(singleStub, cat, loc)
		if code := cmdtransfer.RunSCP(context.Background(), rt, []string{"/tmp/a.txt", "web-1:/srv/a.txt"}); code != clikit.ExitSSHError {
			t.Fatalf("single scp(%s) code=%d want %d", loc, code, clikit.ExitSSHError)
		}
		if !strings.Contains(errBuf.String(), wantHint) {
			t.Fatalf("single scp(%s) stderr missing vault-locked hint: %q", loc, errBuf.String())
		}
	}

	rtSingleJSON, outSingleJSON, errSingleJSON := newUXRuntime(singleStub, cat, domi18n.LocaleEn)
	if code := cmdtransfer.RunSCP(context.Background(), rtSingleJSON, []string{"--json", "/tmp/a.txt", "web-1:/srv/a.txt"}); code != clikit.ExitSSHError {
		t.Fatalf("single scp --json code=%d want %d", code, clikit.ExitSSHError)
	}
	if errSingleJSON.Len() != 0 {
		t.Fatalf("single scp --json stderr must be empty: %q", errSingleJSON.String())
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outSingleJSON.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "vault_locked" {
		t.Fatalf("single scp --json envelope mismatch: err=%v env=%+v raw=%q", err, env, outSingleJSON.String())
	}
}

func assertBatchSCPVaultLockedHint(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	n1, _ := inventory.ParseNodeID("web-1")
	n2, _ := inventory.ParseNodeID("web-2")
	hid, _ := inventory.ParseHostID("host-web")
	tagProd, _ := inventory.ParseTag("prod")
	node1, _ := inventory.NewNode(inventory.NodeSpec{ID: n1, HostRef: hid, Tags: []inventory.Tag{tagProd}, Origin: inventory.NewOriginManaged()})
	node2, _ := inventory.NewNode(inventory.NodeSpec{ID: n2, HostRef: hid, Tags: []inventory.Tag{tagProd}, Origin: inventory.NewOriginManaged()})
	batchStub := &uxTransferStub{
		p3TransferStub: p3TransferStub{nodes: []inventory.Node{node1, node2}},
		batchRep: engine.BatchSCPUploadReport{
			FailedCount: 2,
			Results: []engine.BatchSCPNodeResult{
				{NodeID: n1, Err: domi18n.Sentinel(domi18n.KeyPortsVaultLocked)},
				{NodeID: n2, Err: engine.ErrVaultLocked},
			},
		},
	}
	batchResolve := stubNodesBatchResolver(batchStub.nodes)
	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		wantHint := cat.For(loc).T(i18n.KeyCLIHintVaultLocked)
		rt, _, errBuf := newUXRuntime(batchStub, cat, loc)
		if code := cmdtransfer.RunSCPWithBatchResolverForTest(context.Background(), rt, []string{"--tags", "prod", "a.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitSSHError {
			t.Fatalf("batch scp(%s) code=%d want %d stderr=%q", loc, code, clikit.ExitSSHError, errBuf.String())
		}
		if got := strings.Count(errBuf.String(), wantHint); got != 1 {
			t.Fatalf("batch scp(%s) hint count=%d want 1; stderr=%q", loc, got, errBuf.String())
		}
	}

	rtBatchJSON, outBatchJSON, errBatchJSON := newUXRuntime(batchStub, cat, domi18n.LocaleEn)
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(context.Background(), rtBatchJSON, []string{"--json", "--tags", "prod", "a.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitSSHError {
		t.Fatalf("batch scp --json code=%d want %d stderr=%q", code, clikit.ExitSSHError, errBatchJSON.String())
	}
	if errBatchJSON.Len() != 0 || strings.Contains(outBatchJSON.String(), "xops creds unlock") {
		t.Fatalf("batch scp --json polluted: stdout=%q stderr=%q", outBatchJSON.String(), errBatchJSON.String())
	}
	var batchView map[string]any
	if err := jsonv2.Unmarshal(outBatchJSON.Bytes(), &batchView); err != nil || batchView["ok"] != false {
		t.Fatalf("batch scp --json invalid: err=%v raw=%q", err, outBatchJSON.String())
	}
}
