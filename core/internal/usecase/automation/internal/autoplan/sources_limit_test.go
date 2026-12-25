package autoplan_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubAutoplanReadFS struct {
	data []byte
}

func (s stubAutoplanReadFS) WithOperatorRead(
	_ context.Context,
	_ pathalg.LocalSourcePath,
	_ pathalg.SymlinkPolicy,
	fn func(r ports.BoundedReadHandle, size int64) error,
) error {
	return fn(bytes.NewReader(s.data), int64(len(s.data)))
}

func TestLocalSourceLoader_MaxInt64NoOverflow(t *testing.T) {
	srcPath, err := pathalg.ParseLocalSourcePath("/ops/scripts/deploy.sh")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{
		Source:        srcPath,
		SymlinkPolicy: pathalg.SymlinkReject,
	})
	if err != nil {
		t.Fatalf("NewStepScript: %v", err)
	}
	sid, _ := playbook.ParseStepID("s1")
	st, err := playbook.NewStep(playbook.StepSpec{ID: sid, Name: "run", Action: scAct})
	if err != nil {
		t.Fatalf("NewStep: %v", err)
	}
	pbID, _ := playbook.ParsePlaybookID("pb-limit")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "limit test", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	nid, _ := inventory.ParseNodeID("n1")
	targets := []autoplan.TargetMeta{{NodeID: nid}}
	want := []byte("#!/bin/sh\necho ok\n")
	key := autoplan.SourceCacheKey(srcPath, pathalg.SymlinkReject)

	loader := autoplan.LocalSourceLoader{
		OperatorReadFS: stubAutoplanReadFS{data: want},
		MaxScriptBytes: math.MaxInt64,
	}
	got, err := loader.PreloadPlaybookScriptSources(context.Background(), pb, targets, algebraic.None[pathalg.LocalDir]())
	if err != nil {
		t.Fatalf("PreloadPlaybookScriptSources(MaxInt64): %v", err)
	}
	if !bytes.Equal(got[key], want) {
		t.Fatalf("PreloadPlaybookScriptSources(MaxInt64) = %q, want %q", got[key], want)
	}

	loader.MaxScriptBytes = int64(len(want))
	gotExact, err := loader.PreloadPlaybookScriptSources(context.Background(), pb, targets, algebraic.None[pathalg.LocalDir]())
	if err != nil || !bytes.Equal(gotExact[key], want) {
		t.Fatalf("PreloadPlaybookScriptSources(exact) = (%q, %v), want (%q, nil)", gotExact[key], err, want)
	}

	loader.MaxScriptBytes = int64(len(want) - 1)
	if _, err := loader.PreloadPlaybookScriptSources(context.Background(), pb, targets, algebraic.None[pathalg.LocalDir]()); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("PreloadPlaybookScriptSources(exact-1): err = %v, want ErrLimitExceeded", err)
	}
}
