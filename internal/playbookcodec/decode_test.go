package playbookcodec_test

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/playbookcodec"
)

func TestDecodeDocument_ValidAndRejectsInvalid(t *testing.T) {
	validYAML := `version: 2
id: pb-demo
name: Demo 2026-01-02
on_error: fail_fast
target:
  nodes: [web-1]
vars:
  release_date: 2026-01-02
steps:
  - id: step-1
    action:
      kind: shell
      command: echo ok
`
	pb, err := playbookcodec.DecodeDocument([]byte(validYAML))
	if err != nil {
		t.Fatalf("DecodeDocument(valid) failed: %v", err)
	}
	if !pb.IsValid() || pb.Version() != playbook.VersionV2 || pb.ID().String() != "pb-demo" {
		t.Fatalf("unexpected decoded playbook: valid=%v ver=%d id=%q", pb.IsValid(), pb.Version(), pb.ID().String())
	}
	if pb.Vars()["release_date"] != "2026-01-02" {
		t.Fatalf("expected timestamp scalar preserved as string, got %q", pb.Vars()["release_date"])
	}

	invalidDocs := []struct {
		name string
		raw  string
	}{
		{"empty", "   \n\t "},
		{"array root", `[{"version": 2}]`},
		{"wrong version", "version: 1\nid: a\nname: n\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      command: echo hi\n"},
		{"yaml alias", "base: &a\n  kind: shell\n  command: echo hi\nversion: 2\nid: a\nname: n\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action: *a\n"},
		{"dup key", "version: 2\nid: a\nid: b\nname: n\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      command: echo hi\n"},
		{"unknown top key", "version: 2\nid: a\nname: n\nextra: 1\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      command: echo hi\n"},
		{"empty target", "version: 2\nid: a\nname: n\non_error: fail_fast\ntarget: {}\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      command: echo hi\n"},
	}
	for _, tc := range invalidDocs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := playbookcodec.DecodeDocument([]byte(tc.raw)); err == nil {
				t.Fatalf("DecodeDocument(%s) expected error, got nil", tc.name)
			}
		})
	}
}
