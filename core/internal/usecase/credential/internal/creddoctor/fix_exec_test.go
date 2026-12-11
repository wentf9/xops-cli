package creddoctor_test

import (
	"io/fs"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
	"github.com/wentf9/xops-cli/core/ports"
)

type noopTightener struct{}

func (noopTightener) TightenOwnerOnly(pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest]) error {
	return nil
}

type fakeDryRunFS struct {
	ports.ScopedRootFS
	entries  map[string]fs.FileMode
	children map[string][]ports.LocalDirEntry
}

func (f *fakeDryRunFS) WithRoot(rootDir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	return fn(&fakeDryRunRoot{root: rootDir.String(), entries: f.entries, children: f.children})
}

type fakeDryRunRoot struct {
	ports.RootHandle
	root     string
	entries  map[string]fs.FileMode
	children map[string][]ports.LocalDirEntry
}

func (r *fakeDryRunRoot) Lstat(dest pathalg.LocalRootedDest) (info ports.LocalFileInfo, err error) {
	full := r.root + "/" + dest.String()
	mode, ok := r.entries[full]
	if !ok {
		return info, ports.ErrNotFound
	}
	return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{
		Name:    dest.String(),
		Mode:    mode,
		ModTime: time.Unix(1700000000, 0).UTC(),
	})
}

func (r *fakeDryRunRoot) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	key := r.root
	if rel, ok := dir.Get(); ok {
		key += "/" + rel.String()
	}
	return r.children[key], nil
}

func TestExecutePermissionTighten_DryRunNoOpVsPlanned(t *testing.T) {
	homeDir, _ := pathalg.ParseLocalDir("/home/ops/.xops")
	vaultDir, _ := pathalg.ParseLocalDir("/home/ops/.xops/vault")
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	metaEntry, err := ports.NewLocalDirEntry("vault.meta.json", 0o644, 2, time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatalf("NewLocalDirEntry: %v", err)
	}

	fakeFS := &fakeDryRunFS{
		entries: map[string]fs.FileMode{
			"/home/ops/.xops":                       fs.ModeDir | 0o700,
			"/home/ops/.xops/config.yaml":           0o600,
			"/home/ops/.xops/vault":                 fs.ModeDir | 0o755,
			"/home/ops/.xops/vault/vault.meta.json": 0o644,
		},
		children: map[string][]ports.LocalDirEntry{
			"/home/ops/.xops/vault": {metaEntry},
		},
	}

	var rep creddoctor.DoctorFixReport
	rep.DryRun = true
	creddoctor.ExecutePermissionTighten(creddoctor.TightenSpec{
		ScopedFS:   fakeFS,
		Tightener:  noopTightener{},
		HomeDir:    algebraic.Some(homeDir),
		ConfigFile: algebraic.Some(cfgDest),
		VaultDirs:  []creddoctor.VaultDirSpec{{StoreName: "offline", Dir: vaultDir}},
		DryRun:     true,
	}, &rep)

	gotBySubject := make(map[string]creddoctor.DoctorFixStatus, len(rep.Actions))
	for _, a := range rep.Actions {
		gotBySubject[a.Subject] = a.Status
	}
	if gotBySubject[homeDir.String()] != creddoctor.DoctorFixStatusNoOp {
		t.Fatalf("0700 homeDir expected NoOp, got %v (all=%+v)", gotBySubject[homeDir.String()], rep.Actions)
	}
	if gotBySubject[homeDir.String()+"/config.yaml"] != creddoctor.DoctorFixStatusNoOp {
		t.Fatalf("0600 config.yaml expected NoOp, got %v", gotBySubject[homeDir.String()+"/config.yaml"])
	}
	if gotBySubject[vaultDir.String()] != creddoctor.DoctorFixStatusPlanned {
		t.Fatalf("0755 vaultDir expected Planned, got %v", gotBySubject[vaultDir.String()])
	}
	if gotBySubject[vaultDir.String()+"/vault.meta.json"] != creddoctor.DoctorFixStatusPlanned {
		t.Fatalf("0644 vault.meta.json expected Planned, got %v", gotBySubject[vaultDir.String()+"/vault.meta.json"])
	}
}
