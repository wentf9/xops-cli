package simports

import (
	"cmp"
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim/simstate"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxSimIncludeDepth = 8

//xops:opaque
//xops:failclosed
type FileFormatImporter struct {
	simBase
	format        string
	readFS        *OperatorReadFS
	syncSourceKey string
	lastPath      pathalg.LocalSourcePath
	lastOptions   ports.FileImportOptions
	importCalls   int
}

func NewFileFormatImporter(format string) *FileFormatImporter {
	return NewFileFormatImporterWithFS(format, nil)
}

func NewFileFormatImporterWithFS(format string, readFS *OperatorReadFS) *FileFormatImporter {
	if readFS == nil || !readFS.ok() {
		readFS = NewOperatorReadFS()
	}
	return &FileFormatImporter{
		simBase: newSimBase(),
		format:  cmp.Or(strings.ToLower(strings.TrimSpace(format)), "openssh"),
		readFS:  readFS,
	}
}

func (i *FileFormatImporter) SetSyncSourceKey(sourceKey string) {
	i.withLock(func() { i.syncSourceKey = strings.TrimSpace(sourceKey) })
}

func (i *FileFormatImporter) PutFile(p pathalg.LocalSourcePath, data []byte) error {
	if err := i.check(context.Background(), "", p.IsValid()); err != nil {
		return err
	}
	return i.readFS.PutFile(p, data)
}

func (i *FileFormatImporter) PutSymlink(linkPath, targetPath pathalg.LocalSourcePath) error {
	if err := i.check(context.Background(), "", linkPath.IsValid(), targetPath.IsValid()); err != nil {
		return err
	}
	return i.readFS.PutSymlink(linkPath, targetPath)
}

func (i *FileFormatImporter) RemoveFile(p pathalg.LocalSourcePath) error {
	if err := i.check(context.Background(), "", p.IsValid()); err != nil {
		return err
	}
	return i.readFS.RemoveFile(p)
}

func (i *FileFormatImporter) ReadFS() *OperatorReadFS {
	if !i.ok() {
		return nil
	}
	return i.readFS
}

func (i *FileFormatImporter) Format() string { return i.format }

func (i *FileFormatImporter) LastPath() pathalg.LocalSourcePath {
	var zero pathalg.LocalSourcePath
	return withLockRet(&i.simBase, zero, func() pathalg.LocalSourcePath { return i.lastPath })
}

func (i *FileFormatImporter) LastOptions() ports.FileImportOptions {
	var zero ports.FileImportOptions
	return withLockRet(&i.simBase, zero, func() ports.FileImportOptions { return i.lastOptions })
}

func (i *FileFormatImporter) ImportFileCount() int {
	return withLockRet(&i.simBase, 0, func() int { return i.importCalls })
}

func (i *FileFormatImporter) Import(ctx context.Context, sourceName string, r io.Reader) (out inventory.ImportBundle, err error) {
	if err = i.check(ctx, "importer.import", r != nil); err != nil {
		return out, err
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return out, err
	}
	srcName := strings.TrimSpace(sourceName)
	syncKey := withLockRet(&i.simBase, "", func() string { return i.syncSourceKey })
	effectiveKey := cmp.Or(syncKey, srcName)
	return simstate.ParseCSVImportBundleWithSource(i.format, effectiveKey, srcName, raw)
}

func (i *FileFormatImporter) ImportFile(
	ctx context.Context,
	rootPath pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
) (out inventory.ImportBundle, err error) {
	if err = i.check(ctx, "importer.import_file", rootPath.IsValid(), opts.IsValid()); err != nil {
		return out, err
	}
	i.withLock(func() {
		i.lastPath = rootPath
		i.lastOptions = opts
		i.importCalls++
	})
	rootKey := cmp.Or(opts.SyncSourceKey(), rootPath.String())
	state := &fileIncludeState{
		importer:       i,
		rootKey:        rootKey,
		followIncludes: opts.FollowIncludes(),
		symlinkPolicy:  opts.SymlinkPolicy(),
		inStack:        make(map[string]bool),
		done:           make(map[string]bool),
		spec:           inventory.ImportBundleSpec{SourceFormat: i.format},
	}
	if err = state.parseFile(ctx, rootPath, 0); err != nil {
		return out, err
	}
	if len(state.spec.Nodes) == 0 {
		return out, ports.ErrCorruptData
	}
	return inventory.NewImportBundle(state.spec)
}

type fileIncludeState struct {
	importer       *FileFormatImporter
	rootKey        string
	followIncludes bool
	symlinkPolicy  pathalg.SymlinkPolicy
	inStack        map[string]bool
	done           map[string]bool
	spec           inventory.ImportBundleSpec
}

func (s *fileIncludeState) parseFile(ctx context.Context, curPath pathalg.LocalSourcePath, depth int) error {
	if depth > maxSimIncludeDepth {
		return ports.ErrLimitExceeded
	}
	key := curPath.String()
	if s.inStack[key] {
		return ports.ErrLimitExceeded
	}
	if s.done[key] {
		return nil
	}
	var raw []byte
	err := s.importer.readFS.WithOperatorRead(ctx, curPath, s.symlinkPolicy, func(r ports.BoundedReadHandle, _ int64) error {
		var rErr error
		raw, rErr = io.ReadAll(r)
		return rErr
	})
	if err != nil {
		return err
	}
	s.inStack[key] = true
	defer delete(s.inStack, key)
	if err := s.parseLines(ctx, curPath, raw, depth); err != nil {
		return err
	}
	s.done[key] = true
	return nil
}

func (s *fileIncludeState) parseLines(ctx context.Context, curPath pathalg.LocalSourcePath, raw []byte, depth int) error {
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if incTarget, isInc := parseIncludeDirective(trimmed); isInc {
			if err := s.handleInclude(ctx, incTarget, depth); err != nil {
				return err
			}
			continue
		}
		if err := simstate.AppendCSVAssetWithSource(&s.spec, trimmed, s.importer.format, s.rootKey, curPath.String()); err != nil {
			return err
		}
	}
	return nil
}

func (s *fileIncludeState) handleInclude(ctx context.Context, target string, depth int) error {
	if !s.followIncludes {
		w, err := inventory.NewImportWarning("include_skipped", target, "include directive skipped because follow_includes is false")
		if err != nil {
			return err
		}
		s.spec.Warnings = append(s.spec.Warnings, w)
		return nil
	}
	incPath, err := pathalg.ParseLocalSourcePath(target)
	if err != nil {
		return ports.ErrCorruptData
	}
	return s.parseFile(ctx, incPath, depth+1)
}

func parseIncludeDirective(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "include") {
		return "", false
	}
	return fields[1], true
}
