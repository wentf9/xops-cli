package main

import (
	"context"
	"io"
	"maps"
	"math"
	"path/filepath"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultAuditReadMaxBytes    int64 = 64 << 20
	defaultOperatorReadMaxBytes int64 = 16 << 20
	auditFileNameDefault              = "audit.jsonl"
)

func readAuditLogHook(ctx context.Context, req cli.AuditQueryRequest) (cli.AuditQueryResult, error) {
	if ctx == nil {
		return cli.AuditQueryResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return cli.AuditQueryResult{}, err
	}
	scopedFS := osfs.NewScopedRootFS()
	env := sys.NewHomeAwareEnv(sys.NewSystemEnv())
	homeDir, stateDir, _, err := resolveHostDirs(env)
	if err != nil {
		return cli.AuditQueryResult{}, err
	}
	auditRoot, auditDest, err := resolveAuditReadTarget(ctx, scopedFS, env, stateDir, homeDir)
	if err != nil {
		return cli.AuditQueryResult{}, err
	}
	res, err := audit.QueryFile(ctx, audit.QuerySpec{
		ScopedFS: scopedFS,
		RootDir:  auditRoot,
		FileName: auditDest,
		MaxBytes: defaultAuditReadMaxBytes,
		Filter: audit.QueryFilter{
			Phase:       req.Phase,
			Outcome:     req.Outcome,
			NodeID:      req.NodeID,
			OperationID: req.OperationID,
			TraceID:     req.TraceID,
			Search:      req.Search,
			Limit:       req.Limit,
			Tail:        req.Tail,
		},
	})
	if err != nil {
		return cli.AuditQueryResult{}, i18n.Wrap(err, i18n.KeyCmdAuditReadFailed)
	}
	entries := make([]cli.AuditRecordView, 0, len(res.Entries))
	for _, entry := range res.Entries {
		entries = append(entries, auditEntryToView(entry))
	}
	return cli.AuditQueryResult{
		TotalMatched: res.TotalMatched,
		Truncated:    res.Truncated,
		Entries:      entries,
	}, nil
}

func resolveAuditReadTarget(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	env ports.EnvPort,
	stateDir, homeDir pathalg.LocalDir,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  stateDir,
	})
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	cfgExists, err := invStore.StatConfig(ctx)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.Wrap(err, i18n.KeyCmdLoadConfigFailed)
	}
	if !cfgExists {
		detectedLegacy := detectLegacyConfigPath(scopedFS, env, stateDir, homeDir)
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), errConfigNotInitialized(stateDir, detectedLegacy)
	}
	doc, _, err := invStore.LoadDocument(ctx)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	auditRoot, auditFileOpt, err := resolveAuditLocation(stateDir, homeDir, doc.Policy)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	if dest, ok := auditFileOpt.Get(); ok {
		return auditRoot, dest, nil
	}
	defDest, err := pathalg.ParseLocalRootedDest(auditFileNameDefault)
	return auditRoot, defDest, err
}

func auditEntryToView(entry ports.AuditEntry) cli.AuditRecordView {
	b := entry.Binding()
	playbookID, _ := b.Param("playbook_id")
	playbookDigest, _ := b.Param("playbook_digest")
	endpoint := ""
	if ep, ok := b.Endpoint().Get(); ok {
		endpoint = ep.String()
	}
	cmdDigest := ""
	if dig, ok := b.CommandDigest().Get(); ok {
		cmdDigest = dig.String()
	}
	return cli.AuditRecordView{
		ProcessID:      entry.ProcessID().String(),
		TraceID:        entry.TraceID(),
		OperationID:    entry.OperationID(),
		Phase:          entry.Phase().String(),
		Outcome:        entry.Outcome().String(),
		Risk:           entry.Risk(),
		Decision:       entry.Decision(),
		Capability:     b.Capability(),
		Tool:           b.Tool(),
		Action:         b.Action(),
		NodeID:         b.NodeID(),
		NodeIDs:        b.NodeIDs(),
		Endpoint:       endpoint,
		CanonicalPaths: b.CanonicalPaths(),
		RecursivePaths: b.RecursivePaths(),
		CommandDigest:  cmdDigest,
		Parameters:     b.Parameters(),
		PlaybookID:     playbookID,
		PlaybookDigest: playbookDigest,
		Summary:        entry.Summary(),
		Command:        entry.Command(),
		Timestamp:      entry.Timestamp(),
		Duration:       entry.Duration(),
		ErrorCode:      entry.ErrorCode(),
		Reason:         entry.Reason(),
	}
}

func readOperatorFileHook(
	ctx context.Context,
	srcPath pathalg.LocalSourcePath,
	policy pathalg.SymlinkPolicy,
	maxBytes int64,
) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = defaultOperatorReadMaxBytes
	}
	readFS := osfs.NewOperatorReadFS()
	var data []byte
	err := readFS.WithOperatorRead(ctx, srcPath, policy, func(rd ports.BoundedReadHandle, size int64) error {
		if size > maxBytes {
			return i18n.EF(
				engine.ErrLimitExceeded,
				i18n.KeyCmdFileSizeExceedsLimit,
				i18n.BoundStr("path", srcPath.String()),
				i18n.Int64("size", size),
				i18n.Int64("max", maxBytes),
			)
		}
		lr := io.Reader(rd)
		if maxBytes < math.MaxInt64 {
			lr = io.LimitReader(rd, maxBytes+1)
		}
		buf, rErr := io.ReadAll(lr)
		if rErr != nil {
			return rErr
		}
		if int64(len(buf)) > maxBytes {
			return i18n.EF(
				engine.ErrLimitExceeded,
				i18n.KeyCmdFileTooLarge,
				i18n.BoundStr("path", srcPath.String()),
				i18n.Int64("max", maxBytes),
			)
		}
		data = buf
		return nil
	})
	if err != nil {
		return nil, mapPortsErr(err)
	}
	return data, nil
}

func writeOperatorFileHook(ctx context.Context, rawPath string, data []byte) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	abs, err := filepath.Abs(rawPath)
	if err != nil {
		return i18n.WrapS(engine.ErrInvalidRequest, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)), i18n.BoundStr("value", rawPath))
	}
	dir, err := pathalg.ParseLocalDir(filepath.Dir(abs))
	if err != nil {
		return i18n.WrapS(engine.ErrInvalidRequest, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)), i18n.BoundStr("value", rawPath))
	}
	dest, err := pathalg.ParseLocalRootedDest(filepath.Base(abs))
	if err != nil {
		return i18n.WrapS(engine.ErrInvalidRequest, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)), i18n.BoundStr("value", rawPath))
	}
	scopedFS := osfs.NewScopedRootFS()
	wErr := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		return root.CreateExclusive(dest, 0o644, func(w io.Writer) error {
			_, err := w.Write(data)
			return err
		})
	})
	return mapPortsErr(wErr)
}

func resolveWorkDir() (pathalg.LocalDir, error) {
	dir, err := sys.WorkingDir()
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetWorkingDir)))
	}
	return dir, nil
}

func newHomeDirResolver(env ports.EnvPort) cli.HomeDirResolver {
	return func() (pathalg.LocalDir, error) {
		homeDir, _, _, err := resolveHostDirs(env)
		return homeDir, err
	}
}

func envMapToSlice(env ports.EnvPort) []string {
	if env == nil {
		return nil
	}
	m := env.Environ()
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k+"="+m[k])
	}
	return out
}
