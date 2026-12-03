package main

import (
	"context"
	"io"
	"maps"
	"path/filepath"
	"slices"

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

// readAuditLogHook 经 internal/host/audit.QueryFile 在共享旁路锁保护下只读检索本地 audit.jsonl，
// 并将返回的 ports.AuditEntry 极薄投影为 cli.AuditRecordView。
func readAuditLogHook(ctx context.Context, req cli.AuditQueryRequest) (cli.AuditQueryResult, error) {
	if ctx == nil {
		return cli.AuditQueryResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return cli.AuditQueryResult{}, err
	}
	scopedFS := osfs.NewScopedRootFS()
	env := newHomeAwareEnv(sys.NewSystemEnv())
	homeDir, stateDir, _, err := resolveHostDirs(env)
	if err != nil {
		return cli.AuditQueryResult{}, err
	}
	auditRoot, auditDest, err := resolveAuditReadTarget(ctx, scopedFS, stateDir, homeDir)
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
	stateDir, homeDir pathalg.LocalDir,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  stateDir,
	})
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	doc, _, err := invStore.LoadDocument(ctx)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	auditRoot, auditFileOpt, err := resolveAuditLocation(stateDir, homeDir, doc.Policy)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	if dest, ok := auditFileOpt.Get(); ok {
		return auditRoot, dest, nil
	}
	defDest, err := pathalg.ParseLocalRootedDest(auditFileNameDefault)
	return auditRoot, defDest, err
}

func auditEntryToView(entry ports.AuditEntry) cli.AuditRecordView {
	b := entry.Binding()
	return cli.AuditRecordView{
		ProcessID:   entry.ProcessID().String(),
		TraceID:     entry.TraceID(),
		OperationID: entry.OperationID(),
		Phase:       entry.Phase().String(),
		Outcome:     entry.Outcome().String(),
		Risk:        entry.Risk(),
		Decision:    entry.Decision(),
		Capability:  b.Capability(),
		Tool:        b.Tool(),
		Action:      b.Action(),
		NodeID:      b.NodeID(),
		Timestamp:   entry.Timestamp(),
		Duration:    entry.Duration(),
		ErrorCode:   entry.ErrorCode(),
		Reason:      entry.Reason(),
	}
}

// readOperatorFileHook 经 ports.OperatorReadFS 有界读取显式操作员本地文件，超限严格返回 engine.ErrLimitExceeded。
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
		buf, rErr := io.ReadAll(io.LimitReader(rd, maxBytes+1))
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
	return data, err
}

// resolveWorkDir 经 filepath.Abs(".") 解析当前本地工作目录（避免直调受 osboundary 封禁的 os.Getwd）。
func resolveWorkDir() (pathalg.LocalDir, error) {
	abs, err := filepath.Abs(".")
	if err != nil {
		return zeroVal[pathalg.LocalDir](), i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetWorkingDir)))
	}
	return pathalg.ParseLocalDir(abs)
}

// newHomeDirResolver 构造按需经受控 EnvPort 解析用户主目录的钩子（零 os.UserHomeDir，零启动期触盘）。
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
