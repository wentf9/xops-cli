package autoplan

import (
	"context"
	"io"
	"io/fs"
	"maps"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/ports"
)

// LocalSourceLoader 封装 Playbook script/copy/template 本地源文件的双模态隔离加载器（只读快照，无可变状态）：
//   - 声明 ScopedSourceRoot 时仅经 ports.ScopedRootFS 沙箱读取相对路径（拒绝绝对路径与 operator 软链跟随）；
//   - 否则仅经 ports.OperatorReadFS 读取操作员路径，缺席（MCP 路径）即 Fail-Closed 返回 ErrOperatorReadUnavailable；
//   - 全部读取严格受各类别字节上限约束（超限返回 ports.ErrLimitExceeded）。
type LocalSourceLoader struct {
	ScopedFS         ports.ScopedRootFS   // 可选：沙箱本地文件系统端口
	OperatorReadFS   ports.OperatorReadFS // 可选：操作员只读本地源端口（MCP 路径留 nil）
	MaxScriptBytes   int64                // 脚本文件字节上限
	MaxCopyBytes     int64                // copy 文件字节上限
	MaxTemplateBytes int64                // 模板文件字节上限
}

// ValidatePlaybookLocalSourceAccess 在门控前校验 Playbook 全部步骤本地源路径与所需本地 FS 端口是否齐备（Fail-Closed）。
func (l LocalSourceLoader) ValidatePlaybookLocalSourceAccess(pb playbook.Playbook, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	for _, st := range pb.StepSlice() {
		if err := l.validateActionLocalSource(st.Action(), scopedRoot); err != nil {
			return err
		}
	}
	return nil
}

func (l LocalSourceLoader) validateActionLocalSource(act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		return nil
	case *playbook.StepScript:
		return l.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepCopy:
		return l.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepTemplate:
		return l.validateSingleLocalSource(v.Source(), v.SymlinkPolicy(), scopedRoot)
	case *playbook.StepEnsure:
		return FirstErr(l.validateActionLocalSource(v.Check(), scopedRoot), l.validateActionLocalSource(v.Action(), scopedRoot))
	default:
		return ErrUnsupportedAction
	}
}

func (l LocalSourceLoader) validateSingleLocalSource(src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, scopedRoot algebraic.Option[pathalg.LocalDir]) error {
	if _, hasScoped := scopedRoot.Get(); hasScoped {
		if l.ScopedFS == nil {
			return ErrScopedFSUnavailable
		}
		if src.IsAbs() {
			return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoSandboxAbsForbid, domi18n.BoundStr("path", src.String()))
		}
		if policy.AllowsOperatorFollow() {
			return domi18n.EF(ErrSymlinkPolicyDenied, domi18n.KeyUCAutoSandboxFollowUnsup)
		}
		if _, err := pathalg.ParseLocalRootedDest(src.String()); err != nil {
			return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "sandbox_source_path"), domi18n.BoundStr("value", src.String()))
		}
		return nil
	}
	if l.OperatorReadFS == nil {
		return ErrOperatorReadUnavailable
	}
	return nil
}

// PreloadPlaybookScriptSources 在门控评估前仅冻结命中目标的 StepScript 不可变字节快照（含 StepEnsure 内嵌脚本），
// 供 GateRequestSpec.CommandTexts 黑名单匹配并在授权后直接复用，杜绝评估期与执行期脚本 TOCTOU。
func (l LocalSourceLoader) PreloadPlaybookScriptSources(
	ctx context.Context,
	pb playbook.Playbook,
	targets []TargetMeta,
	scopedRoot algebraic.Option[pathalg.LocalDir],
) (map[string][]byte, error) {
	sources := make(map[string][]byte)
	for _, st := range pb.StepSlice() {
		if !StepMatchesAnyTarget(st, targets) {
			continue
		}
		if err := l.preloadActionScriptSources(ctx, st.Action(), scopedRoot, sources); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (l LocalSourceLoader) preloadActionScriptSources(ctx context.Context, act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	switch v := act.(type) {
	case *playbook.StepScript:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxScriptBytes, scopedRoot, cache)
	case *playbook.StepEnsure:
		return FirstErr(l.preloadActionScriptSources(ctx, v.Check(), scopedRoot, cache), l.preloadActionScriptSources(ctx, v.Action(), scopedRoot, cache))
	case *playbook.StepShell, *playbook.StepCopy, *playbook.StepTemplate:
		return nil
	default:
		return ErrUnsupportedAction
	}
}

// PreloadPlaybookSources 在门控授权通过后冻结本轮 Playbook 所需的本地文件与模板不可变字节快照，
// 并复用门控前已冻结的 StepScript 字节快照，保证并发多节点读取一致且零脚本 TOCTOU。
func (l LocalSourceLoader) PreloadPlaybookSources(
	ctx context.Context,
	pb playbook.Playbook,
	targets []TargetMeta,
	scopedRoot algebraic.Option[pathalg.LocalDir],
	scriptSeed map[string][]byte,
) (map[string][]byte, error) {
	sources := make(map[string][]byte, len(scriptSeed))
	maps.Copy(sources, scriptSeed)
	for _, st := range pb.StepSlice() {
		if !StepMatchesAnyTarget(st, targets) {
			continue
		}
		if err := l.preloadActionSources(ctx, st.Action(), scopedRoot, sources); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (l LocalSourceLoader) preloadActionSources(ctx context.Context, act playbook.StepAction, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		return nil
	case *playbook.StepScript:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxScriptBytes, scopedRoot, cache)
	case *playbook.StepCopy:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxCopyBytes, scopedRoot, cache)
	case *playbook.StepTemplate:
		return l.loadLocalSourceInto(ctx, v.Source(), v.SymlinkPolicy(), l.MaxTemplateBytes, scopedRoot, cache)
	case *playbook.StepEnsure:
		return FirstErr(l.preloadActionSources(ctx, v.Check(), scopedRoot, cache), l.preloadActionSources(ctx, v.Action(), scopedRoot, cache))
	default:
		return ErrUnsupportedAction
	}
}

func (l LocalSourceLoader) loadLocalSourceInto(ctx context.Context, src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, maxBytes int64, scopedRoot algebraic.Option[pathalg.LocalDir], cache map[string][]byte) error {
	key := SourceCacheKey(src, policy)
	if existing, ok := cache[key]; ok {
		if int64(len(existing)) > maxBytes {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoLocalSourceLimit, domi18n.BoundStr("source", src.String()), domi18n.Int64("size", int64(len(existing))), domi18n.Int64("limit", maxBytes))
		}
		return nil
	}
	data, err := l.readLocalSourceBounded(ctx, src, policy, maxBytes, scopedRoot)
	if err != nil {
		return err
	}
	cache[key] = data
	return nil
}

func (l LocalSourceLoader) readLocalSourceBounded(ctx context.Context, src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, maxBytes int64, scopedRoot algebraic.Option[pathalg.LocalDir]) ([]byte, error) {
	limits, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	if rootDir, hasScoped := scopedRoot.Get(); hasScoped {
		if l.ScopedFS == nil {
			return nil, ErrScopedFSUnavailable
		}
		dest, err := pathalg.ParseLocalRootedDest(src.String())
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		var data []byte
		err = l.ScopedFS.WithRoot(rootDir, func(root ports.RootHandle) error {
			var rErr error
			data, rErr = root.ReadAllBounded(dest, limits)
			return rErr
		})
		return data, err
	}
	if l.OperatorReadFS == nil {
		return nil, ErrOperatorReadUnavailable
	}
	var data []byte
	err = l.OperatorReadFS.WithOperatorRead(ctx, src, policy, func(r ports.BoundedReadHandle, size int64) error {
		if size > maxBytes {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoLocalSourceLimit, domi18n.BoundStr("source", src.String()), domi18n.Int64("size", size), domi18n.Int64("limit", maxBytes))
		}
		var rErr error
		data, rErr = io.ReadAll(io.LimitReader(r, maxBytes+1))
		if rErr == nil && int64(len(data)) > maxBytes {
			return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoLocalSourceLimit, domi18n.BoundStr("source", src.String()), domi18n.Int64("size", int64(len(data))), domi18n.Int64("limit", maxBytes))
		}
		return rErr
	})
	return data, err
}

// WriteBatchNodeOutputs 在配置了 ScopedRootFS 输出目录时将单节点 stdout/stderr 原子落盘，
// 文件名加固定非保留前缀 "node-" 以防合法 NodeID（如 con/nul/aux/com1）触发 Windows 保留设备名拒绝。
func WriteBatchNodeOutputs(
	scopedFS ports.ScopedRootFS,
	outDirOpt algebraic.Option[pathalg.LocalDir],
	perm fs.FileMode,
	nodeID inventory.NodeID,
	stdout, stderr []byte,
) (algebraic.Option[pathalg.LocalRootedDest], algebraic.Option[pathalg.LocalRootedDest], error) {
	noneDest := algebraic.None[pathalg.LocalRootedDest]()
	outDir, hasOut := outDirOpt.Get()
	if !hasOut {
		return noneDest, noneDest, nil
	}
	outDest, e1 := pathalg.ParseLocalRootedDest("node-" + nodeID.String() + ".stdout.log")
	errDest, e2 := pathalg.ParseLocalRootedDest("node-" + nodeID.String() + ".stderr.log")
	if err := FirstErr(e1, e2); err != nil {
		return noneDest, noneDest, err
	}
	writeBytes := func(w io.Writer, data []byte) error {
		if len(data) == 0 {
			return nil
		}
		_, err := w.Write(data)
		return err
	}
	err := scopedFS.WithRoot(outDir, func(root ports.RootHandle) error {
		if wErr := root.AtomicReplace(outDest, perm, func(w io.Writer) error { return writeBytes(w, stdout) }); wErr != nil {
			return wErr
		}
		return root.AtomicReplace(errDest, perm, func(w io.Writer) error { return writeBytes(w, stderr) })
	})
	if err != nil {
		return noneDest, noneDest, err
	}
	return algebraic.Some(outDest), algebraic.Some(errDest), nil
}
