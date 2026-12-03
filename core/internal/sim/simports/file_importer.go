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

// FileFormatImporter 实现 ports.FileFormatImporter（ADR-021 §5.5），
// 基于纯内存 OperatorReadFS 仿真离线本地文件导入、递归 include 展开（含环路/深度上限护栏）、
// 根同步作用域键（SourceKey）透传与实际来源子文件（OriginFile）记录；零值恒失败关闭返回 ErrSimNotInitialized。
//
// 文件行格式（跳过空行与 # 注释）：
//   - "include <abs-path>"（大小写不敏感）：FollowIncludes==true 时递归解析目标文件；false 时记录 include_skipped 告警；
//   - "alias,addr,port,user"：解析为同源 Managed Host/Identity/Node，SyncSource.SourceKey 恒为根同步作用域键。
//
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

// NewFileFormatImporter 创建携带独立内存只读文件系统的离线文件导入仿真器（空格式名默认 "openssh"）。
func NewFileFormatImporter(format string) *FileFormatImporter {
	return NewFileFormatImporterWithFS(format, nil)
}

// NewFileFormatImporterWithFS 创建绑定指定 OperatorReadFS（nil 或未初始化时自动新建）的离线文件导入仿真器。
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

// SetSyncSourceKey 配置纯流 Import 时可选覆盖的根同步作用域键（留空时按 Import 入参 sourceName 无状态推导；
// ImportFile 始终优先使用 opts.SyncSourceKey() 或根路径）。
func (i *FileFormatImporter) SetSyncSourceKey(sourceKey string) {
	i.withLock(func() { i.syncSourceKey = strings.TrimSpace(sourceKey) })
}

// PutFile 在关联的纯内存只读文件系统中写入测试源文件。
func (i *FileFormatImporter) PutFile(p pathalg.LocalSourcePath, data []byte) error {
	if err := i.check(context.Background(), "", p.IsValid()); err != nil {
		return err
	}
	return i.readFS.PutFile(p, data)
}

// PutSymlink 在关联的纯内存只读文件系统中注册测试符号链接夹具。
func (i *FileFormatImporter) PutSymlink(linkPath, targetPath pathalg.LocalSourcePath) error {
	if err := i.check(context.Background(), "", linkPath.IsValid(), targetPath.IsValid()); err != nil {
		return err
	}
	return i.readFS.PutSymlink(linkPath, targetPath)
}

// RemoveFile 从关联的纯内存只读文件系统中移除指定源文件（用于模拟 Include 子文件删除后的 --prune 同步）。
func (i *FileFormatImporter) RemoveFile(p pathalg.LocalSourcePath) error {
	if err := i.check(context.Background(), "", p.IsValid()); err != nil {
		return err
	}
	return i.readFS.RemoveFile(p)
}

// ReadFS 返回关联的纯内存 OperatorReadFS；零值未初始化返回 nil。
func (i *FileFormatImporter) ReadFS() *OperatorReadFS {
	if !i.ok() {
		return nil
	}
	return i.readFS
}

// Format 返回规范小写格式名；零值未初始化返回空字符串。
func (i *FileFormatImporter) Format() string { return i.format }

// LastPath、LastOptions 与 ImportFileCount 返回最近一次有效 ImportFile 调用观测快照。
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

// Import 实现 ports.FormatImporter，从只读流解析资产行；
// 优先使用 SetSyncSourceKey 显式覆盖键，否则当 sourceName 非空时无状态地以 sourceName 作为 SyncSource.SourceKey 与 OriginFile。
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

// ImportFile 实现 ports.FileFormatImporter，从内存 OperatorReadFS 读取根文件并按 opts 决定是否递归展开 include。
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
