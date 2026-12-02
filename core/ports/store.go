package ports

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// InventoryStore 定义本地资产配置的原子加载与 CAS 持久化出站端口（INV-F1 / INV-F3）。
type InventoryStore interface {
	Load(ctx context.Context) (InventorySnapshot, error)
	CommitCAS(ctx context.Context, expected Revision, next inventory.Graph) (DurabilityOutcome, error)
}

// JournalStore 定义可恢复分片文件传输（最高 10 GiB）双代（active/staging）WAL/Journal 持久化出站端口（P3-T3 <-> P4-T3）。
//   - Append 按 (TransferID, Generation) 分代追加；
//   - Load 按 (Generation 升序, Seq 升序) 确定性返回全部保留记录，任一代损坏则返回 ErrCorruptData；
//   - LoadGenerations 按 Generation 升序返回逐代隔离快照（损坏代 Corrupt()==true/Records()==nil，经 PartialRecords() 保留损坏前有效前缀）；严禁盲目丢弃损坏高世代回退低世代（前缀含 CommitStarted/Committed 须停于 TransferUncertainCommit，高世代空前缀须失败关闭）；
//   - PruneGeneration 仅移除指定 (transferID, generation)，若无剩余世代则 transferID 移出 ListActive。
type JournalStore interface {
	Append(ctx context.Context, record fsm.TransferJournalRecord) error
	Load(ctx context.Context, transferID security.OperationID) ([]fsm.TransferJournalRecord, error)
	LoadGenerations(ctx context.Context, transferID security.OperationID) ([]JournalGenerationSnapshot, error)
	PruneGeneration(ctx context.Context, transferID security.OperationID, generation uint64) error
	ListActive(ctx context.Context) ([]security.OperationID, error)
	Delete(ctx context.Context, transferID security.OperationID) error
}

// FormatImporter 定义配置导入层的格式无关扩展端口（ADR-006，如 openssh / csv，100% 零 v1 代码）。
type FormatImporter interface {
	Format() string
	Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error)
}

// FileFormatImporter 是 FormatImporter 的具名可选扩展接口（ADR-021 §5.5），
// 面向需要读取操作员本地只读文件并按需展开递归 Include 的离线导入器（如 CLI 模式下的 OpenSSHImporter）；
// 严禁匿名接口断言（noimplicit），MCP 沙箱装配时须剥离该能力或显式返回 ErrUnsupported。
type FileFormatImporter interface {
	FormatImporter
	ImportFile(ctx context.Context, path pathalg.LocalSourcePath, opts FileImportOptions) (inventory.ImportBundle, error)
}

// ImportFromFile 优先委托 FileFormatImporter.ImportFile 执行离线本地文件导入；
// 显式拦截 nil ctx（返回 ErrNilContext）、nil imp、无效 path 或无效 opts（返回 ErrInvalidArgument）；
// 未实现 FileFormatImporter 的纯流导入器（含 MCP 沙箱剥离后的实例）严格失败关闭返回 ErrUnsupported。
func ImportFromFile(
	ctx context.Context,
	imp FormatImporter,
	path pathalg.LocalSourcePath,
	opts FileImportOptions,
) (inventory.ImportBundle, error) {
	if ctx == nil {
		return pc.Zero[inventory.ImportBundle](), ErrNilContext
	}
	if imp == nil {
		return pc.Zero[inventory.ImportBundle](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "format_importer"))
	}
	if !path.IsValid() {
		return pc.Zero[inventory.ImportBundle](), pc.FieldErr(ErrInvalidArgument, "path")
	}
	if !opts.IsValid() {
		return pc.Zero[inventory.ImportBundle](), pc.FieldErr(ErrInvalidArgument, "file_import_options")
	}
	if fi, ok := imp.(FileFormatImporter); ok {
		return fi.ImportFile(ctx, path, opts)
	}
	return pc.Zero[inventory.ImportBundle](), ErrUnsupported
}
