// Package store 实现 XOps v2 本机配置与传输 WAL 持久化适配器及统一配置导入器
// （ports.InventoryStore、ports.JournalStore、ports.FormatImporter、ports.FileFormatImporter，ADR-006 / ADR-007 / ADR-021）。
//
// 核心工程与安全不变量：
//   - YAML vNext 持久化强制锁定 schema version: 2（100% 零 v1 迁移、读取或兼容垫片代码），
//     解码强制开启 KnownFields(true) 并拒绝多文档尾随垃圾、重复键与非法/零值字段；
//   - 全包持久化 DTO 严禁裸用 time.Duration，所有时长统一使用 core/domain/algebraic.Duration；
//   - 所有磁盘读写与锁协调严格经由 ports.ScopedRootFS + core/osfs 完成，写锁一律加在同目录
//     旁路锁文件 <name>.lock，绝不对数据文件本身加锁后再执行 Root.Rename（兼容 Windows 共享语义）；
//   - 双代 WAL JournalStore 为每条记录附加 CRC32-IEEE 校验并结合 TransferJournalRecord 自校验摘要，
//     单侧损坏严格按世代隔离并保留损坏前有效前缀（PartialRecords），支撑 10 GiB 传输安全恢复；
//   - 全包零裸 os.*、零裸 go 语句、零 init()、零可变包级 var、零 nolint 抑制指令。
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	// SchemaVersionV2 是 XOps v2 YAML vNext 唯一接受的配置版本号（100% 零 v1 兼容）。
	SchemaVersionV2 = 2

	defaultConfigFileName          = "config.yaml"
	defaultJournalDirName          = "journals"
	storeDirPerm                   = fs.FileMode(0o700)
	storeFilePerm                  = fs.FileMode(0o600)
	defaultMaxConfigBytes          = int64(8 << 20)  // 默认配置单文件读取上限 8 MiB
	maxAllowedConfigBytes          = int64(32 << 20) // 配置读取硬上限 32 MiB
	defaultMaxJournalBytes         = int64(16 << 20) // 默认单世代 WAL 文件读取上限 16 MiB
	maxAllowedJournalBytes         = int64(64 << 20) // 单世代 WAL 文件硬上限 64 MiB
	defaultMaxImportBytes          = int64(8 << 20)  // 默认导入流读取上限 8 MiB
	maxAllowedImportBytes          = int64(32 << 20) // 导入流与单文件读取硬上限 32 MiB
	maxAllowedOpenSSHTotalBytes    = int64(64 << 20) // OpenSSH 递归 Include 累计读取硬上限 64 MiB
	maxAllowedOpenSSHIncludeDepth  = 32              // OpenSSH 递归 Include 最大深度硬上限
	maxAllowedOpenSSHIncludedFiles = 1024            // OpenSSH 单次展开最大文件数硬上限
	defaultMaxCSVRecords           = 10000           // 单次 CSV 导入最大记录行数上限
	walFrameVersionPrefix          = "v1:"
	walCRC32HexLen                 = 8
	emptyRevisionTokenPrefix       = "v2-0-empty"
	maxDurabilityDetailBytes       = 512
	maxInventoryIDBytes            = 128
)

// 本包导出的规范化哨兵错误，供调用方与诊断层以 errors.Is 精确区分配置/WAL/导入故障。
var (
	// ErrUnsupportedSchemaVersion 表示配置文件缺失 version 字段或版本不是唯一合法的 version: 2。
	ErrUnsupportedSchemaVersion = i18n.Sentinel(i18n.KeyHostStoreUnsupportedSchema)
	// ErrPlaintextSecretForbidden 表示输入中出现严禁持久化的明文密码/机密列或字段（ADR-006）。
	ErrPlaintextSecretForbidden = i18n.Sentinel(i18n.KeyHostStorePlaintextSecretForbidden)
	// ErrInvalidCSV 表示 CSV 导入流格式非法、列结构错误或缺失有效记录。
	ErrInvalidCSV = i18n.Sentinel(i18n.KeyHostStoreInvalidCSV)
	// ErrCorruptJournalFrame 表示 WAL 单行帧头、CRC32 校验和或载荷完整性校验失败。
	ErrCorruptJournalFrame = i18n.Sentinel(i18n.KeyHostStoreCorruptJournalFrame)
)

// InventoryStoreSpec 是构造 YAMLInventoryStore（ports.InventoryStore）的显式入参规格。
type InventoryStoreSpec struct {
	// ScopedFS 为必选沙箱文件系统端口（生产注入 osfs.NewScopedRootFS()）。
	ScopedFS ports.ScopedRootFS
	// RootDir 为必选私有状态根目录（通常为 ~/.xops）。
	RootDir pathalg.LocalDir
	// ConfigFile 可选覆盖配置文件相对路径（默认 "config.yaml"）。
	ConfigFile algebraic.Option[pathalg.LocalRootedDest]
	// MaxFileBytes 限制配置文件读取上限（0 使用默认 8 MiB，负数或超过硬上限失败关闭）。
	MaxFileBytes int64
}

// JournalStoreSpec 是构造 WALJournalStore（ports.JournalStore）的显式入参规格。
type JournalStoreSpec struct {
	// ScopedFS 为必选沙箱文件系统端口。
	ScopedFS ports.ScopedRootFS
	// RootDir 为必选私有状态根目录（通常为 ~/.xops）。
	RootDir pathalg.LocalDir
	// JournalDir 可选覆盖 WAL 子目录相对路径（默认 "journals"）。
	JournalDir algebraic.Option[pathalg.LocalRootedDest]
	// MaxFileBytes 限制单个世代 WAL 文件读取上限（0 使用默认 16 MiB，负数或超过硬上限失败关闭）。
	MaxFileBytes int64
}

// CSVImporterSpec 是构造 CSVImporter（ports.FileFormatImporter）的显式入参规格（ADR-006 / ADR-021 §5.5 / R-B9）。
// ImportFile 的符号链接策略统一由单次请求的 ports.FileImportOptions.SymlinkPolicy() 控制（零值最严 SymlinkReject），构造期不设静态策略。
type CSVImporterSpec struct {
	// MaxImportBytes 限制单次导入流或本地 CSV 文件最大读取字节数（0 使用默认 8 MiB，负数或超上限失败关闭）。
	MaxImportBytes int64
	// DefaultPort 为 CSV 省略端口列时的默认端口（0 使用 22）。
	DefaultPort uint16
	// ReadFS 可选注入操作员本地只读文件端口（仅 CLI 模式注入以启用 ImportFile；未注入时 ImportFile 返回 ports.ErrUnsupported）。
	ReadFS ports.OperatorReadFS
}

// OpenSSHImporterSpec 是构造 OpenSSHImporter（ports.FileFormatImporter）的显式入参规格（ADR-021 §5.5 / R-B9）。
// ImportFile 的符号链接策略统一由单次请求的 ports.FileImportOptions.SymlinkPolicy() 控制并透传至根文件及全部递归 Include 文件，构造期不设静态策略。
type OpenSSHImporterSpec struct {
	// MaxImportBytes 限制流式导入及离线单文件最大读取字节数（0 分别使用流默认 8 MiB / 文件默认 4 MiB，负数或超上限失败关闭）。
	MaxImportBytes int64
	// LocalIdentity 可选提供本机身份信息以供 Match user / localuser 求值、HomeDir 回退与缺省用户名回退。
	LocalIdentity algebraic.Option[ports.LocalIdentityInfo]
	// DefaultUser 可选提供当 OpenSSH Host 块未显式声明 User 时的回退用户名。
	DefaultUser algebraic.Option[option.Username]
	// ReadFS 可选注入操作员本地只读文件端口（仅 CLI 模式注入以启用 ImportFile；MCP 模式须为 nil）。
	ReadFS ports.OperatorReadFS
	// ScopedFS 可选注入沙箱目录端口，供 ImportFile 开启 FollowIncludes 展开通配符 Include 时安全枚举目录。
	ScopedFS ports.ScopedRootFS
	// HomeDir 可选覆盖展开 Include 中 ~/ 前缀的主目录路径（留空时回退至 LocalIdentity.HomeDir()）。
	HomeDir string
	// IncludeBaseDir 可选覆盖相对 Include 路径的解析基准目录（未提供时回退至根文件路径所在目录）。
	IncludeBaseDir algebraic.Option[pathalg.LocalDir]
	// MaxTotalBytes 可选限制 ImportFile 跨根文件及全部 Include 文件累计读取总字节数（0 使用 openssh 默认值，硬上限 64 MiB）。
	MaxTotalBytes int64
	// MaxIncludeDepth 可选限制 ImportFile 递归 Include 最大嵌套深度（0 使用 openssh 默认值，硬上限 32）。
	MaxIncludeDepth int
	// MaxIncludedFiles 可选限制 ImportFile 单次展开最多加载的文件总数（0 使用 openssh 默认值，硬上限 1024）。
	MaxIncludedFiles int
}

func zeroVal[T any]() (z T) { return z }

func checkCtxReady(ctx context.Context, valid bool, name string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", name))
	}
	return nil
}

func normalizeBoundedLimit(val, defVal, maxVal int64, label string) (int64, error) {
	if val == 0 {
		return defVal, nil
	}
	if val < 0 || val > maxVal {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange, i18n.Str("field", label), i18n.Int64("value", val), i18n.Int64("max", maxVal))
	}
	return val, nil
}

func resolveRootedPath(opt algebraic.Option[pathalg.LocalRootedDest], defRel, label string) (pathalg.LocalRootedDest, error) {
	if d, ok := opt.Get(); ok {
		if !d.IsValid() {
			return zeroVal[pathalg.LocalRootedDest](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", label))
		}
		return d, nil
	}
	return pathalg.ParseLocalRootedDest(defRel)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func readBoundedStream(r io.Reader, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", maxBytes))
	}
	return raw, nil
}

func mapSliceErr[S, D any](in []S, fn func(S) (D, error)) ([]D, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]D, len(in))
	for i, s := range in {
		v, err := fn(s)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// checkLstatDir 使用 Lstat 校验沙箱内目录对象，严格拦截悬空/存活符号链接与非常规目录，绝不静默误判为 ErrNotFound。
func checkLstatDir(root ports.RootHandle, dest pathalg.LocalRootedDest) (bool, error) {
	info, err := root.Lstat(dest)
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.IsSymlink() {
		return false, i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", dest.String()))
	}
	if !info.IsDir() {
		return false, i18n.EF(ports.ErrNotRegularFile, i18n.KeyHostPathNotDir, i18n.BoundStr("path", dest.String()))
	}
	return true, nil
}

// checkLstatRegular 使用 Lstat 校验沙箱内常规文件对象，严格拦截悬空/存活符号链接与非常规对象。
func checkLstatRegular(root ports.RootHandle, dest pathalg.LocalRootedDest) (bool, error) {
	info, err := root.Lstat(dest)
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.IsSymlink() {
		return false, i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", dest.String()))
	}
	if !info.IsRegular() {
		return false, i18n.EF(ports.ErrNotRegularFile, i18n.KeyHostPathNotRegular, i18n.BoundStr("path", dest.String()))
	}
	return true, nil
}

// checkLstatDirWithAncestors 自顶向下逐级以 Lstat 校验目标目录及其全部祖先分量，
// 确保自定义多段目录（如 nested/journals）任一祖先为悬空/存活符号链接时失败关闭返回 ports.ErrSymlinkRejected。
func checkLstatDirWithAncestors(root ports.RootHandle, dest pathalg.LocalRootedDest) (bool, error) {
	ancExists, err := checkLstatAncestors(root, dest)
	if err != nil || !ancExists {
		return false, err
	}
	return checkLstatDir(root, dest)
}

// checkLstatAncestors 自顶向下逐级以 Lstat 校验目标路径的全部父目录分量，确保任一级符号链接均失败关闭。
func checkLstatAncestors(root ports.RootHandle, dest pathalg.LocalRootedDest) (bool, error) {
	parts := strings.Split(dest.String(), "/")
	if len(parts) <= 1 {
		return true, nil
	}
	cur, err := pathalg.ParseLocalRootedDest(parts[0])
	if err != nil {
		return false, err
	}
	for i := 0; i < len(parts)-1; i++ {
		if i > 0 {
			cur, err = cur.JoinComponent(parts[i])
			if err != nil {
				return false, err
			}
		}
		exists, cErr := checkLstatDir(root, cur)
		if cErr != nil || !exists {
			return false, cErr
		}
	}
	return true, nil
}

// sanitizeDurabilityDetail 将底层 OS/多行 errors.Join 错误文本规范化为满足 ports.DurabilityOutcome
// 单行无控制/Bidi 字符且 <= 512 UTF-8 字节的安全摘要，确保 INV-F3 分类永不因错误文本退化为零值。
func sanitizeDurabilityDetail(prefix string, cause error) string {
	raw := prefix
	if cause != nil {
		raw = prefix + ": " + cause.Error()
	}
	valid := strings.ToValidUTF8(raw, " ")
	var b strings.Builder
	b.Grow(min(len(valid), maxDurabilityDetailBytes))
	for _, r := range valid {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxDurabilityDetailBytes {
			break
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return prefix
	}
	return out
}

// deriveScopedEntityID 为导入节点派生符合 inventory maxIDLen(128) 上限的确定性 HostID / IdentityID，
// 超长 NodeID 按 UTF-8 边界截断并附加 16 位 SHA-256 摘要后缀，确保零溢出且抗碰撞。
func deriveScopedEntityID(prefix string, nid inventory.NodeID) string {
	raw := nid.String()
	full := prefix + raw
	if len(full) <= maxInventoryIDBytes {
		return full
	}
	sum := sha256.Sum256([]byte(raw))
	suffix := "-" + hex.EncodeToString(sum[:8])
	keep := maxInventoryIDBytes - len(prefix) - len(suffix)
	return prefix + truncateUTF8Bytes(raw, keep) + suffix
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for idx, r := range s {
		rl := utf8.RuneLen(r)
		if idx+rl > maxBytes {
			break
		}
		n = idx + rl
	}
	return s[:n]
}
