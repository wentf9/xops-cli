// Package store 实现本地 YAML 配置存储、双代校验 WAL 传输日志与外部配置导入器。
package store

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	SchemaVersionV2 = 2

	defaultConfigFileName          = "config.yaml"
	defaultJournalDirName          = "journals"
	storeDirPerm                   = fs.FileMode(0o700)
	storeFilePerm                  = fs.FileMode(0o600)
	defaultMaxConfigBytes          = int64(8 << 20)
	maxAllowedConfigBytes          = int64(32 << 20)
	defaultMaxJournalBytes         = int64(16 << 20)
	maxAllowedJournalBytes         = int64(64 << 20)
	defaultMaxImportBytes          = int64(8 << 20)
	maxAllowedImportBytes          = int64(32 << 20)
	maxAllowedOpenSSHTotalBytes    = int64(64 << 20)
	maxAllowedOpenSSHIncludeDepth  = 32
	maxAllowedOpenSSHIncludedFiles = 1024
	defaultMaxCSVRecords           = 10000
	walFrameVersionPrefix          = "v1:"
	walCRC32HexLen                 = 8
	emptyRevisionTokenPrefix       = "v2-0-empty"
	maxDurabilityDetailBytes       = 512
)

var (
	ErrUnsupportedSchemaVersion = i18n.Sentinel(i18n.KeyHostStoreUnsupportedSchema)
	ErrPlaintextSecretForbidden = i18n.Sentinel(i18n.KeyHostStorePlaintextSecretForbidden)
	ErrInvalidCSV               = i18n.Sentinel(i18n.KeyHostStoreInvalidCSV)
	ErrCorruptJournalFrame      = i18n.Sentinel(i18n.KeyHostStoreCorruptJournalFrame)
)

type InventoryStoreSpec struct {
	ScopedFS     ports.ScopedRootFS
	RootDir      pathalg.LocalDir
	ConfigFile   algebraic.Option[pathalg.LocalRootedDest]
	MaxFileBytes int64
	InitialVault *VaultConfigDTO
}

type JournalStoreSpec struct {
	ScopedFS     ports.ScopedRootFS
	RootDir      pathalg.LocalDir
	JournalDir   algebraic.Option[pathalg.LocalRootedDest]
	MaxFileBytes int64
}

type CSVImporterSpec struct {
	MaxImportBytes int64
	DefaultPort    uint16
	ReadFS         ports.OperatorReadFS
}

type XLSXImporterSpec struct {
	MaxImportBytes int64
	DefaultPort    uint16
	ReadFS         ports.OperatorReadFS
}

type OpenSSHImporterSpec struct {
	MaxImportBytes   int64
	LocalIdentity    algebraic.Option[ports.LocalIdentityInfo]
	DefaultUser      algebraic.Option[option.Username]
	ReadFS           ports.OperatorReadFS
	ScopedFS         ports.ScopedRootFS
	HomeDir          string
	IncludeBaseDir   algebraic.Option[pathalg.LocalDir]
	MaxTotalBytes    int64
	MaxIncludeDepth  int
	MaxIncludedFiles int
}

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
			return algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", label))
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
	lr := r
	if maxBytes < math.MaxInt64 {
		lr = io.LimitReader(r, maxBytes+1)
	}
	raw, err := io.ReadAll(lr)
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

func checkLstatDirWithAncestors(root ports.RootHandle, dest pathalg.LocalRootedDest) (bool, error) {
	ancExists, err := checkLstatAncestors(root, dest)
	if err != nil || !ancExists {
		return false, err
	}
	return checkLstatDir(root, dest)
}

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

func sanitizeDurabilityDetail(prefix string, cause error) string {
	raw := prefix
	if cause != nil {
		raw = prefix + ": " + cause.Error()
	}
	valid := strings.ToValidUTF8(raw, " ")
	var b strings.Builder
	b.Grow(min(len(valid), maxDurabilityDetailBytes))
	for _, r := range valid {
		if security.HasForbiddenStrictRune(r) {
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
