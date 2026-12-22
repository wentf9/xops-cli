// Package tablecodec 提供纯内存、零 OS I/O 的表格文本编码探测转码、CSV 读行与中英文表头规范化解析。
package tablecodec

import (
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	DefaultMaxRecords = 10000
	MaxHeaderScanRows = 10
	MaxColumns        = 128

	MaxXLSXZipEntries = 256
	MaxXLSXEntryBytes = int64(32 << 20)
	MaxXLSXTotalBytes = int64(64 << 20)

	EncodingUTF8    = "utf-8"
	EncodingUTF8BOM = "utf-8-bom"
	EncodingUTF16LE = "utf-16le"
	EncodingUTF16BE = "utf-16be"
	EncodingGB18030 = "gb18030"
)

var (
	ErrInvalidEncoding          = i18n.Sentinel(i18n.KeyHostStoreTableInvalidEncoding)
	ErrInvalidTable             = i18n.Sentinel(i18n.KeyHostStoreInvalidCSV)
	ErrInvalidXLSX              = i18n.Sentinel(i18n.KeyHostStoreTableInvalidXLSX)
	ErrXLSUnsupported           = i18n.Sentinel(i18n.KeyHostStoreTableXLSUnsupported)
	ErrSheetNotFound            = i18n.Sentinel(i18n.KeyHostStoreTableXLSXSheetNotFound)
	ErrPlaintextSecretForbidden = i18n.Sentinel(i18n.KeyHostStorePlaintextSecretForbidden)
	ErrLimitExceeded            = ports.ErrLimitExceeded
)
