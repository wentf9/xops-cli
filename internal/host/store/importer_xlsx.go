package store

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/tablecodec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const xlsxFormatName = "xlsx"

//xops:opaque
//xops:failclosed
type XLSXImporter struct {
	maxImportBytes int64
	defaultPort    uint16
	readFS         ports.OperatorReadFS
	valid          bool
}

func NewXLSXImporter(spec XLSXImporterSpec) (*XLSXImporter, error) {
	maxBytes, err := normalizeBoundedLimit(spec.MaxImportBytes, defaultMaxImportBytes, maxAllowedImportBytes, "MaxImportBytes")
	if err != nil {
		return nil, err
	}
	defPort := spec.DefaultPort
	if defPort == 0 {
		defPort = netaddr.DefaultSSHPort
	}
	return &XLSXImporter{
		maxImportBytes: maxBytes,
		defaultPort:    defPort,
		readFS:         spec.ReadFS,
		valid:          true,
	}, nil
}

func (i *XLSXImporter) Format() string { return xlsxFormatName }

func (i *XLSXImporter) Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error) {
	return i.ImportWithOptions(ctx, sourceName, r, ports.DefaultTabularImportOptions())
}

func (i *XLSXImporter) ImportWithOptions(
	ctx context.Context,
	sourceName string,
	r io.Reader,
	tabOpts ports.TabularImportOptions,
) (inventory.ImportBundle, error) {
	if err := checkCtxReady(ctx, i != nil && i.valid, "XLSXImporter"); err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	if r == nil {
		return algebraic.Zero[inventory.ImportBundle](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "r"))
	}
	if !tabOpts.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "tabular_import_options"))
	}
	syncKey, err := resolveStreamSyncSourceKey(xlsxFormatName, sourceName)
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	raw, err := readBoundedStream(r, i.maxImportBytes)
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	return i.parseXLSXBytes(ctx, raw, syncKey, syncKey, tabOpts)
}

func (i *XLSXImporter) ImportFile(
	ctx context.Context,
	path pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
) (inventory.ImportBundle, error) {
	return i.ImportFileWithOptions(ctx, path, opts, ports.DefaultTabularImportOptions())
}

func (i *XLSXImporter) ImportFileWithOptions(
	ctx context.Context,
	path pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
	tabOpts ports.TabularImportOptions,
) (inventory.ImportBundle, error) {
	if err := validateImportFileArgs(ctx, i != nil && i.valid, "XLSXImporter", xlsxFormatName, i.readFS, path, opts); err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	if !tabOpts.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "tabular_import_options"))
	}
	raw, err := readBoundedOperatorFile(ctx, i.readFS, path, opts.SymlinkPolicy(), i.maxImportBytes)
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	syncKey := resolveFileSyncSourceKey(path, opts)
	return i.parseXLSXBytes(ctx, raw, syncKey, path.String(), tabOpts)
}

func (i *XLSXImporter) parseXLSXBytes(
	ctx context.Context,
	raw []byte,
	syncKey, originFile string,
	tabOpts ports.TabularImportOptions,
) (inventory.ImportBundle, error) {
	parsed, err := tablecodec.ReadXLSXBytes(ctx, raw, tabOpts.Sheet(), defaultMaxCSVRecords)
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), mapTableCodecErr(err)
	}
	if len(parsed.Rows) == 0 {
		return algebraic.Zero[inventory.ImportBundle](), domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrInvalidCSV, i18n.KeyHostStoreCSVEmpty))
	}
	cols, dataRows, err := tablecodec.ScanHeaderRow(parsed.Rows, tablecodec.ColumnOptions{
		IgnoreUnknownColumns: tabOpts.IgnoreUnknownColumns(),
		ColumnMap:            tabOpts.ColumnMap(),
	})
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), mapTableCodecErr(err)
	}
	if len(dataRows) == 0 {
		return algebraic.Zero[inventory.ImportBundle](), domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrInvalidCSV, i18n.KeyHostStoreCSVEmpty))
	}
	return buildBundleFromTable(tableBundleInput{
		format:        xlsxFormatName,
		cols:          cols,
		rows:          dataRows,
		selectedSheet: parsed.SelectedSheet,
		otherSheets:   parsed.OtherNonEmptySheets,
		defaultPort:   i.defaultPort,
		syncKey:       syncKey,
		originFile:    originFile,
		tabOpts:       tabOpts,
	})
}
