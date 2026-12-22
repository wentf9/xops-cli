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

const csvFormatName = "csv"

var _ ports.PasswordEnrollFormatImporter = (*CSVImporter)(nil)

//xops:opaque
//xops:failclosed
type CSVImporter struct {
	maxImportBytes int64
	defaultPort    uint16
	readFS         ports.OperatorReadFS
	valid          bool
}

func NewCSVImporter(spec CSVImporterSpec) (*CSVImporter, error) {
	maxBytes, err := normalizeBoundedLimit(spec.MaxImportBytes, defaultMaxImportBytes, maxAllowedImportBytes, "MaxImportBytes")
	if err != nil {
		return nil, err
	}
	defPort := spec.DefaultPort
	if defPort == 0 {
		defPort = netaddr.DefaultSSHPort
	}
	return &CSVImporter{
		maxImportBytes: maxBytes,
		defaultPort:    defPort,
		readFS:         spec.ReadFS,
		valid:          true,
	}, nil
}

func (i *CSVImporter) Format() string { return csvFormatName }

func (i *CSVImporter) Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error) {
	return i.ImportWithOptions(ctx, sourceName, r, ports.DefaultTabularImportOptions())
}

func (i *CSVImporter) ImportWithOptions(
	ctx context.Context,
	sourceName string,
	r io.Reader,
	tabOpts ports.TabularImportOptions,
) (inventory.ImportBundle, error) {
	if err := checkCtxReady(ctx, i != nil && i.valid, "CSVImporter"); err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	if r == nil {
		return algebraic.Zero[inventory.ImportBundle](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "r"))
	}
	if !tabOpts.IsValid() {
		return algebraic.Zero[inventory.ImportBundle](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "tabular_import_options"))
	}
	syncKey, err := resolveStreamSyncSourceKey(csvFormatName, sourceName)
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	raw, err := readBoundedStream(r, i.maxImportBytes)
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	return i.parseCSVBytes(ctx, raw, syncKey, syncKey, tabOpts)
}

func (i *CSVImporter) ImportFile(
	ctx context.Context,
	path pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
) (inventory.ImportBundle, error) {
	return i.ImportFileWithOptions(ctx, path, opts, ports.DefaultTabularImportOptions())
}

func (i *CSVImporter) ImportFileWithOptions(
	ctx context.Context,
	path pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
	tabOpts ports.TabularImportOptions,
) (inventory.ImportBundle, error) {
	if err := validateImportFileArgs(ctx, i != nil && i.valid, "CSVImporter", csvFormatName, i.readFS, path, opts); err != nil {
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
	return i.parseCSVBytes(ctx, raw, syncKey, path.String(), tabOpts)
}

func (i *CSVImporter) ImportWithPasswordEnroll(
	ctx context.Context,
	sourceName string,
	r io.Reader,
	tabOpts ports.TabularImportOptions,
) (ports.PasswordEnrollmentPayload, error) {
	if err := checkCtxReady(ctx, i != nil && i.valid, "CSVImporter"); err != nil {
		return ports.PasswordEnrollmentPayload{}, err
	}
	if r == nil {
		return ports.PasswordEnrollmentPayload{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "r"))
	}
	if !tabOpts.IsValid() {
		return ports.PasswordEnrollmentPayload{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "tabular_import_options"))
	}
	syncKey, err := resolveStreamSyncSourceKey(csvFormatName, sourceName)
	if err != nil {
		return ports.PasswordEnrollmentPayload{}, err
	}
	raw, err := readBoundedStream(r, i.maxImportBytes)
	if err != nil {
		return ports.PasswordEnrollmentPayload{}, err
	}
	defer clear(raw)
	return i.parseCSVBytesEnroll(ctx, raw, syncKey, syncKey, tabOpts)
}

func (i *CSVImporter) ImportFileWithPasswordEnroll(
	ctx context.Context,
	path pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
	tabOpts ports.TabularImportOptions,
) (ports.PasswordEnrollmentPayload, error) {
	if err := validateImportFileArgs(ctx, i != nil && i.valid, "CSVImporter", csvFormatName, i.readFS, path, opts); err != nil {
		return ports.PasswordEnrollmentPayload{}, err
	}
	if !tabOpts.IsValid() {
		return ports.PasswordEnrollmentPayload{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "tabular_import_options"))
	}
	raw, err := readBoundedOperatorFile(ctx, i.readFS, path, opts.SymlinkPolicy(), i.maxImportBytes)
	if err != nil {
		return ports.PasswordEnrollmentPayload{}, err
	}
	defer clear(raw)
	syncKey := resolveFileSyncSourceKey(path, opts)
	return i.parseCSVBytesEnroll(ctx, raw, syncKey, path.String(), tabOpts)
}

func (i *CSVImporter) parseCSVBytes(
	ctx context.Context,
	raw []byte,
	syncKey, originFile string,
	tabOpts ports.TabularImportOptions,
) (inventory.ImportBundle, error) {
	in, err := i.prepareCSVTableInput(ctx, raw, syncKey, originFile, tabOpts, false)
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), err
	}
	return buildBundleFromTable(in)
}

func (i *CSVImporter) parseCSVBytesEnroll(
	ctx context.Context,
	raw []byte,
	syncKey, originFile string,
	tabOpts ports.TabularImportOptions,
) (ports.PasswordEnrollmentPayload, error) {
	in, err := i.prepareCSVTableInput(ctx, raw, syncKey, originFile, tabOpts, true)
	if err != nil {
		return ports.PasswordEnrollmentPayload{}, err
	}
	return buildEnrollmentPayloadFromTable(in)
}

func (i *CSVImporter) prepareCSVTableInput(
	ctx context.Context,
	raw []byte,
	syncKey, originFile string,
	tabOpts ports.TabularImportOptions,
	allowPassword bool,
) (tableBundleInput, error) {
	parsed, err := tablecodec.ReadCSVBytes(ctx, raw, defaultMaxCSVRecords)
	if err != nil {
		return tableBundleInput{}, mapTableCodecErr(err)
	}
	if len(parsed.Rows) == 0 {
		return tableBundleInput{}, domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrInvalidCSV, i18n.KeyHostStoreCSVEmpty))
	}
	cols, dataRows, err := tablecodec.ScanHeaderRow(parsed.Rows, tablecodec.ColumnOptions{
		IgnoreUnknownColumns: tabOpts.IgnoreUnknownColumns(),
		ColumnMap:            tabOpts.ColumnMap(),
		AllowPasswordColumn:  allowPassword,
	})
	if err != nil {
		return tableBundleInput{}, mapTableCodecErr(err)
	}
	if len(dataRows) == 0 {
		return tableBundleInput{}, domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrInvalidCSV, i18n.KeyHostStoreCSVEmpty))
	}
	return tableBundleInput{
		format:      csvFormatName,
		cols:        cols,
		rows:        dataRows,
		encoding:    parsed.Encoding,
		transcoded:  parsed.Transcoded,
		defaultPort: i.defaultPort,
		syncKey:     syncKey,
		originFile:  originFile,
		tabOpts:     tabOpts,
	}, nil
}
