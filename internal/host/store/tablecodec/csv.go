package tablecodec

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type CSVReadResult struct {
	Rows       [][]string
	Encoding   string
	Transcoded bool
}

// ReadCSVBytes decodes text encoding and parses non-blank, non-comment CSV records purely in memory.
func ReadCSVBytes(ctx context.Context, raw []byte, maxRows int) (CSVReadResult, error) {
	if ctx == nil {
		return CSVReadResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return CSVReadResult{}, err
	}
	if maxRows <= 0 {
		maxRows = DefaultMaxRecords
	}
	dec, err := DecodeBytes(raw)
	if err != nil {
		return CSVReadResult{}, err
	}
	if dec.Transcoded {
		defer clear(dec.Data)
	}
	cr := csv.NewReader(bytes.NewReader(dec.Data))
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = false

	rows, err := readNonBlankCSVRows(ctx, cr, maxRows)
	if err != nil {
		return CSVReadResult{}, err
	}
	return CSVReadResult{
		Rows:       rows,
		Encoding:   dec.Encoding,
		Transcoded: dec.Transcoded,
	}, nil
}

func readNonBlankCSVRows(ctx context.Context, cr *csv.Reader, maxRows int) ([][]string, error) {
	var rows [][]string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return nil, domi18n.WrapSentinel(ports.ErrCorruptData, domi18n.WrapSentinel(ErrInvalidTable, err))
		}
		if isBlankRow(rec) {
			continue
		}
		if len(rec) > MaxColumns {
			return nil, i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreTableTooManyColumns, i18n.Int("max", MaxColumns))
		}
		if len(rows) >= maxRows {
			return nil, i18n.EF(ErrLimitExceeded, i18n.KeyHostStoreCSVTooManyRows, i18n.Int("max", maxRows))
		}
		rows = append(rows, rec)
	}
}

func isBlankRow(rec []string) bool {
	return !slices.ContainsFunc(rec, func(s string) bool { return strings.TrimSpace(s) != "" })
}
