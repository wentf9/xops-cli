package tablecodec_test

import (
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/tablecodec"
)

func TestScanHeaderRow_AllowPasswordColumnAndAlwaysForbidden(t *testing.T) {
	defer goleak.VerifyNone(t)

	opts := tablecodec.ColumnOptions{AllowPasswordColumn: true}
	for _, col := range []string{"password", "passwd", "pass", "密码", "口令", "登录密码"} {
		cols, data, err := tablecodec.ScanHeaderRow(
			[][]string{
				{"name", "host", "user", col},
				{"web-1", "192.0.2.10", "ops", "  s3cr3t  "},
			},
			opts,
		)
		if err != nil {
			t.Fatalf("AllowPasswordColumn=true rejected %q: %v", col, err)
		}
		if !cols.HasHeader || cols.Password != 3 || len(data) != 1 {
			t.Fatalf("unexpected cols for %q: %+v data=%d", col, cols, len(data))
		}
		if got := tablecodec.RawCell(data[0], cols.Password); got != "  s3cr3t  " {
			t.Fatalf("RawCell must preserve edge spaces for %q, got %q", col, got)
		}
		if got := tablecodec.RawCell(data[0], 99); got != "" {
			t.Fatalf("RawCell out of range must return empty, got %q", got)
		}
	}

	mappedOpts := tablecodec.ColumnOptions{
		AllowPasswordColumn: true,
		ColumnMap:           map[string]string{"root密码": "password"},
	}
	colsMap, _, err := tablecodec.ScanHeaderRow(
		[][]string{
			{"host", "user", "root密码"},
			{"192.0.2.10", "root", "pw"},
		},
		mappedOpts,
	)
	if err != nil || colsMap.Password != 2 {
		t.Fatalf("ColumnMap root密码=password failed: cols=%+v err=%v", colsMap, err)
	}

	if _, _, err := tablecodec.ScanHeaderRow(
		[][]string{{"host", "user", "password", "密码"}},
		opts,
	); !errors.Is(err, tablecodec.ErrInvalidTable) {
		t.Fatalf("duplicate password columns must fail, got %v", err)
	}
	if _, _, err := tablecodec.ScanHeaderRow(
		[][]string{{"host", "user", "password", "root密码"}},
		mappedOpts,
	); !errors.Is(err, tablecodec.ErrInvalidTable) {
		t.Fatalf("mapped duplicate password column must fail, got %v", err)
	}

	if _, err := tablecodec.NormalizeColumnMapWithOptions(map[string]string{"password": "description"}, opts); !errors.Is(err, tablecodec.ErrPlaintextSecretForbidden) {
		t.Fatalf("remapping password to non-password must fail even with AllowPasswordColumn, got %v", err)
	}
	if _, err := tablecodec.NormalizeColumnMapWithOptions(map[string]string{"password": "密码"}, opts); err != nil {
		t.Fatalf("remapping controlled password to controlled password should succeed, got %v", err)
	}

	alwaysForbidden := []string{
		"passphrase", "secret", "token", "private_key", "key_content",
		"totp_secret", "sudo_password", "privilege_password", "私钥内容",
	}
	for _, col := range alwaysForbidden {
		_, _, fErr := tablecodec.ScanHeaderRow(
			[][]string{{"host", "user", "password", col}},
			tablecodec.ColumnOptions{AllowPasswordColumn: true, IgnoreUnknownColumns: true},
		)
		if !errors.Is(fErr, tablecodec.ErrPlaintextSecretForbidden) || !errors.Is(fErr, ports.ErrInvalidArgument) {
			t.Fatalf("always-forbidden column %q bypassed AllowPasswordColumn+IgnoreUnknownColumns: %v", col, fErr)
		}
		if _, err := tablecodec.NormalizeColumnMapWithOptions(map[string]string{col: "description"}, opts); !errors.Is(err, tablecodec.ErrPlaintextSecretForbidden) {
			t.Fatalf("always-forbidden source %q allowed in ColumnMapWithOptions: %v", col, err)
		}
		if _, err := tablecodec.NormalizeColumnMapWithOptions(map[string]string{"custom": col}, opts); !errors.Is(err, tablecodec.ErrPlaintextSecretForbidden) {
			t.Fatalf("always-forbidden target %q allowed in ColumnMapWithOptions: %v", col, err)
		}
	}

	// Default mode without AllowPasswordColumn still rejects controlled password columns.
	if _, _, err := tablecodec.ScanHeaderRow(
		[][]string{{"host", "user", "password"}},
		tablecodec.ColumnOptions{IgnoreUnknownColumns: true},
	); !errors.Is(err, tablecodec.ErrPlaintextSecretForbidden) {
		t.Fatalf("default mode must reject password column, got %v", err)
	}
}
