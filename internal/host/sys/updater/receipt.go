package updater

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	ReceiptSchemaVersion       = 1
	ReceiptFileName            = "install-receipt.json"
	ReceiptInstallMethodScript = "script"

	maxReceiptBytes int64 = 64 << 10
)

type InstallReceipt struct {
	SchemaVersion    int    `json:"schema_version"`
	InstallMethod    string `json:"install_method"`
	Repo             string `json:"repo"`
	InstallDir       string `json:"install_dir"`
	BinaryPath       string `json:"binary_path"`
	InstalledVersion string `json:"installed_version"`
	InstalledAt      string `json:"installed_at"`
}

func (u *Upgrader) loadMatchingReceipt(resolvedExe, rawExe string) *InstallReceipt {
	rec, err := u.readReceipt()
	if err != nil || rec == nil {
		return nil
	}
	if rec.SchemaVersion != ReceiptSchemaVersion || strings.TrimSpace(rec.InstallMethod) != ReceiptInstallMethodScript {
		return nil
	}
	recBin := strings.TrimSpace(rec.BinaryPath)
	if recBin == "" {
		return nil
	}
	recResolved := recBin
	if phys := u.resolvePathBestEffort(recBin); phys != "" {
		recResolved = phys
	}
	foldCase := u.goos == "windows" || u.goos == "darwin"
	if pathsMatch(recResolved, resolvedExe, foldCase) || pathsMatch(recBin, rawExe, foldCase) || pathsMatch(recBin, resolvedExe, foldCase) {
		return rec
	}
	return nil
}

func (u *Upgrader) readReceipt() (*InstallReceipt, error) {
	if !u.stateDir.IsValid() {
		return nil, ports.ErrNotFound
	}
	dest, err := pathalg.ParseLocalRootedDestFor(ReceiptFileName, ports.LocalPathFlavorOf(u.scopedFS))
	if err != nil {
		return nil, err
	}
	lim, err := ports.NewReadLimits(maxReceiptBytes)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = u.scopedFS.WithRoot(u.stateDir, func(root ports.RootHandle) error {
		data, rErr := root.ReadAllBounded(dest, lim)
		if rErr != nil {
			return rErr
		}
		raw = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	var rec InstallReceipt
	if err := jsonv2.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (u *Upgrader) writeReceipt(rec InstallReceipt) error {
	if err := u.scopedFS.EnsureRoot(u.stateDir, 0o700); err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterReceiptWriteFailed, i18n.BoundStr("path", u.receiptDisplayPath()))
	}
	dest, err := pathalg.ParseLocalRootedDestFor(ReceiptFileName, ports.LocalPathFlavorOf(u.scopedFS))
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterReceiptWriteFailed, i18n.BoundStr("path", u.receiptDisplayPath()))
	}
	raw, err := jsonv2.Marshal(rec, jsonv2.Deterministic(true))
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterReceiptWriteFailed, i18n.BoundStr("path", u.receiptDisplayPath()))
	}
	var buf bytes.Buffer
	buf.Grow(len(raw) + 1)
	_, _ = buf.Write(raw)
	_ = buf.WriteByte('\n')
	payload := buf.Bytes()

	err = u.scopedFS.WithRoot(u.stateDir, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(payload)
			return wErr
		})
	})
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterReceiptWriteFailed, i18n.BoundStr("path", u.receiptDisplayPath()))
	}
	if tightener, ok := u.scopedFS.(ports.PermissionTightener); ok && tightener != nil {
		if tErr := tightener.TightenOwnerOnly(u.stateDir, algebraic.None[pathalg.LocalRootedDest]()); tErr != nil && !errors.Is(tErr, ports.ErrUnsupported) {
			return i18n.Wrap(tErr, i18n.KeyHostUpdaterReceiptWriteFailed, i18n.BoundStr("path", u.receiptDisplayPath()))
		}
		if tErr := tightener.TightenOwnerOnly(u.stateDir, algebraic.Some(dest)); tErr != nil && !errors.Is(tErr, ports.ErrUnsupported) {
			return i18n.Wrap(tErr, i18n.KeyHostUpdaterReceiptWriteFailed, i18n.BoundStr("path", u.receiptDisplayPath()))
		}
	}
	return nil
}

func (u *Upgrader) receiptDisplayPath() string {
	if !u.stateDir.IsValid() {
		return ReceiptFileName
	}
	return filepath.Join(filepath.FromSlash(u.stateDir.String()), ReceiptFileName)
}
