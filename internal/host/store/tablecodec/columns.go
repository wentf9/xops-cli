package tablecodec

import (
	"errors"
	"maps"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ColumnOptions struct {
	IgnoreUnknownColumns bool
	ColumnMap            map[string]string
	AllowPasswordColumn  bool
}

type ColumnMap struct {
	HasHeader           bool
	HeaderLen           int
	Name                int
	Host                int
	Port                int
	User                int
	AuthKind            int
	Identity            int
	Profiles            int
	PasswordRef         int
	Password            int
	KeyPath             int
	CertPath            int
	ProxyJump           int
	Aliases             int
	Tags                int
	Description         int
	IgnoredColumns      []string
	SkippedPreambleRows int
}

type columnSpec struct {
	names []string
	slot  func(*ColumnMap) *int
}

func columnSpecs() []columnSpec {
	return []columnSpec{
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasName), slot: func(c *ColumnMap) *int { return &c.Name }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasHost), slot: func(c *ColumnMap) *int { return &c.Host }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasPort), slot: func(c *ColumnMap) *int { return &c.Port }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasUser), slot: func(c *ColumnMap) *int { return &c.User }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasAuthKind), slot: func(c *ColumnMap) *int { return &c.AuthKind }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasIdentity), slot: func(c *ColumnMap) *int { return &c.Identity }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasProfiles), slot: func(c *ColumnMap) *int { return &c.Profiles }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasPasswordRef), slot: func(c *ColumnMap) *int { return &c.PasswordRef }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasKeyPath), slot: func(c *ColumnMap) *int { return &c.KeyPath }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasCertPath), slot: func(c *ColumnMap) *int { return &c.CertPath }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasProxyJump), slot: func(c *ColumnMap) *int { return &c.ProxyJump }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasAliases), slot: func(c *ColumnMap) *int { return &c.Aliases }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasTags), slot: func(c *ColumnMap) *int { return &c.Tags }},
		{names: i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasDescription), slot: func(c *ColumnMap) *int { return &c.Description }},
	}
}

func controlledPasswordColumns() []string {
	return i18n.TableForbiddenPasswordColumns()
}

func alwaysForbiddenSecretColumns() []string {
	return i18n.TableForbiddenAlwaysColumns()
}

func DefaultHeaderlessColumns() ColumnMap {
	return ColumnMap{
		Name: 0, Host: 1, Port: 2, User: 3,
		AuthKind: -1, Identity: -1, Profiles: -1, PasswordRef: -1, Password: -1,
		KeyPath: -1, CertPath: -1, ProxyJump: -1, Aliases: -1, Tags: -1, Description: -1,
	}
}

func newHeaderColumnMap(headerLen int) ColumnMap {
	return ColumnMap{
		HasHeader: true,
		HeaderLen: headerLen,
		Name:      -1, Host: -1, Port: -1, User: -1,
		AuthKind: -1, Identity: -1, Profiles: -1, PasswordRef: -1, Password: -1,
		KeyPath: -1, CertPath: -1, ProxyJump: -1, Aliases: -1, Tags: -1, Description: -1,
	}
}

func NormalizeHeader(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func IsControlledPasswordColumn(key string) bool {
	return slices.Contains(controlledPasswordColumns(), key)
}

func IsAlwaysForbiddenSecretColumn(key string) bool {
	return slices.Contains(alwaysForbiddenSecretColumns(), key)
}

func IsForbiddenSecretColumn(key string) bool {
	return IsAlwaysForbiddenSecretColumn(key) || IsControlledPasswordColumn(key)
}

func IsKnownHeaderColumn(key string) bool {
	_, ok := lookupColumnSpec(key)
	return ok
}

func lookupColumnSpec(key string) (columnSpec, bool) {
	for _, spec := range columnSpecs() {
		if slices.Contains(spec.names, key) {
			return spec, true
		}
	}
	return columnSpec{}, false
}

// NormalizeColumnMap validates and lowercases user-supplied source=target column mappings.
// Forbidden secret columns can never be remapped away or used as mapping targets.
func NormalizeColumnMap(raw map[string]string) (map[string]string, error) {
	return normalizeColumnMapWithOptions(raw, false)
}

// NormalizeColumnMapWithOptions validates source=target mappings while honoring opts.AllowPasswordColumn.
// Always-forbidden secret columns are rejected regardless of opts, and controlled password columns
// can never be remapped to a non-password column.
func NormalizeColumnMapWithOptions(raw map[string]string, opts ColumnOptions) (map[string]string, error) {
	return normalizeColumnMapWithOptions(raw, opts.AllowPasswordColumn)
}

func normalizeColumnMapWithOptions(raw map[string]string, allowPassword bool) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(raw))
	pwCanon := i18n.TableColumnCanonical(i18n.KeyHostStoreTableAliasForbiddenPassword)
	for _, srcRaw := range slices.Sorted(maps.Keys(raw)) {
		dstRaw := raw[srcRaw]
		src := NormalizeHeader(srcRaw)
		dst := NormalizeHeader(dstRaw)
		mapping := srcRaw + "=" + dstRaw
		if src == "" || dst == "" {
			return nil, invalidColumnMapErr(mapping)
		}
		normDst, err := validateColumnMapPair(src, srcRaw, dst, dstRaw, allowPassword, mapping, pwCanon)
		if err != nil {
			return nil, err
		}
		if _, dup := out[src]; dup {
			return nil, invalidColumnMapErr(mapping)
		}
		out[src] = normDst
	}
	return out, nil
}

func validateColumnMapPair(src, srcRaw, dst, dstRaw string, allowPassword bool, mapping, pwCanon string) (string, error) {
	if IsAlwaysForbiddenSecretColumn(src) {
		return "", rejectForbiddenColumn(src, srcRaw)
	}
	if IsAlwaysForbiddenSecretColumn(dst) {
		return "", rejectForbiddenColumn(dst, dstRaw)
	}
	srcIsPW := IsControlledPasswordColumn(src)
	dstIsPW := IsControlledPasswordColumn(dst)
	if !allowPassword {
		if srcIsPW {
			return "", rejectForbiddenColumn(src, srcRaw)
		}
		if dstIsPW {
			return "", rejectForbiddenColumn(dst, dstRaw)
		}
	} else {
		if srcIsPW && !dstIsPW {
			return "", rejectForbiddenColumn(src, srcRaw)
		}
		if dstIsPW {
			return pwCanon, nil
		}
	}
	if !IsKnownHeaderColumn(dst) {
		return "", invalidColumnMapErr(mapping)
	}
	return dst, nil
}

func invalidColumnMapErr(mapping string) error {
	return domi18n.WrapSentinel(ports.ErrInvalidArgument, i18n.EF(ErrInvalidTable, i18n.KeyHostStoreTableColumnMapInvalid, i18n.BoundStr("mapping", mapping)))
}

func rejectForbiddenColumn(key, rawLabel string) error {
	if IsAlwaysForbiddenSecretColumn(key) {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, i18n.EF(ErrPlaintextSecretForbidden, i18n.KeyHostStoreCSVForbiddenColumn, i18n.BoundStr("column", rawLabel)))
	}
	if IsControlledPasswordColumn(key) {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, i18n.EF(ErrPlaintextSecretForbidden, i18n.KeyHostStoreTablePasswordColHint, i18n.BoundStr("column", rawLabel)))
	}
	return nil
}

// ScanHeaderRow scans up to MaxHeaderScanRows non-empty rows to locate a header row.
// When no row matches header heuristics, rows are treated as 4-column headerless records.
func ScanHeaderRow(rows [][]string, opts ColumnOptions) (ColumnMap, [][]string, error) {
	normMap, err := normalizeColumnMapWithOptions(opts.ColumnMap, opts.AllowPasswordColumn)
	if err != nil {
		return ColumnMap{}, nil, err
	}
	limit := min(len(rows), MaxHeaderScanRows)
	var firstErr error
	for i := range limit {
		if !isHeaderRow(rows[i], normMap, opts.AllowPasswordColumn) {
			continue
		}
		cols, pErr := parseHeaderNormalized(rows[i], opts.IgnoreUnknownColumns, opts.AllowPasswordColumn, normMap)
		if pErr != nil {
			if errors.Is(pErr, ErrPlaintextSecretForbidden) {
				return ColumnMap{}, nil, pErr
			}
			if firstErr == nil {
				firstErr = pErr
			}
			continue
		}
		cols.SkippedPreambleRows = i
		return cols, rows[i+1:], nil
	}
	if firstErr != nil {
		return ColumnMap{}, nil, firstErr
	}
	return DefaultHeaderlessColumns(), rows, nil
}

func ParseHeader(header []string, opts ColumnOptions) (ColumnMap, error) {
	normMap, err := normalizeColumnMapWithOptions(opts.ColumnMap, opts.AllowPasswordColumn)
	if err != nil {
		return ColumnMap{}, err
	}
	return parseHeaderNormalized(header, opts.IgnoreUnknownColumns, opts.AllowPasswordColumn, normMap)
}

func rejectForbiddenHeaderColumns(header []string, normMap map[string]string, allowPassword bool) error {
	for _, raw := range header {
		origKey := NormalizeHeader(raw)
		if IsAlwaysForbiddenSecretColumn(origKey) {
			return rejectForbiddenColumn(origKey, raw)
		}
		if !allowPassword && IsControlledPasswordColumn(origKey) {
			return rejectForbiddenColumn(origKey, raw)
		}
		if mapped, ok := normMap[origKey]; ok {
			if IsAlwaysForbiddenSecretColumn(mapped) {
				return rejectForbiddenColumn(mapped, raw)
			}
			if !allowPassword && IsControlledPasswordColumn(mapped) {
				return rejectForbiddenColumn(mapped, raw)
			}
		}
	}
	return nil
}

func parseHeaderNormalized(header []string, ignoreUnknown, allowPassword bool, normMap map[string]string) (ColumnMap, error) {
	// Reject forbidden secret columns before checking unknown/duplicate/empty headers so
	// plaintext secrets always surface ErrPlaintextSecretForbidden even next to extra columns.
	if err := rejectForbiddenHeaderColumns(header, normMap, allowPassword); err != nil {
		return ColumnMap{}, err
	}
	cols := newHeaderColumnMap(len(header))
	seen := make(map[string]bool, len(header))
	for idx, raw := range header {
		origKey := NormalizeHeader(raw)
		if origKey == "" {
			if ignoreUnknown {
				continue
			}
			return ColumnMap{}, dupOrEmptyErr(raw)
		}
		key := origKey
		if mapped, ok := normMap[origKey]; ok {
			key = mapped
		}
		if allowPassword && IsControlledPasswordColumn(key) {
			if cols.Password >= 0 {
				return ColumnMap{}, dupOrEmptyErr(raw)
			}
			cols.Password = idx
			continue
		}
		if seen[key] {
			return ColumnMap{}, dupOrEmptyErr(raw)
		}
		seen[key] = true
		if err := assignColumn(&cols, key, raw, idx, ignoreUnknown); err != nil {
			return ColumnMap{}, err
		}
	}
	if cols.Host < 0 {
		return ColumnMap{}, domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrInvalidTable, i18n.KeyHostStoreCSVMissingReqColumns))
	}
	return cols, nil
}

func assignColumn(cols *ColumnMap, key, raw string, idx int, ignoreUnknown bool) error {
	spec, ok := lookupColumnSpec(key)
	if !ok {
		if ignoreUnknown {
			cols.IgnoredColumns = append(cols.IgnoredColumns, strings.TrimSpace(raw))
			return nil
		}
		return domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrInvalidTable, i18n.KeyHostStoreCSVUnknownColumn, i18n.BoundStr("column", key)))
	}
	slot := spec.slot(cols)
	if *slot >= 0 {
		return dupOrEmptyErr(key)
	}
	*slot = idx
	return nil
}

func dupOrEmptyErr(col string) error {
	return domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrInvalidTable, i18n.KeyHostStoreCSVDupOrEmptyColumn, i18n.BoundStr("column", col)))
}

func isHeaderRow(row []string, normMap map[string]string, allowPassword bool) bool {
	if len(row) == 0 {
		return false
	}
	hostNames := i18n.TableColumnAllNames(i18n.KeyHostStoreTableAliasHost)
	knownCount, nonEmptyCount := 0, 0
	hasForbidden, hasHost := false, false
	for _, cell := range row {
		key := NormalizeHeader(cell)
		if key == "" {
			continue
		}
		if IsAlwaysForbiddenSecretColumn(key) || (!allowPassword && IsControlledPasswordColumn(key)) {
			hasForbidden = true
			nonEmptyCount++
			continue
		}
		if mapped, ok := normMap[key]; ok {
			key = mapped
		}
		nonEmptyCount++
		if IsKnownHeaderColumn(key) || (allowPassword && IsControlledPasswordColumn(key)) {
			knownCount++
		}
		if slices.Contains(hostNames, key) {
			hasHost = true
		}
	}
	if nonEmptyCount == 0 {
		return false
	}
	if len(row) == 4 && isNumericPort(row[2]) && knownCount < 2 {
		return false
	}
	if hasForbidden {
		return true
	}
	if nonEmptyCount >= 2 && knownCount == nonEmptyCount {
		return true
	}
	if len(row) == 4 && isNumericPort(row[2]) {
		return false
	}
	return knownCount >= 2 || hasHost
}

func isNumericPort(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > 5 {
		return false
	}
	val := 0
	for i := range len(t) {
		if t[i] < '0' || t[i] > '9' {
			return false
		}
		val = val*10 + int(t[i]-'0')
	}
	return val >= 1 && val <= 65535
}

func Cell(rec []string, idx int) string {
	if idx < 0 || idx >= len(rec) {
		return ""
	}
	return strings.TrimSpace(rec[idx])
}

func RawCell(rec []string, idx int) string {
	if idx < 0 || idx >= len(rec) {
		return ""
	}
	return rec[idx]
}
