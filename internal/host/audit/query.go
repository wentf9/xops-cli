package audit

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type QueryFilter struct {
	Phase       string
	Outcome     string
	NodeID      string
	OperationID algebraic.Option[security.OperationID]
	TraceID     algebraic.Option[security.TraceID]
	Search      string
	Limit       int
	Tail        bool
}

type QuerySpec struct {
	ScopedFS ports.ScopedRootFS
	RootDir  pathalg.LocalDir
	FileName pathalg.LocalRootedDest
	MaxBytes int64
	Filter   QueryFilter
}

type QueryResult struct {
	TotalMatched int
	Truncated    bool
	Entries      []ports.AuditEntry
}

func QueryFile(ctx context.Context, spec QuerySpec) (QueryResult, error) {
	limits, err := validateQuerySpec(ctx, spec)
	if err != nil {
		return QueryResult{}, err
	}
	raw, found, err := readAuditFileLocked(ctx, spec, limits)
	if err != nil || !found {
		return QueryResult{}, err
	}
	return filterAuditJSONL(raw, spec.Filter)
}

func validateQuerySpec(ctx context.Context, spec QuerySpec) (ports.ReadLimits, error) {
	if ctx == nil {
		return algebraic.Zero[ports.ReadLimits](), ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return algebraic.Zero[ports.ReadLimits](), err
	}
	if spec.ScopedFS == nil || !spec.RootDir.IsValid() {
		return algebraic.Zero[ports.ReadLimits](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ScopedFS/RootDir"))
	}
	if !spec.FileName.IsValid() {
		return algebraic.Zero[ports.ReadLimits](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "FileName"))
	}
	if err := validateQueryFilter(spec.Filter); err != nil {
		return algebraic.Zero[ports.ReadLimits](), err
	}
	maxBytes := spec.MaxBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxAuditReadBytes
	}
	if maxBytes < 0 || maxBytes > maxAllowedAuditReadBytes {
		return algebraic.Zero[ports.ReadLimits](), i18n.EF(
			ports.ErrInvalidArgument,
			i18n.KeyHostLimitOutOfRange,
			i18n.Str("field", "MaxBytes"),
			i18n.Int64("value", spec.MaxBytes),
			i18n.Int64("max", maxAllowedAuditReadBytes),
		)
	}
	return ports.NewReadLimits(maxBytes)
}

func validateQueryFilter(f QueryFilter) error {
	if f.Limit < 0 {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "Filter.Limit"))
	}
	if opID, ok := f.OperationID.Get(); ok && !opID.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "Filter.OperationID"))
	}
	if traceID, ok := f.TraceID.Get(); ok && !traceID.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "Filter.TraceID"))
	}
	return nil
}

func readAuditFileLocked(ctx context.Context, spec QuerySpec, limits ports.ReadLimits) ([]byte, bool, error) {
	var raw []byte
	readErr := spec.ScopedFS.WithRoot(spec.RootDir, func(root ports.RootHandle) error {
		parentExists, pErr := checkAuditParentDir(root, spec.FileName)
		if pErr != nil {
			return pErr
		}
		if !parentExists {
			return ports.ErrNotFound
		}
		info, stErr := root.Lstat(spec.FileName)
		if stErr != nil {
			return stErr
		}
		if info.IsSymlink() {
			return i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", spec.FileName.String()))
		}
		if !info.IsRegular() {
			return i18n.EF(ports.ErrNotRegularFile, i18n.KeyHostPathNotRegular, i18n.BoundStr("path", spec.FileName.String()))
		}
		return osfs.WithSidecarLock(ctx, root, spec.FileName, ports.LockShared, auditFilePerm, func(ports.LockedFile) error {
			var rErr error
			raw, rErr = root.ReadAllBounded(spec.FileName, limits)
			return rErr
		})
	})
	if errors.Is(readErr, ports.ErrNotFound) {
		return nil, false, nil
	}
	if readErr != nil {
		return nil, false, readErr
	}
	return raw, true, nil
}

type normalizedQueryFilter struct {
	phase   string
	outcome string
	nodeID  string
	search  string
	opID    algebraic.Option[security.OperationID]
	traceID algebraic.Option[security.TraceID]
}

func filterAuditJSONL(raw []byte, f QueryFilter) (QueryResult, error) {
	nf := normalizedQueryFilter{
		phase:   strings.TrimSpace(f.Phase),
		outcome: strings.TrimSpace(f.Outcome),
		nodeID:  strings.TrimSpace(f.NodeID),
		search:  strings.ToLower(strings.TrimSpace(f.Search)),
		opID:    f.OperationID,
		traceID: f.TraceID,
	}
	var matched []ports.AuditEntry
	lineNo := 0
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		lineNo++
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var entry ports.AuditEntry
		if err := jsonv2.Unmarshal(trimmed, &entry); err != nil {
			return QueryResult{}, i18n.WrapS(ErrCorruptAuditLog, err, i18n.KeyHostAuditLineUnmarshalFailed, i18n.Int("line", lineNo))
		}
		if !entry.IsValid() {
			return QueryResult{}, i18n.EF(ErrCorruptAuditLog, i18n.KeyHostAuditLineUnmarshalFailed, i18n.Int("line", lineNo))
		}
		if matchesAuditQueryFilter(entry, nf) {
			matched = append(matched, entry)
		}
	}
	return sliceQueryResult(matched, f.Limit, f.Tail), nil
}

func matchesAuditQueryFilter(entry ports.AuditEntry, nf normalizedQueryFilter) bool {
	if nf.phase != "" && !strings.EqualFold(entry.Phase().String(), nf.phase) {
		return false
	}
	if nf.outcome != "" && !strings.EqualFold(entry.Outcome().String(), nf.outcome) {
		return false
	}
	if opID, ok := nf.opID.Get(); ok && !entry.OperationID().Equal(opID) {
		return false
	}
	if traceID, ok := nf.traceID.Get(); ok && !entry.TraceID().Equal(traceID) {
		return false
	}
	if nf.nodeID != "" && !matchesAuditNodeFilter(entry.Binding(), nf.nodeID) {
		return false
	}
	if nf.search != "" && !matchesAuditSearchFilter(entry, nf.search) {
		return false
	}
	return true
}

func matchesAuditSearchFilter(entry ports.AuditEntry, wantLower string) bool {
	contains := func(s string) bool {
		return s != "" && strings.Contains(strings.ToLower(s), wantLower)
	}
	b := entry.Binding()
	if contains(entry.Command()) || contains(entry.Summary()) || contains(entry.Reason()) || contains(entry.ErrorCode()) ||
		contains(b.Tool()) || contains(b.Action()) || contains(b.Tool()+"/"+b.Action()) || contains(b.NodeID()) {
		return true
	}
	if ep, ok := b.Endpoint().Get(); ok && contains(ep.String()) {
		return true
	}
	if dig, ok := b.CommandDigest().Get(); ok && contains(dig.String()) {
		return true
	}
	if slices.ContainsFunc(b.NodeIDs(), contains) ||
		slices.ContainsFunc(b.CanonicalPaths(), contains) ||
		slices.ContainsFunc(b.RecursivePaths(), contains) {
		return true
	}
	for k, v := range b.Parameters() {
		if contains(k) || contains(v) {
			return true
		}
	}
	return false
}

func matchesAuditNodeFilter(b security.OperationBinding, want string) bool {
	if strings.EqualFold(b.NodeID(), want) {
		return true
	}
	return slices.ContainsFunc(b.NodeIDs(), func(id string) bool {
		return strings.EqualFold(id, want)
	})
}

func sliceQueryResult(matched []ports.AuditEntry, limit int, tail bool) QueryResult {
	total := len(matched)
	if limit <= 0 || total <= limit {
		return QueryResult{
			TotalMatched: total,
			Truncated:    false,
			Entries:      matched,
		}
	}
	var out []ports.AuditEntry
	if tail {
		out = slices.Clone(matched[total-limit:])
	} else {
		out = slices.Clone(matched[:limit])
	}
	return QueryResult{
		TotalMatched: total,
		Truncated:    true,
		Entries:      out,
	}
}
