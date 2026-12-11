package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// YAMLInventoryStore 通过旁路锁 <config>.lock 协调 CAS 读写，绝不对配置数据文件本身加锁，避免 Windows 下 AtomicReplace Rename 冲突。
//
//xops:opaque
//xops:failclosed
type YAMLInventoryStore struct {
	fs           ports.ScopedRootFS
	rootDir      pathalg.LocalDir
	configDest   pathalg.LocalRootedDest
	limits       ports.ReadLimits
	initialVault *VaultConfigDTO
	valid        bool
}

func NewYAMLInventoryStore(spec InventoryStoreSpec) (*YAMLInventoryStore, error) {
	if spec.ScopedFS == nil || !spec.RootDir.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ScopedFS/RootDir"))
	}
	cfgDest, err := resolveRootedPath(spec.ConfigFile, defaultConfigFileName, "ConfigFile")
	if err != nil {
		return nil, err
	}
	maxBytes, err := normalizeBoundedLimit(spec.MaxFileBytes, defaultMaxConfigBytes, maxAllowedConfigBytes, "MaxFileBytes")
	if err != nil {
		return nil, err
	}
	limits, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	return &YAMLInventoryStore{
		fs:           spec.ScopedFS,
		rootDir:      spec.RootDir,
		configDest:   cfgDest,
		limits:       limits,
		initialVault: cloneVaultConfigDTO(spec.InitialVault),
		valid:        true,
	}, nil
}

func (s *YAMLInventoryStore) Load(ctx context.Context) (ports.InventorySnapshot, error) {
	_, snap, err := s.LoadDocument(ctx)
	return snap, err
}

func (s *YAMLInventoryStore) StatConfig(ctx context.Context) (bool, error) {
	if err := checkCtxReady(ctx, s != nil && s.valid, "YAMLInventoryStore"); err != nil {
		return false, err
	}
	var exists bool
	err := s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		ancestorsOK, aErr := checkLstatAncestors(root, s.configDest)
		if aErr != nil || !ancestorsOK {
			return aErr
		}
		var fErr error
		exists, fErr = checkLstatRegular(root, s.configDest)
		return fErr
	})
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return exists, nil
}

func (s *YAMLInventoryStore) LoadDocument(ctx context.Context) (ConfigDocument, ports.InventorySnapshot, error) {
	if err := checkCtxReady(ctx, s != nil && s.valid, "YAMLInventoryStore"); err != nil {
		return ConfigDocument{}, algebraic.Zero[ports.InventorySnapshot](), err
	}
	var doc ConfigDocument
	var snap ports.InventorySnapshot
	err := s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		var lErr error
		doc, snap, lErr = s.loadDocumentInRoot(ctx, root)
		return lErr
	})
	if errors.Is(err, ports.ErrNotFound) {
		emptySnap, sErr := emptyInventorySnapshot()
		return ConfigDocument{Version: SchemaVersionV2}, emptySnap, sErr
	}
	return doc, snap, err
}

func (s *YAMLInventoryStore) CommitCAS(ctx context.Context, expected ports.Revision, next inventory.Graph) (ports.DurabilityOutcome, error) {
	if err := checkCtxReady(ctx, s != nil && s.valid, "YAMLInventoryStore"); err != nil {
		return algebraic.Zero[ports.DurabilityOutcome](), err
	}
	if !expected.IsValid() {
		return algebraic.Zero[ports.DurabilityOutcome](), i18n.EF(ports.ErrInvalidRevision, i18n.KeyHostInvalidField, i18n.Str("field", "expected"))
	}
	if !next.IsValid() {
		return algebraic.Zero[ports.DurabilityOutcome](), domi18n.WrapSentinel(ports.ErrInvalidArgument, inventory.ErrInvalidGraph)
	}
	if err := s.fs.EnsureRoot(s.rootDir, storeDirPerm); err != nil {
		return algebraic.Zero[ports.DurabilityOutcome](), err
	}
	var outcome ports.DurabilityOutcome
	err := s.fs.WithRoot(s.rootDir, func(root ports.RootHandle) error {
		if parent, hasParent := s.configDest.Parent(); hasParent {
			if mErr := root.MkdirAll(parent, storeDirPerm); mErr != nil {
				return mErr
			}
		}
		return osfs.WithSidecarLock(ctx, root, s.configDest, ports.LockExclusive, storeFilePerm, func(ports.LockedFile) error {
			var cErr error
			outcome, cErr = s.commitLocked(root, expected, next)
			return cErr
		})
	})
	return outcome, err
}

type loadedConfigState struct {
	rev    ports.Revision
	doc    ConfigDocument
	graph  inventory.Graph
	raw    []byte
	exists bool
}

func (s *YAMLInventoryStore) loadDocumentInRoot(ctx context.Context, root ports.RootHandle) (ConfigDocument, ports.InventorySnapshot, error) {
	ancestorsOK, err := checkLstatAncestors(root, s.configDest)
	if err != nil {
		return ConfigDocument{}, algebraic.Zero[ports.InventorySnapshot](), err
	}
	if !ancestorsOK {
		snap, sErr := emptyInventorySnapshot()
		return ConfigDocument{Version: SchemaVersionV2}, snap, sErr
	}
	exists, err := checkLstatRegular(root, s.configDest)
	if err != nil {
		return ConfigDocument{}, algebraic.Zero[ports.InventorySnapshot](), err
	}
	if !exists {
		snap, sErr := emptyInventorySnapshot()
		return ConfigDocument{Version: SchemaVersionV2}, snap, sErr
	}
	var doc ConfigDocument
	var snap ports.InventorySnapshot
	err = osfs.WithSidecarLock(ctx, root, s.configDest, ports.LockShared, storeFilePerm, func(ports.LockedFile) error {
		st, rErr := s.readCurrentLocked(root)
		if rErr != nil {
			return rErr
		}
		var sErr error
		snap, sErr = ports.NewInventorySnapshot(st.rev, st.graph)
		if sErr == nil {
			doc = st.doc
		}
		return sErr
	})
	return doc, snap, err
}

func (s *YAMLInventoryStore) commitLocked(root ports.RootHandle, expected ports.Revision, next inventory.Graph) (ports.DurabilityOutcome, error) {
	st, err := s.readCurrentLocked(root)
	if err != nil {
		return algebraic.Zero[ports.DurabilityOutcome](), err
	}
	if !st.rev.Equal(expected) {
		return algebraic.Zero[ports.DurabilityOutcome](), ports.ErrRevisionConflict
	}
	if st.doc.Revision == math.MaxUint64 {
		return algebraic.Zero[ports.DurabilityOutcome](), i18n.EF(ports.ErrInvalidRevision, i18n.KeyHostStoreRevisionOverflow)
	}
	nextInvDTO, err := EncodeInventoryGraphDTO(next)
	if err != nil {
		return algebraic.Zero[ports.DurabilityOutcome](), err
	}
	nextVault := st.doc.Vault
	if !st.exists && nextVault == nil && s.initialVault != nil {
		nextVault = materializeInitialVaultForGraph(s.initialVault, next)
	}
	nextDoc := ConfigDocument{
		Version:    SchemaVersionV2,
		Revision:   st.doc.Revision + 1,
		Vault:      nextVault,
		Policy:     st.doc.Policy,
		DNS:        st.doc.DNS,
		AdHocRules: st.doc.AdHocRules,
		Options:    st.doc.Options,
		Execution:  st.doc.Execution,
		MCP:        st.doc.MCP,
		Inventory:  nextInvDTO,
	}
	encoded, err := EncodeConfigDocumentYAML(nextDoc)
	if err != nil {
		return algebraic.Zero[ports.DurabilityOutcome](), err
	}
	nextRev, err := computeRevision(nextDoc.Revision, encoded)
	if err != nil {
		return algebraic.Zero[ports.DurabilityOutcome](), err
	}
	replaceErr := root.AtomicReplace(s.configDest, storeFilePerm, func(w io.Writer) error {
		return writeAll(w, encoded)
	})
	if replaceErr == nil {
		return ports.NewDurabilityCommitted(nextRev)
	}
	return s.classifyReplaceFailure(root, st.raw, st.exists, encoded, nextRev, replaceErr)
}

func (s *YAMLInventoryStore) classifyReplaceFailure(
	root ports.RootHandle, prevRaw []byte, prevExists bool,
	nextRaw []byte, nextRev ports.Revision, cause error,
) (ports.DurabilityOutcome, error) {
	detail := sanitizeDurabilityDetail("atomic replace failed", cause)
	afterRaw, readErr := root.ReadAllBounded(s.configDest, s.limits)
	if readErr == nil && bytes.Equal(afterRaw, nextRaw) {
		out, oErr := ports.NewDurabilityAppliedNotDurable(algebraic.Some(nextRev), detail)
		return out, errors.Join(cause, oErr)
	}
	if (!prevExists && errors.Is(readErr, ports.ErrNotFound)) || (prevExists && readErr == nil && bytes.Equal(afterRaw, prevRaw)) {
		out, oErr := ports.NewDurabilityNotApplied(detail)
		return out, errors.Join(cause, oErr)
	}
	out, oErr := ports.NewDurabilityOutcomeUnknown(detail)
	return out, errors.Join(cause, oErr)
}

func (s *YAMLInventoryStore) readCurrentLocked(root ports.RootHandle) (loadedConfigState, error) {
	raw, err := root.ReadAllBounded(s.configDest, s.limits)
	if errors.Is(err, ports.ErrNotFound) {
		rev, rErr := initialEmptyRevision()
		return loadedConfigState{rev: rev, doc: ConfigDocument{Version: SchemaVersionV2}, graph: inventory.EmptyGraph()}, rErr
	}
	if err != nil {
		return loadedConfigState{}, err
	}
	doc, graph, err := DecodeConfigDocumentYAML(raw)
	if err != nil {
		return loadedConfigState{}, err
	}
	rev, err := computeRevision(doc.Revision, raw)
	if err != nil {
		return loadedConfigState{}, err
	}
	return loadedConfigState{rev: rev, doc: doc, graph: graph, raw: raw, exists: true}, nil
}

func initialEmptyRevision() (ports.Revision, error) {
	return ports.ParseRevision(emptyRevisionTokenPrefix)
}

func emptyInventorySnapshot() (ports.InventorySnapshot, error) {
	rev, err := initialEmptyRevision()
	if err != nil {
		return algebraic.Zero[ports.InventorySnapshot](), err
	}
	return ports.NewInventorySnapshot(rev, inventory.EmptyGraph())
}

func computeRevision(seq uint64, raw []byte) (ports.Revision, error) {
	sum := sha256.Sum256(raw)
	tok := fmt.Sprintf("v2-%d-%s", seq, hex.EncodeToString(sum[:16]))
	return ports.ParseRevision(tok)
}
