package legacyvault

import (
	"bytes"
	"cmp"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:syncclosure
func streamActiveItems(
	ctx context.Context,
	root ports.RootHandle,
	pub legacyPublication,
	dataAEAD cipher.AEAD,
	req OfflineReadRequest,
	summary *OfflineReadSummary,
	onSecret LegacySecretFunc,
) error {
	itemsDir, err := pub.revDir.JoinComponent("items")
	if err != nil {
		return err
	}
	plans, err := planActiveItems(ctx, root, itemsDir, pub)
	if err != nil {
		return err
	}
	summary.TotalItems = len(plans)
	itemLimits, err := ports.NewReadLimits(LegacyMaxItemBytes)
	if err != nil {
		return err
	}
	now := req.Clock.Now().UTC()
	for _, plan := range plans {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := deliverSingleItem(root, itemsDir, plan, pub, dataAEAD, itemLimits, now, req.IncludeExpired, summary, onSecret); err != nil {
			return err
		}
	}
	return nil
}

func planActiveItems(
	ctx context.Context,
	root ports.RootHandle,
	itemsDir pathalg.LocalRootedDest,
	pub legacyPublication,
) ([]legacyItemPlan, error) {
	entries, err := root.ReadDir(algebraic.Some(itemsDir))
	if err != nil {
		return nil, err
	}
	if len(entries) > LegacyMaxEncryptions {
		return nil, domi18n.EF(
			ports.ErrLimitExceeded,
			domi18n.KeyCommonCountLimit,
			domi18n.Str("kind", "vault_items"),
			domi18n.Int("count", len(entries)),
			domi18n.Int("limit", LegacyMaxEncryptions),
		)
	}
	headerLimits, err := ports.NewReadLimits(LegacyMaxItemBytes)
	if err != nil {
		return nil, err
	}
	plans := make([]legacyItemPlan, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		plan, err := inspectItemEntry(root, itemsDir, entry, pub, headerLimits)
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
	}
	slices.SortFunc(plans, func(a, b legacyItemPlan) int {
		return cmp.Compare(a.itemID, b.itemID)
	})
	for i := 1; i < len(plans); i++ {
		if plans[i-1].itemID == plans[i].itemID {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "item_id"), domi18n.BoundStr("value", plans[i].itemID))
		}
	}
	return plans, nil
}

func inspectItemEntry(
	root ports.RootHandle,
	itemsDir pathalg.LocalRootedDest,
	entry ports.LocalDirEntry,
	pub legacyPublication,
	limits ports.ReadLimits,
) (legacyItemPlan, error) {
	name := entry.Name()
	if entry.IsSymlink() {
		return legacyItemPlan{}, i18n.EF(ports.ErrSymlinkRejected, i18n.KeyHostPathIsSymlink, i18n.BoundStr("path", name))
	}
	if !entry.IsRegular() {
		return legacyItemPlan{}, i18n.EF(ports.ErrNotRegularFile, i18n.KeyHostPathNotRegular, i18n.BoundStr("path", name))
	}
	if strings.HasPrefix(name, ".tmp-") || !strings.HasSuffix(name, ".enc") {
		return legacyItemPlan{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineItemDecode)
	}
	itemDest, err := itemsDir.JoinComponent(name)
	if err != nil {
		return legacyItemPlan{}, err
	}
	hdr, err := readUnauthenticatedItemHeader(root, itemDest, limits)
	if err != nil {
		return legacyItemPlan{}, err
	}
	wantName, err := ItemFilename(hdr.identity.itemID)
	if err != nil {
		return legacyItemPlan{}, err
	}
	if wantName != name || hdr.identity.vaultID != pub.current.VaultID ||
		hdr.identity.generation != pub.current.Generation || hdr.identity.storeID != pub.meta.StoreID {
		return legacyItemPlan{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "item_identity"))
	}
	return legacyItemPlan{itemID: hdr.identity.itemID, filename: name}, nil
}

func readUnauthenticatedItemHeader(root ports.RootHandle, dest pathalg.LocalRootedDest, limits ports.ReadLimits) (legacyItemHeader, error) {
	var parsed legacyItemHeader
	err := root.WithReadRegular(dest, limits, func(r ports.BoundedReadHandle, size int64) error {
		if size < legacyMinItemFileSize || size > LegacyMaxItemBytes {
			return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineItemDecode)
		}
		var prefix [legacyPrefixLen]byte
		if _, rErr := io.ReadFull(r, prefix[:]); rErr != nil {
			return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineItemDecode)
		}
		if string(prefix[:8]) != legacyItemMagic {
			return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "magic"))
		}
		if binary.BigEndian.Uint16(prefix[8:10]) != LegacyFormatVersion {
			return i18n.EF(ports.ErrUnsupported, i18n.KeyHostVaultOfflineUnsupportedFmt)
		}
		hLen := int(binary.BigEndian.Uint16(prefix[10:12]))
		pLen := int64(binary.BigEndian.Uint32(prefix[12:16]))
		if hLen < legacyPrefixLen || hLen > legacyMaxItemHeader || int64(hLen)+pLen != size ||
			pLen < legacyGCMTagBytes+1 || pLen > LegacyMaxSecretBytes+legacyGCMTagBytes {
			return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineItemDecode)
		}
		hdrBuf := make([]byte, hLen)
		copy(hdrBuf, prefix[:])
		if _, rErr := io.ReadFull(r, hdrBuf[legacyPrefixLen:]); rErr != nil {
			return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineItemDecode)
		}
		var pErr error
		parsed, pErr = parseItemHeaderBytes(hdrBuf)
		return pErr
	})
	return parsed, err
}

//xops:syncclosure
func deliverSingleItem(
	root ports.RootHandle,
	itemsDir pathalg.LocalRootedDest,
	plan legacyItemPlan,
	pub legacyPublication,
	dataAEAD cipher.AEAD,
	limits ports.ReadLimits,
	now time.Time,
	includeExpired bool,
	summary *OfflineReadSummary,
	onSecret LegacySecretFunc,
) error {
	itemDest, err := itemsDir.JoinComponent(plan.filename)
	if err != nil {
		return err
	}
	raw, err := root.ReadAllBounded(itemDest, limits)
	if err != nil {
		return err
	}
	expected := legacyItemIdentity{
		vaultID:    pub.current.VaultID,
		generation: pub.current.Generation,
		storeID:    pub.meta.StoreID,
		itemID:     plan.itemID,
	}
	hdr, plain, err := openLegacyItem(raw, dataAEAD, expected)
	if err != nil {
		return err
	}
	defer clear(plain)
	expired := hdr.hasExpiry && !now.Before(hdr.expiresAt)
	if expired && !includeExpired {
		summary.SkippedExpired = append(summary.SkippedExpired, LegacySkippedItem{
			StoreID:   pub.meta.StoreID,
			ItemID:    plan.itemID,
			ExpiresAt: hdr.expiresAt,
		})
		return nil
	}
	var expOpt algebraic.Option[time.Time]
	if hdr.hasExpiry {
		expOpt = algebraic.Some(hdr.expiresAt)
	}
	meta := LegacySecretMeta{
		StoreID:    pub.meta.StoreID,
		ItemID:     plan.itemID,
		VaultID:    pub.current.VaultID,
		Revision:   pub.current.Revision,
		Generation: pub.current.Generation,
		ExpiresAt:  expOpt,
		Expired:    expired,
	}
	if err := secret.WithBytes(plain, func(box *secret.SecretBox) error {
		return onSecret(meta, box)
	}); err != nil {
		return err
	}
	summary.DeliveredItems++
	return nil
}

func openLegacyItem(raw []byte, dataAEAD cipher.AEAD, expected legacyItemIdentity) (legacyItemHeader, []byte, error) {
	header, payload, err := splitContainer(raw, legacyItemMagic, LegacyMaxItemBytes)
	if err != nil {
		return legacyItemHeader{}, nil, err
	}
	if len(payload) < legacyGCMTagBytes+1 || len(payload) > LegacyMaxSecretBytes+legacyGCMTagBytes {
		return legacyItemHeader{}, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineItemDecode)
	}
	hdr, err := parseItemHeaderBytes(header)
	if err != nil {
		return legacyItemHeader{}, nil, err
	}
	plain, err := dataAEAD.Open(nil, hdr.nonce[:], payload, header)
	if err != nil {
		return legacyItemHeader{}, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineAEADFailed)
	}
	if hdr.identity != expected {
		clear(plain)
		return legacyItemHeader{}, nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "item_identity"))
	}
	return hdr, plain, nil
}

func verifyCurrentUnchanged(root ports.RootHandle, initial []byte) error {
	curDest, err := pathalg.ParseLocalRootedDest("CURRENT")
	if err != nil {
		return err
	}
	limits, err := ports.NewReadLimits(LegacyCurrentBytes)
	if err != nil {
		return err
	}
	latest, err := root.ReadAllBounded(curDest, limits)
	if err != nil {
		return err
	}
	if !bytes.Equal(initial, latest) {
		return ports.ErrRevisionConflict
	}
	return nil
}
