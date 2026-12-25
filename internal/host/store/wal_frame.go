package store

import (
	"bytes"
	"cmp"
	"encoding/base32"
	jsonv2 "encoding/json/v2"
	"fmt"
	"hash/crc32"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func parseWALGenerationBytes(transferID security.OperationID, gen uint64, raw []byte) (ports.JournalGenerationSnapshot, error) {
	if len(raw) == 0 {
		return ports.NewCorruptJournalGenerationSnapshot(gen, domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALEmpty, i18n.Uint64("generation", gen))))
	}
	hasTrailingNL := bytes.HasSuffix(raw, []byte{'\n'})
	body := bytes.TrimSuffix(raw, []byte{'\n'})
	lines := bytes.Split(body, []byte{'\n'})
	validRecs := make([]fsm.TransferJournalRecord, 0, len(lines))
	var firstErr error
	for i, line := range lines {
		if i == len(lines)-1 && !hasTrailingNL {
			if firstErr == nil {
				firstErr = domi18n.WrapSentinel(ports.ErrCorruptData, i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALTruncatedLine, i18n.Int("line", i+1)))
			}
			// Preserve commit uncertainty even if only the trailing newline was lost or a torn prefix precedes a valid commit frame.
			if rec, err := decodeWALFrame(line, transferID, gen); err == nil && isWALCommitMarker(rec) {
				validRecs = append(validRecs, rec)
			} else {
				validRecs = append(validRecs, rescueEmbeddedCommitFrames(line, transferID, gen)...)
			}
			continue
		}
		rec, err := decodeWALFrame(line, transferID, gen)
		if err != nil {
			if firstErr == nil {
				firstErr = i18n.WrapS(ports.ErrCorruptData, err, i18n.KeyHostStoreWALLineError, i18n.Int("line", i+1))
			}
			// Continue scanning remaining lines (and embedded frames on torn lines) so mid-file corruption
			// can never hide downstream CommitStarted/Committed records from recovery uncertainty detection.
			validRecs = append(validRecs, rescueEmbeddedCommitFrames(line, transferID, gen)...)
			continue
		}
		validRecs = append(validRecs, rec)
	}
	sorted := sortJournalRecordsStable(validRecs)
	if firstErr != nil {
		return ports.NewCorruptJournalGenerationSnapshot(gen, firstErr, sorted...)
	}
	return ports.NewJournalGenerationSnapshot(gen, sorted)
}

const walMaxRescueFramePayloadBytes = 32 << 10

func isWALCommitMarker(rec fsm.TransferJournalRecord) bool {
	return rec.IsValid() && (rec.Kind() == fsm.JournalRecordCommitStarted || rec.Kind() == fsm.JournalRecordCommitted)
}

func rescueEmbeddedCommitFrames(line []byte, wantID security.OperationID, wantGen uint64) []fsm.TransferJournalRecord {
	prefix := []byte(walFrameVersionPrefix)
	var rescued []fsm.TransferJournalRecord
	for off := 0; off < len(line); {
		idx := bytes.Index(line[off:], prefix)
		if idx < 0 {
			break
		}
		start := off + idx
		payloadStart := start + walMinFrameLen
		if payloadStart < len(line) && isValidWALCRCHeader(line[start+len(prefix):payloadStart]) && line[payloadStart] == '{' {
			if objEnd, ok := scanJSONObjectEnd(line[payloadStart:], walMaxRescueFramePayloadBytes); ok {
				frameEnd := payloadStart + objEnd
				if rec, err := decodeWALFrame(line[start:frameEnd], wantID, wantGen); err == nil && isWALCommitMarker(rec) {
					rescued = append(rescued, rec)
					off = frameEnd
					continue
				}
			}
		}
		off = start + len(prefix)
	}
	return rescued
}

func isValidWALCRCHeader(hdr []byte) bool {
	if len(hdr) != walCRC32HexLen+1 || hdr[walCRC32HexLen] != ':' {
		return false
	}
	for _, b := range hdr[:walCRC32HexLen] {
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

func scanJSONObjectEnd(data []byte, maxBytes int) (int, bool) {
	if len(data) == 0 || data[0] != '{' {
		return 0, false
	}
	limit := min(len(data), maxBytes)
	depth := 0
	inString := false
	escaped := false
	for i := range limit {
		b := data[i]
		if inString {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

func sortJournalRecordsStable(in []fsm.TransferJournalRecord) []fsm.TransferJournalRecord {
	if len(in) <= 1 {
		return in
	}
	out := slices.Clone(in)
	slices.SortStableFunc(out, func(a, b fsm.TransferJournalRecord) int { return cmp.Compare(a.Seq(), b.Seq()) })
	return out
}

func encodeWALFrame(rec fsm.TransferJournalRecord) ([]byte, error) {
	payload, err := jsonv2.Marshal(rec, jsonv2.Deterministic(true))
	if err != nil {
		return nil, i18n.WrapS(ports.ErrInvalidArgument, err, i18n.KeyHostStoreWALMarshalFailed)
	}
	if bytes.ContainsAny(payload, "\r\n") {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostStoreWALMarshalFailed)
	}
	sum := crc32.ChecksumIEEE(payload)
	buf := make([]byte, 0, len(walFrameVersionPrefix)+walCRC32HexLen+1+len(payload))
	buf = append(buf, walFrameVersionPrefix...)
	buf = fmt.Appendf(buf, "%08x:", sum)
	buf = append(buf, payload...)
	return buf, nil
}

func decodeWALFrame(rawLine []byte, wantID security.OperationID, wantGen uint64) (fsm.TransferJournalRecord, error) {
	line := bytes.TrimSuffix(rawLine, []byte{'\r'})
	if len(line) < walMinFrameLen || !bytes.HasPrefix(line, []byte(walFrameVersionPrefix)) {
		return algebraic.Zero[fsm.TransferJournalRecord](), i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALInvalidFrame)
	}
	rest := line[len(walFrameVersionPrefix):]
	if len(rest) <= walCRC32HexLen+1 || rest[walCRC32HexLen] != ':' {
		return algebraic.Zero[fsm.TransferJournalRecord](), i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALInvalidFrame)
	}
	crcHex := string(rest[:walCRC32HexLen])
	wantCRC, err := strconv.ParseUint(crcHex, 16, 32)
	if err != nil || crcHex != strings.ToLower(crcHex) {
		return algebraic.Zero[fsm.TransferJournalRecord](), i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALInvalidFrame)
	}
	payload := rest[walCRC32HexLen+1:]
	if uint64(crc32.ChecksumIEEE(payload)) != wantCRC {
		return algebraic.Zero[fsm.TransferJournalRecord](), i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALCRCMismatch)
	}
	var rec fsm.TransferJournalRecord
	if err := jsonv2.Unmarshal(payload, &rec); err != nil {
		return algebraic.Zero[fsm.TransferJournalRecord](), i18n.WrapS(ErrCorruptJournalFrame, err, i18n.KeyHostStoreWALPayloadFailed)
	}
	if !rec.IsValid() || !rec.TransferID().Equal(wantID) || rec.Generation() != wantGen {
		return algebraic.Zero[fsm.TransferJournalRecord](), i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALPayloadFailed)
	}
	return rec, nil
}

// encodeJournalKey 以无填充小写 Base32 双射编码 OperationID，避免 macOS/Windows 大小写不敏感文件系统碰撞且不超 255B 分量上限。
func encodeJournalKey(id security.OperationID) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(id.String()))
	return walKeyPrefix + strings.ToLower(enc)
}

func parseWALFileName(name string) (security.OperationID, uint64, error) {
	if strings.HasSuffix(name, walLockExt) {
		return algebraic.Zero[security.OperationID](), 0, ErrCorruptJournalFrame
	}
	stem, ok := strings.CutSuffix(name, walFileSuffix)
	if !ok {
		return algebraic.Zero[security.OperationID](), 0, ErrCorruptJournalFrame
	}
	keyPart, genStr, ok := strings.Cut(stem, walGenMarker)
	if !ok || !strings.HasPrefix(keyPart, walKeyPrefix) || genStr == "" {
		return algebraic.Zero[security.OperationID](), 0, ErrCorruptJournalFrame
	}
	gen, err := strconv.ParseUint(genStr, 10, 64)
	if err != nil || gen == 0 || strconv.FormatUint(gen, 10) != genStr {
		return algebraic.Zero[security.OperationID](), 0, i18n.EF(ErrCorruptJournalFrame, i18n.KeyHostStoreWALInvalidFrame)
	}
	rawBytes, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimPrefix(keyPart, walKeyPrefix)))
	if err != nil {
		return algebraic.Zero[security.OperationID](), 0, err
	}
	id, err := security.ParseOperationID(string(rawBytes))
	if err != nil {
		return algebraic.Zero[security.OperationID](), 0, err
	}
	if encodeJournalKey(id) != keyPart {
		return algebraic.Zero[security.OperationID](), 0, ErrCorruptJournalFrame
	}
	return id, gen, nil
}
