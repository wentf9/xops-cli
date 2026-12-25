package dns

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	dnsRootNameBytes       = 1
	dnsRRTypeBytes         = 2
	dnsRRClassBytes        = 2
	dnsRRTTLBytes          = 4
	dnsRRRDLengthBytes     = 2
	minDNSRecordBytes      = dnsRootNameBytes + dnsRRTypeBytes + dnsRRClassBytes + dnsRRTTLBytes + dnsRRRDLengthBytes
	maxDNSDecodedNameBytes = 253

	dnsHdrOffTxID    = 0
	dnsHdrOffFlags   = 2
	dnsHdrOffQDCount = 4
	dnsHdrOffARCount = 10

	dnsQuestionFixedBytes = dnsRRTypeBytes + dnsRRClassBytes
	dnsOptRootNameByte    = 0x00
	dnsOptExtRCodeZero    = 0x00
	dnsOptVersionZero     = 0x00
	dnsOptRDLengthZero    = 0
)

type parsedDNSRecord struct {
	name  string
	rtype uint16
	class uint16
	rdata []byte
}

type parsedDNSMessage struct {
	id        uint16
	truncated bool
	ad        bool
	rcode     uint16
	answers   []parsedDNSRecord
}

func buildDNSQuery(txid uint16, qname string, qtype uint16, withEDNS0 bool) ([]byte, error) {
	wireName, err := encodeDNSName(qname)
	if err != nil {
		return nil, err
	}
	extraCap := 0
	if withEDNS0 {
		extraCap = minDNSRecordBytes
	}
	msg := make([]byte, 0, dnsHeaderBytes+len(wireName)+dnsQuestionFixedBytes+extraCap)
	var hdr [dnsHeaderBytes]byte
	binary.BigEndian.PutUint16(hdr[dnsHdrOffTxID:dnsHdrOffFlags], txid)
	flags := dnsFlagRD
	if withEDNS0 {
		flags |= dnsFlagAD
		binary.BigEndian.PutUint16(hdr[dnsHdrOffARCount:dnsHeaderBytes], 1)
	}
	binary.BigEndian.PutUint16(hdr[dnsHdrOffFlags:dnsHdrOffQDCount], flags)
	binary.BigEndian.PutUint16(hdr[dnsHdrOffQDCount:dnsHdrOffQDCount+2], 1)
	msg = append(msg, hdr[:]...)
	msg = append(msg, wireName...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassIN)
	if withEDNS0 {
		msg = append(msg, dnsOptRootNameByte)
		msg = binary.BigEndian.AppendUint16(msg, dnsTypeOPT)
		msg = binary.BigEndian.AppendUint16(msg, dnsEDNSUDPPayload)
		msg = append(msg, dnsOptExtRCodeZero, dnsOptVersionZero)
		msg = binary.BigEndian.AppendUint16(msg, dnsEDNSDOBit)
		msg = binary.BigEndian.AppendUint16(msg, dnsOptRDLengthZero)
	}
	return msg, nil
}

func encodeDNSName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(netaddr.ToLowerASCII(strings.TrimSpace(name)), ".")
	if trimmed == "" || len(trimmed) > 253 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostSSHFPInvalidDNSName)
	}
	labels := strings.Split(trimmed, ".")
	out := make([]byte, 0, len(trimmed)+2)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || !isSafeDNSLabel(label) {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostSSHFPInvalidDNSName)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0x00)
	return out, nil
}

func parseDNSResponse(raw []byte, wantID uint16, wantQName string, wantQType uint16, allowTruncated bool) (parsedDNSMessage, error) {
	if len(raw) < dnsHeaderBytes {
		return parsedDNSMessage{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	id := binary.BigEndian.Uint16(raw[0:2])
	flags := binary.BigEndian.Uint16(raw[2:4])
	qdCount := int(binary.BigEndian.Uint16(raw[4:6]))
	anCount := int(binary.BigEndian.Uint16(raw[6:8]))
	nsCount := int(binary.BigEndian.Uint16(raw[8:10]))
	arCount := int(binary.BigEndian.Uint16(raw[10:12]))
	if id != wantID || flags&dnsFlagQR == 0 {
		return parsedDNSMessage{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSHeaderMismatch)
	}
	msg := parsedDNSMessage{
		id:        id,
		truncated: flags&dnsFlagTC != 0,
		ad:        flags&dnsFlagAD != 0,
		rcode:     flags & dnsRcodeMask,
	}
	if msg.truncated {
		if !allowTruncated {
			return parsedDNSMessage{}, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
		}
		return msg, nil
	}
	off, err := verifyDNSQuestion(raw, dnsHeaderBytes, qdCount, anCount, msg.rcode, wantQName, wantQType)
	if err != nil {
		return parsedDNSMessage{}, err
	}
	answers, nextOff, err := parseDNSAnswers(raw, off, anCount)
	if err != nil {
		return parsedDNSMessage{}, err
	}
	extRcode, err := parseAdditionalExtRcode(raw, nextOff, nsCount, arCount)
	if err != nil {
		return parsedDNSMessage{}, err
	}
	msg.rcode |= extRcode
	msg.answers = answers
	return msg, nil
}

// verifyDNSQuestion 按 RFC 5452 校验 QDCOUNT==1，但对旧服务器拒绝 EDNS0 返回的 QDCOUNT==0 && ANCOUNT==0 FORMERR/NOTIMP 放行以触发无 EDNS0 降级重试。
func verifyDNSQuestion(raw []byte, off, qdCount, anCount int, rcode uint16, wantQName string, wantQType uint16) (int, error) {
	if qdCount == 0 && anCount == 0 && (rcode == dnsRcodeFormErr || rcode == dnsRcodeNotImp) {
		return off, nil
	}
	if qdCount != 1 {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSBadQDCount, i18n.Int("count", qdCount))
	}
	next, gotName, err := decodeDNSName(raw, off)
	if err != nil {
		return 0, err
	}
	if next+4 > len(raw) {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	qtype := binary.BigEndian.Uint16(raw[next : next+2])
	qclass := binary.BigEndian.Uint16(raw[next+2 : next+4])
	want := netaddr.ToLowerASCII(strings.TrimSuffix(wantQName, "."))
	if gotName != want || qtype != wantQType || qclass != dnsClassIN {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSQuestionMismatch, i18n.BoundStr("name", gotName), i18n.Int("qtype", int(qtype)), i18n.Int("qclass", int(qclass)))
	}
	return next + 4, nil
}

func parseDNSAnswers(raw []byte, off, count int) ([]parsedDNSRecord, int, error) {
	if count == 0 {
		return nil, off, nil
	}
	if off < 0 || off > len(raw) || count > (len(raw)-off)/minDNSRecordBytes {
		return nil, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	records := make([]parsedDNSRecord, 0, count)
	for range count {
		rec, nextOff, err := parseSingleDNSAnswer(raw, off)
		if err != nil {
			return nil, 0, err
		}
		records = append(records, rec)
		off = nextOff
	}
	return records, off, nil
}

// parseAdditionalExtRcode 按 RFC 6891 §6.1.3 从 Additional OPT 记录提取高 8 位扩展 RCODE（左移 4 位合成 12 位 RCODE，如 BADVERS=16）。
func parseAdditionalExtRcode(raw []byte, off, nsCount, arCount int) (uint16, error) {
	if arCount == 0 {
		return 0, nil
	}
	if off < 0 || off > len(raw) || nsCount+arCount > (len(raw)-off)/minDNSRecordBytes {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	for range nsCount {
		_, _, _, nextOff, err := scanDNSRecordHeader(raw, off)
		if err != nil {
			return 0, err
		}
		off = nextOff
	}
	var extRcode uint16
	seenOPT := false
	for range arCount {
		isRoot, rtype, ttl0, nextOff, err := scanDNSRecordHeader(raw, off)
		if err != nil {
			return 0, err
		}
		off = nextOff
		if rtype != dnsTypeOPT {
			continue
		}
		if !isRoot || seenOPT {
			return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
		}
		seenOPT = true
		extRcode = uint16(ttl0) << 4
	}
	return extRcode, nil
}

func scanDNSRecordHeader(raw []byte, off int) (bool, uint16, byte, int, error) {
	next, isRoot, err := skipDNSWireName(raw, off)
	if err != nil {
		return false, 0, 0, 0, err
	}
	if next+10 > len(raw) {
		return false, 0, 0, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	rtype := binary.BigEndian.Uint16(raw[next : next+2])
	ttl0 := raw[next+4]
	rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
	if next+10+rdLen > len(raw) {
		return false, 0, 0, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	return isRoot, rtype, ttl0, next + 10 + rdLen, nil
}

func skipDNSWireName(raw []byte, off int) (int, bool, error) {
	if off < 0 || off >= len(raw) {
		return 0, false, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	if raw[off] == 0 {
		return off + 1, true, nil
	}
	for cur := off; cur < len(raw) && cur-off < maxDNSDecodedNameBytes+2; {
		b := raw[cur]
		switch {
		case b == 0:
			return cur + 1, false, nil
		case b&0xc0 == 0xc0:
			if _, err := validateCompressionPtr(raw, cur, cur); err != nil {
				return 0, false, err
			}
			return cur + 2, false, nil
		case b&0xc0 != 0:
			return 0, false, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
		default:
			cur += 1 + int(b)
		}
	}
	return 0, false, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
}

func parseSingleDNSAnswer(raw []byte, off int) (parsedDNSRecord, int, error) {
	next, name, err := decodeDNSName(raw, off)
	if err != nil {
		return parsedDNSRecord{}, 0, err
	}
	if next+10 > len(raw) {
		return parsedDNSRecord{}, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	rtype := binary.BigEndian.Uint16(raw[next : next+2])
	rclass := binary.BigEndian.Uint16(raw[next+2 : next+4])
	rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
	dataStart := next + 10
	if dataStart+rdLen > len(raw) {
		return parsedDNSRecord{}, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	rdata := raw[dataStart : dataStart+rdLen]
	if rtype == dnsTypeCNAME {
		cEnd, target, cErr := decodeDNSName(raw, dataStart)
		if cErr != nil || cEnd != dataStart+rdLen || target == "" {
			return parsedDNSRecord{}, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
		}
		rdata = []byte(target)
	}
	return parsedDNSRecord{name: name, rtype: rtype, class: rclass, rdata: rdata}, dataStart + rdLen, nil
}

func decodeDNSName(raw []byte, off int) (int, string, error) {
	if off < 0 || off >= len(raw) {
		return 0, "", i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	var labels []string
	cur, endOff, jumps, minPtr, decodedLen := off, -1, 0, off, 0
	for {
		if cur >= len(raw) {
			return 0, "", i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
		}
		b := raw[cur]
		if b == 0 {
			return finalizeDNSEndOff(endOff, cur+1), strings.Join(labels, "."), nil
		}
		label, nextCur, nextEnd, err := stepDNSNameByte(raw, cur, endOff, b, &jumps, &minPtr)
		if err != nil {
			return 0, "", err
		}
		if label != "" {
			nextLen, ok := addDecodedDNSLabelLen(decodedLen, len(label))
			if !ok {
				return 0, "", i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
			}
			decodedLen = nextLen
			labels = append(labels, label)
		}
		cur, endOff = nextCur, nextEnd
	}
}

func addDecodedDNSLabelLen(curLen, labelLen int) (int, bool) {
	add := labelLen
	if curLen > 0 {
		add++
	}
	if curLen+add > maxDNSDecodedNameBytes {
		return 0, false
	}
	return curLen + add, true
}

func finalizeDNSEndOff(endOff, fallback int) int {
	if endOff >= 0 {
		return endOff
	}
	return fallback
}

func stepDNSNameByte(raw []byte, cur, endOff int, b byte, jumps, minPtr *int) (string, int, int, error) {
	if b&0xc0 == 0xc0 {
		nextCur, nextEnd, err := followDNSCompressionPtr(raw, cur, endOff, jumps, minPtr)
		return "", nextCur, nextEnd, err
	}
	label, nextCur, err := readDNSLabel(raw, cur, b)
	return label, nextCur, endOff, err
}

func followDNSCompressionPtr(raw []byte, cur, endOff int, jumps, minPtr *int) (int, int, error) {
	*jumps++
	if *jumps > maxDNSNameJumps {
		return 0, 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	ptr, err := validateCompressionPtr(raw, cur, *minPtr)
	if err != nil {
		return 0, 0, err
	}
	*minPtr = ptr
	if endOff < 0 {
		endOff = cur + 2
	}
	return ptr, endOff, nil
}

func validateCompressionPtr(raw []byte, cur, minPtr int) (int, error) {
	if cur+1 >= len(raw) {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	ptr := int(binary.BigEndian.Uint16(raw[cur:cur+2]) & 0x3fff)
	if ptr < dnsHeaderBytes || ptr >= cur || ptr >= minPtr {
		return 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	return ptr, nil
}

func readDNSLabel(raw []byte, cur int, length byte) (string, int, error) {
	if length&0xc0 != 0 {
		return "", 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	n := int(length)
	if cur+1+n > len(raw) {
		return "", 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	label := netaddr.ToLowerASCII(string(raw[cur+1 : cur+1+n]))
	if !isSafeDNSLabel(label) {
		return "", 0, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	return label, cur + 1 + n, nil
}

func isSafeDNSLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func extractIPsFromAnswers(answers []parsedDNSRecord, qname string, qtype uint16) ([]netip.Addr, string, error) {
	target := netaddr.ToLowerASCII(strings.TrimSuffix(qname, "."))
	visited := make(map[string]bool, 4)
	cur := target
	var terminalCNAME string
	for range maxCNAMEHops {
		visited[cur] = true
		addrs, nextCNAME := scanAnswersForName(answers, cur, qtype)
		if len(addrs) > 0 {
			return addrs, "", nil
		}
		if nextCNAME == "" {
			return nil, terminalCNAME, nil
		}
		if visited[nextCNAME] {
			return nil, "", i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPCNAMELoop, i18n.BoundStr("host", nextCNAME))
		}
		terminalCNAME = nextCNAME
		cur = nextCNAME
	}
	return nil, "", i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSSHFPCNAMETooDeep, i18n.BoundStr("host", target))
}

func scanAnswersForName(answers []parsedDNSRecord, name string, qtype uint16) ([]netip.Addr, string) {
	var out []netip.Addr
	var nextCNAME string
	for _, rec := range answers {
		if rec.class != dnsClassIN || rec.name != name {
			continue
		}
		if addr, ok := decodeAnswerIP(rec, qtype); ok {
			out = append(out, addr)
		} else if rec.rtype == dnsTypeCNAME && nextCNAME == "" && len(rec.rdata) > 0 {
			nextCNAME = netaddr.ToLowerASCII(strings.TrimSuffix(string(rec.rdata), "."))
		}
	}
	return out, nextCNAME
}

func decodeAnswerIP(rec parsedDNSRecord, qtype uint16) (netip.Addr, bool) {
	if rec.rtype == dnsTypeA && qtype == dnsTypeA && len(rec.rdata) == 4 {
		return netip.AddrFrom4([4]byte(rec.rdata)), true
	}
	if rec.rtype == dnsTypeAAAA && qtype == dnsTypeAAAA && len(rec.rdata) == 16 {
		return netip.AddrFrom16([16]byte(rec.rdata)), true
	}
	return netip.Addr{}, false
}

func extractFirstCNAME(answers []parsedDNSRecord, qname string) string {
	target := netaddr.ToLowerASCII(strings.TrimSuffix(qname, "."))
	for _, rec := range answers {
		if rec.class == dnsClassIN && rec.rtype == dnsTypeCNAME && rec.name == target && len(rec.rdata) > 0 {
			return netaddr.ToLowerASCII(strings.TrimSuffix(string(rec.rdata), "."))
		}
	}
	return ""
}

func extractSSHFPFromAnswers(answers []parsedDNSRecord, qname string, authenticated bool) ([]ports.SSHFPRecord, string) {
	target := netaddr.ToLowerASCII(strings.TrimSuffix(qname, "."))
	var out []ports.SSHFPRecord
	var nextCNAME string
	for _, rec := range answers {
		if rec.class != dnsClassIN || rec.name != target {
			continue
		}
		if rec.rtype == dnsTypeCNAME && nextCNAME == "" && len(rec.rdata) > 0 {
			nextCNAME = netaddr.ToLowerASCII(strings.TrimSuffix(string(rec.rdata), "."))
			continue
		}
		if rec.rtype != dnsTypeSSHFP || len(rec.rdata) <= 2 {
			continue
		}
		fp, err := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{
			Algorithm:       rec.rdata[0],
			FingerprintType: rec.rdata[1],
			Digest:          rec.rdata[2:],
			Authenticated:   authenticated,
		})
		if err == nil {
			out = append(out, fp)
		}
	}
	return out, nextCNAME
}
