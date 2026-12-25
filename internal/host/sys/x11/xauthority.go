package x11

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	xauthFamilyInternet  uint16 = 0
	xauthFamilyInternet6 uint16 = 6
	xauthFamilyLocalHost uint16 = 252
	xauthFamilyLocal     uint16 = 256
	xauthFamilyWild      uint16 = 65535
)

type xauthRecord struct {
	family  uint16
	address []byte
	number  []byte
	name    []byte
	data    []byte
}

func readAndMatchXAuthorityFile(
	ctx context.Context,
	readFS ports.OperatorReadFS,
	path pathalg.LocalSourcePath,
	disp Display,
	localHost string,
	entropy ports.Entropy,
) (*secret.EphemeralBox, bool, error) {
	if readFS == nil {
		return nil, false, nil
	}
	var raw []byte
	err := readFS.WithOperatorRead(ctx, path, pathalg.SymlinkFollowOperatorSource, func(r ports.BoundedReadHandle, size int64) error {
		if size > maxXAuthorityBytes {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", maxXAuthorityBytes))
		}
		buf, rErr := io.ReadAll(io.LimitReader(r, maxXAuthorityBytes+1))
		if rErr != nil {
			clear(buf)
			return rErr
		}
		if int64(len(buf)) > maxXAuthorityBytes {
			clear(buf)
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", maxXAuthorityBytes))
		}
		raw = buf
		return nil
	})
	defer clear(raw)
	if err != nil {
		return nil, false, err
	}
	return sealMatchedXAuthorityBytes(raw, disp, localHost, entropy, false)
}

func sealMatchedXAuthorityBytes(
	raw []byte,
	disp Display,
	localHost string,
	entropy ports.Entropy,
	allowAnyHostOnUniqueDisplayMatch bool,
) (*secret.EphemeralBox, bool, error) {
	cookie, found, err := matchXAuthorityCookie(raw, disp, localHost, allowAnyHostOnUniqueDisplayMatch)
	defer clear(cookie)
	if err != nil || !found {
		return nil, false, err
	}
	sealed, err := sealCookie(entropy, cookie)
	if err != nil {
		return nil, false, err
	}
	return sealed, true, nil
}

func sealCookie(entropy ports.Entropy, rawCookie []byte) (*secret.EphemeralBox, error) {
	if len(rawCookie) == 0 {
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostInvalidField, i18n.Str("field", "x11_cookie"))
	}
	cookieCopy := bytes.Clone(rawCookie)
	defer clear(cookieCopy)
	var sealed *secret.EphemeralBox
	err := secret.WithBytes(cookieCopy, func(box *secret.SecretBox) error {
		var sErr error
		sealed, sErr = secret.SealEphemeral(entropy, box)
		return sErr
	})
	if err != nil {
		return nil, err
	}
	return sealed, nil
}

func matchXAuthorityCookie(
	raw []byte,
	disp Display,
	localHost string,
	allowAnyHostFallback bool,
) ([]byte, bool, error) {
	records, err := parseXAuthorityRecords(raw)
	if err != nil {
		return nil, false, err
	}
	dispNumStr := disp.DisplayNumberString()
	bestScore := 0
	var bestData []byte
	var fallbackData []byte
	for _, rec := range records {
		if string(rec.name) != x11AuthProtoMIT || len(rec.data) == 0 {
			continue
		}
		exactNum, numOK := matchXAuthDisplayNumber(rec.number, dispNumStr)
		if !numOK {
			continue
		}
		if fallbackData == nil {
			fallbackData = rec.data
		}
		addrScore := scoreXAuthAddressMatch(rec.family, rec.address, disp, localHost)
		if addrScore == 0 {
			continue
		}
		score := addrScore * 2
		if exactNum {
			score++
		}
		if score > bestScore {
			bestScore = score
			bestData = rec.data
		}
	}
	if bestData != nil {
		return bytes.Clone(bestData), true, nil
	}
	if allowAnyHostFallback && fallbackData != nil {
		return bytes.Clone(fallbackData), true, nil
	}
	return nil, false, nil
}

func parseXAuthorityRecords(raw []byte) ([]xauthRecord, error) {
	var records []xauthRecord
	off := 0
	for off < len(raw) {
		if len(raw)-off < 2 {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostInvalidField, i18n.Str("field", "Xauthority"))
		}
		family := binary.BigEndian.Uint16(raw[off : off+2])
		off += 2
		var (
			address, number, name, data []byte
			ok                          bool
		)
		if address, off, ok = readXAuthStringField(raw, off); !ok {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostInvalidField, i18n.Str("field", "Xauthority"))
		}
		if number, off, ok = readXAuthStringField(raw, off); !ok {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostInvalidField, i18n.Str("field", "Xauthority"))
		}
		if name, off, ok = readXAuthStringField(raw, off); !ok {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostInvalidField, i18n.Str("field", "Xauthority"))
		}
		if data, off, ok = readXAuthStringField(raw, off); !ok {
			return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostInvalidField, i18n.Str("field", "Xauthority"))
		}
		records = append(records, xauthRecord{
			family:  family,
			address: address,
			number:  number,
			name:    name,
			data:    data,
		})
	}
	return records, nil
}

func readXAuthStringField(raw []byte, off int) ([]byte, int, bool) {
	if len(raw)-off < 2 {
		return nil, off, false
	}
	n := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if len(raw)-off < n {
		return nil, off, false
	}
	return raw[off : off+n], off + n, true
}

func matchXAuthDisplayNumber(recNum []byte, wantNum string) (exact bool, matched bool) {
	if len(recNum) == 0 {
		return false, true
	}
	if string(recNum) == wantNum {
		return true, true
	}
	return false, false
}

func scoreXAuthAddressMatch(family uint16, addr []byte, disp Display, localHost string) int {
	if family == xauthFamilyWild {
		return 1
	}
	switch disp.Kind() {
	case DisplayKindUnixLocal:
		return scoreUnixLocalXAuth(family, addr, localHost)
	case DisplayKindUnixPath:
		return scoreUnixPathXAuth(family, addr, disp, localHost)
	case DisplayKindTCP:
		return scoreTCPXAuth(family, addr, disp, localHost)
	default:
		return 0
	}
}

func scoreUnixLocalXAuth(family uint16, addr []byte, localHost string) int {
	switch family {
	case xauthFamilyLocal:
		if localHost != "" && string(addr) == localHost {
			return 4
		}
	case xauthFamilyLocalHost:
		return 3
	case xauthFamilyInternet:
		if ip, ok := parseXAuthIPv4(addr); ok && ip.IsLoopback() {
			return 2
		}
	case xauthFamilyInternet6:
		if ip, ok := parseXAuthIPv6(addr); ok && ip.IsLoopback() {
			return 2
		}
	}
	return 0
}

func scoreUnixPathXAuth(family uint16, addr []byte, disp Display, localHost string) int {
	switch family {
	case xauthFamilyLocal:
		addrStr := string(addr)
		if localHost != "" && addrStr == localHost {
			return 4
		}
		sockPath := disp.SocketPath()
		if addrStr == sockPath || addrStr == strings.TrimSuffix(sockPath, ":"+disp.DisplayNumberString()) {
			return 4
		}
	case xauthFamilyLocalHost:
		return 3
	}
	return 0
}

func scoreTCPXAuth(family uint16, addr []byte, disp Display, localHost string) int {
	if dispIP, hasIP := disp.IP().Get(); hasIP {
		return scoreTCPIPXAuth(family, addr, dispIP, localHost)
	}
	host := disp.Host()
	if netaddr.EqualFoldASCII(host, "localhost") {
		return scoreTCPLocalhostXAuth(family, addr, localHost)
	}
	if family == xauthFamilyLocal && (string(addr) == host || (localHost != "" && netaddr.EqualFoldASCII(host, localHost) && string(addr) == localHost)) {
		return 4
	}
	return 0
}

func scoreTCPIPXAuth(family uint16, addr []byte, dispIP netip.Addr, localHost string) int {
	switch family {
	case xauthFamilyInternet:
		if dispIP.Is4() {
			if ip, ok := parseXAuthIPv4(addr); ok && ip == dispIP {
				return 4
			}
		}
	case xauthFamilyInternet6:
		if dispIP.Is6() {
			if ip, ok := parseXAuthIPv6(addr); ok && ip == dispIP {
				return 4
			}
		}
	case xauthFamilyLocal:
		if dispIP.IsLoopback() && localHost != "" && string(addr) == localHost {
			return 3
		}
	case xauthFamilyLocalHost:
		if dispIP.IsLoopback() {
			return 2
		}
	}
	return 0
}

func scoreTCPLocalhostXAuth(family uint16, addr []byte, localHost string) int {
	switch family {
	case xauthFamilyInternet:
		if ip, ok := parseXAuthIPv4(addr); ok && ip.IsLoopback() {
			return 4
		}
	case xauthFamilyInternet6:
		if ip, ok := parseXAuthIPv6(addr); ok && ip.IsLoopback() {
			return 4
		}
	case xauthFamilyLocal:
		if (localHost != "" && string(addr) == localHost) || string(addr) == "localhost" {
			return 3
		}
	case xauthFamilyLocalHost:
		return 2
	}
	return 0
}

func parseXAuthIPv4(addr []byte) (netip.Addr, bool) {
	if len(addr) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(addr)), true
}

func parseXAuthIPv6(addr []byte) (netip.Addr, bool) {
	if len(addr) != 16 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(addr)), true
}
