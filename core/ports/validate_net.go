package ports

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

func normalizeKnownStores(raw []string) ([]string, error) {
	stores, err := secret.NormalizeStoreNames(raw)
	if err != nil {
		return nil, domi18n.WrapS(ErrInvalidArgument, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "vault_status"))
	}
	return stores, nil
}

func formatTUNUnitAddr(isEthernet bool, unit uint32) string {
	p := "tun"
	if isEthernet {
		p = "tap"
	}
	if unit == TUNUnitAny {
		return p + "any"
	}
	return fmt.Sprintf("%s%d", p, unit)
}

func isValidTUNUnit(u uint32) bool { return u <= maxTUNUnit || u == TUNUnitAny }

func validateShellProbeFields(dialect execution.LaunchDialect, interp execution.Interpreter, osFamily string, stage uint8, rawBanner string) (execution.LaunchProfile, string, error) {
	if !dialect.IsValid() || !interp.IsValid() || (stage != 1 && stage != 2) ||
		(osFamily != "" && !isValidASCIIToken(osFamily, maxPortTokenLen)) {
		return algebraic.Zero[execution.LaunchProfile](), "", fieldErr(ErrInvalidArgument, "shell_probe_result")
	}
	profile, e1 := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(dialect), Interpreter: interp, Login: execution.LoginModeInherit})
	banner, e2 := sanitizeBoundedText(rawBanner, maxPortDetailBytes, true, ErrInvalidArgument)
	if err := cmp.Or(e1, e2); err != nil {
		return algebraic.Zero[execution.LaunchProfile](), "", domi18n.WrapSentinel(ErrInvalidArgument, err)
	}
	return profile, banner, nil
}

func validateTypedForwardFields(dir ForwardDirection, bindKind, targetKind ForwardEndpointKind, bindAddr, targetAddr string) (string, string, error) {
	bind, e1 := sanitizeBoundedText(bindAddr, maxPortDetailBytes, false, ErrInvalidArgument)
	allowEmptyTarget := dir == ForwardDynamic || (dir == ForwardRemote && targetKind == ForwardEndpointInvalid)
	target, e2 := sanitizeBoundedText(targetAddr, maxPortDetailBytes, allowEmptyTarget, ErrInvalidArgument)
	validKinds := isValidTypedForwardKinds(dir, bindKind, targetKind, target)
	if !dir.IsValid() || dir == ForwardTUN || cmp.Or(e1, e2) != nil || !validKinds {
		return "", "", fieldErr(ErrInvalidArgument, "forward_spec")
	}
	return bind, target, nil
}

func isValidTypedForwardKinds(dir ForwardDirection, bindKind, targetKind ForwardEndpointKind, target string) bool {
	switch dir {
	case ForwardDynamic:
		return bindKind.IsValid() && targetKind == ForwardEndpointInvalid && target == ""
	case ForwardRemote:
		if targetKind == ForwardEndpointInvalid && target == "" {
			return bindKind == ForwardEndpointTCP
		}
		return bindKind.IsValid() && targetKind.IsValid() && target != ""
	default:
		return bindKind.IsValid() && targetKind.IsValid() && target != ""
	}
}

func isValidForwardFields(valid bool, dir ForwardDirection, bindKind, targetKind ForwardEndpointKind, bindAddr, targetAddr string, hasTUN, tunValid bool) bool {
	if !valid || !dir.IsValid() || bindAddr == "" {
		return false
	}
	if dir == ForwardTUN {
		return hasTUN && tunValid && targetAddr != "" && bindKind == ForwardEndpointInvalid && targetKind == ForwardEndpointInvalid
	}
	return !hasTUN && isValidTypedForwardKinds(dir, bindKind, targetKind, targetAddr)
}

func validatePublicKeyFields(algo string, fpValid bool, blob []byte, comment string) ([]byte, string, error) {
	if !isValidASCIIToken(algo, maxKeyAlgoBytes) || !fpValid || len(blob) == 0 || len(blob) > maxWireBlobBytes {
		return nil, "", fieldErr(ErrInvalidArgument, "public_key_info")
	}
	cleanComment, err := sanitizeBoundedText(comment, maxPortDetailBytes, true, ErrInvalidArgument)
	if err != nil {
		return nil, "", err
	}
	return bytes.Clone(blob), cleanComment, nil
}

func validateSignatureFields(format string, blob []byte) ([]byte, error) {
	if !isValidASCIIToken(format, maxKeyAlgoBytes) || len(blob) == 0 || len(blob) > maxWireBlobBytes {
		return nil, fieldErr(ErrInvalidArgument, "signature")
	}
	return bytes.Clone(blob), nil
}

func validateSSHFPFields(algo, fpType uint8, digest []byte) ([]byte, error) {
	wantLen := 0
	switch fpType {
	case sshfpTypeSHA1Code:
		wantLen = sshfpSHA1Bytes
	case sshfpTypeSHA256Code:
		wantLen = sshfpSHA256Bytes
	}
	if algo == 0 || wantLen == 0 || len(digest) != wantLen {
		return nil, fieldErr(ErrInvalidArgument, "sshfp_record")
	}
	return bytes.Clone(digest), nil
}

func validateHostTrustCheckFields(statusValid, epValid, presentedValid bool, expected []inventory.KeyFingerprint, rawReason string) ([]inventory.KeyFingerprint, string, error) {
	if !statusValid || !epValid || !presentedValid || slices.ContainsFunc(expected, inventory.KeyFingerprint.IsZero) {
		return nil, "", fieldErr(ErrInvalidArgument, "host_trust_check")
	}
	reason, err := sanitizeBoundedText(rawReason, maxPortDetailBytes, true, ErrInvalidArgument)
	if err != nil {
		return nil, "", err
	}
	return cloneSliceNilIfEmpty(expected), reason, nil
}

func validateRemoteAnchorFields(typeValid, hasDevIno bool, dev, ino uint64) error {
	if !typeValid || (!hasDevIno && (dev != 0 || ino != 0)) {
		return fieldErr(ErrInvalidArgument, "remote_file_anchor")
	}
	return nil
}

func validateRemotePrecond[A interface{ IsValid() bool }](noClobber bool, anc algebraic.Option[A]) bool {
	a, ok := anc.Get()
	return !ok || (a.IsValid() && !noClobber)
}

func validateRemoteStatBase(keyValid, typeValid bool, size int64, modTime time.Time, field string) (time.Time, error) {
	if !keyValid || !typeValid || size < 0 {
		return time.Time{}, fieldErr(ErrInvalidArgument, field)
	}
	return normalizeOptionalModTime(modTime, ErrInvalidArgument)
}

func validateVaultStatusFields(
	stateValid bool,
	rawStores []string,
	rawDetail string,
	unlockModeSet, unlockModeValid bool,
	promptTimeout algebraic.Option[algebraic.Duration],
) ([]string, string, error) {
	detail, e1 := sanitizeBoundedText(rawDetail, maxPortDetailBytes, true, ErrInvalidArgument)
	stores, e2 := normalizeKnownStores(rawStores)
	pt, hasPT := promptTimeout.Get()
	optBad := (unlockModeSet && !unlockModeValid) || (hasPT && !pt.IsPositive())
	if !stateValid || optBad || cmp.Or(e1, e2) != nil {
		return nil, "", cmp.Or(e1, e2, fieldErr(ErrInvalidArgument, "vault_status"))
	}
	return stores, detail, nil
}

func validatePTYFields(term string, sizeValid bool) error {
	switch {
	case !isValidASCIIToken(term, maxPortTokenLen):
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "term"), domi18n.BoundStr("value", term))
	case !sizeValid:
		return domi18n.WrapSentinel(ErrInvalidArgument, ErrInvalidTTYSize)
	default:
		return nil
	}
}

func validateMuxControlReq(actionValid, needsFwd, pathValid, hasFwd, fwdValid bool) error {
	if !actionValid || !pathValid || (needsFwd && (!hasFwd || !fwdValid)) || (!needsFwd && hasFwd) {
		return fieldErr(ErrInvalidArgument, "mux_control_request")
	}
	return nil
}

func validatePrivilegeRequestFields(
	method PrivilegeMethod,
	cmdValid bool,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	promptPattern algebraic.Option[string],
) error {
	u, hasU := targetUser.Get()
	d, hasD := timeout.Get()
	if !method.IsValid() || !cmdValid || (hasU && !u.IsValid()) || (hasD && !d.IsPositive()) {
		return fieldErr(ErrInvalidArgument, "privilege_request")
	}
	if pat, hasP := promptPattern.Get(); hasP {
		if method == PrivilegeMethodSudo {
			return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
		}
		if len(pat) == 0 || len(pat) > maxPromptPatternBytes || hasForbiddenControl(pat) {
			return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "prompt_pattern"))
		}
		if _, err := regexp.Compile(pat); err != nil {
			return domi18n.WrapS(ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
		}
	}
	return nil
}

func isValidForwardBindGatewayPorts(gw option.GatewayPortsMode) bool {
	return gw == option.GatewayPortsUnset || gw.IsSet()
}

func isValidForwardBindAddressFamily(af option.AddressFamily) bool {
	return af == option.AddressFamilyUnset || af.IsSet()
}

func validateForwardBindOptions(
	gw option.GatewayPortsMode,
	mask algebraic.Option[option.StreamLocalBindMask],
	af option.AddressFamily,
	confineRoot algebraic.Option[pathalg.LocalDir],
) error {
	if !isValidForwardBindGatewayPorts(gw) {
		return fieldErr(ErrInvalidArgument, "gateway_ports")
	}
	if !isValidForwardBindMask(mask) {
		return fieldErr(ErrInvalidArgument, "stream_local_bind_mask")
	}
	if !isValidForwardBindAddressFamily(af) {
		return fieldErr(ErrInvalidArgument, "address_family")
	}
	if !isValidForwardBindConfineRoot(confineRoot) {
		return fieldErr(ErrInvalidArgument, "confine_unix_root")
	}
	return nil
}

func isValidForwardBindMask(mask algebraic.Option[option.StreamLocalBindMask]) bool {
	m, ok := mask.Get()
	return !ok || (m.IsValid() && (^m.Value()&0o777) != 0)
}

func isValidForwardBindConfineRoot(confineRoot algebraic.Option[pathalg.LocalDir]) bool {
	dir, ok := confineRoot.Get()
	if !ok {
		return true
	}
	return dir.IsValid() && dir.IsAbs() && !isFilesystemRootLocalDir(dir)
}

func isFilesystemRootLocalDir(dir pathalg.LocalDir) bool {
	if !dir.IsValid() {
		return false
	}
	s := dir.String()
	switch dir.Kind() {
	case pathalg.LocalPathPOSIXAbs:
		return s == "/"
	case pathalg.LocalPathWindowsDrive:
		return len(s) == 3 && strings.HasSuffix(s, ":/")
	default:
		return false
	}
}
