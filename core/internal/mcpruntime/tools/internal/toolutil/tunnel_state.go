package toolutil

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MaxTunnelRequestIDLen = 128
	MaxTunnelIdemEntries  = 256
	MinTunnelTTLSeconds   = 1
	MaxTunnelTTLSeconds   = 86400
)

const (
	TunnelKindForward = "forward"
	TunnelKindMux     = "mux"
)

func ValidateRequestID(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > MaxTunnelRequestIDLen || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%w: request_id is invalid", protocol.ErrInvalidParams)
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: request_id is invalid", protocol.ErrInvalidParams)
		}
	}
	return raw, nil
}

func ValidateTunnelRequestID(raw string) (string, error) { return ValidateRequestID(raw) }

func ValidateTTLSeconds(opt algebraic.Option[uint64], hasClock bool) (uint64, error) {
	v, ok := opt.Get()
	if !ok {
		return 0, nil
	}
	if v < MinTunnelTTLSeconds || v > MaxTunnelTTLSeconds {
		return 0, fmt.Errorf("%w: ttl_seconds value %d is out of range [%d, %d]", protocol.ErrInvalidParams, v, MinTunnelTTLSeconds, MaxTunnelTTLSeconds)
	}
	if !hasClock {
		return 0, errors.New("tunnel ttl_seconds requires Clock configured on MCP Registry")
	}
	return v, nil
}

func ValidateTunnelTTL(opt algebraic.Option[uint64], hasClock bool) (uint64, error) {
	return ValidateTTLSeconds(opt, hasClock)
}

func ComputeForwardSpecDigest(
	target string,
	planDig plan.PlanDigest,
	spec ports.ForwardSpec,
	bindOpts ports.ForwardBindOptions,
	ttlSec uint64,
) (string, error) {
	specJSON, err := protocol.MarshalCanonical(spec)
	if err != nil {
		return "", err
	}
	bindJSON, err := protocol.MarshalCanonical(bindOpts)
	if err != nil {
		return "", err
	}
	return hashCanonicalParts(
		TunnelKindForward,
		strings.TrimSpace(target),
		planDig.String(),
		string(specJSON),
		string(bindJSON),
		strconv.FormatUint(ttlSec, 10),
	), nil
}

func ComputeMuxSpecDigest(
	target string,
	planDig plan.PlanDigest,
	socketPath, ctrlMaster, ctrlPersist string,
	pol option.EffectivePolicy,
	ttlSec uint64,
) string {
	cp := pol.Control()
	return hashCanonicalParts(
		TunnelKindMux,
		strings.TrimSpace(target),
		planDig.String(),
		strings.TrimSpace(socketPath),
		strings.TrimSpace(ctrlMaster),
		strings.TrimSpace(ctrlPersist),
		cp.EffectiveMaster().String(),
		cp.EffectivePersist().String(),
		cp.Path().String(),
		strconv.FormatUint(ttlSec, 10),
	)
}

func ComputeGUISessionSpecDigest(
	target string,
	planDig plan.PlanDigest,
	spec ucobs.GUISessionSpec,
	ttlSec uint64,
) string {
	return hashCanonicalParts(
		"gui_session",
		strings.TrimSpace(target),
		planDig.String(),
		spec.Kind.String(),
		strconv.Itoa(spec.DisplayNum),
		strconv.FormatBool(spec.UseUnixSocket),
		strconv.FormatBool(spec.AllowNonLoopbackBind),
		strings.TrimSpace(spec.LocalBindHost),
		strconv.FormatUint(uint64(spec.LocalBindPort), 10),
		strconv.FormatUint(ttlSec, 10),
	)
}

func hashCanonicalParts(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(strconv.Itoa(len(p))))
		_, _ = h.Write([]byte{':'})
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

type TunnelListItem = wirecodec.TunnelListItem
