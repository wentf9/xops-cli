package yamlcodec

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/option"
)

func TestEnvFilterDTOOrderPreservingAndLegacyCompat(t *testing.T) {
	ef, err := option.ParseEnvFilter("LANG LC_* -LC_TIME BAR")
	if err != nil {
		t.Fatalf("ParseEnvFilter: %v", err)
	}
	dto := encodeEnvFilterDTO(ef)
	decoded, err := decodeEnvFilterDTO(dto)
	if err != nil {
		t.Fatalf("decodeEnvFilterDTO: %v", err)
	}
	if !decoded.Equal(ef) || decoded.Match("LC_TIME") || !decoded.Match("LC_ALL") || !decoded.Match("BAR") {
		t.Fatalf("YAML DTO round-trip lost order semantics: eq=%v lc_time=%v lc_all=%v bar=%v",
			decoded.Equal(ef), decoded.Match("LC_TIME"), decoded.Match("LC_ALL"), decoded.Match("BAR"))
	}

	starQ, err := option.ParseEnvFilter("* -?")
	if err != nil {
		t.Fatalf("ParseEnvFilter(* -?): %v", err)
	}
	decStarQ, err := decodeEnvFilterDTO(encodeEnvFilterDTO(starQ))
	if err != nil || !decStarQ.Equal(starQ) || !decStarQ.Match("FOO") || decStarQ.Match("A") {
		t.Fatalf("YAML DTO round-trip (* -?) broken: err=%v foo=%v a=%v", err, decStarQ.Match("FOO"), decStarQ.Match("A"))
	}

	legacy, err := decodeEnvFilterDTO(&EnvFilterDTO{Clear: []string{"FOO"}, Added: []string{"LANG", "LC_*"}})
	if err != nil || !legacy.Match("LANG") || !legacy.Match("LC_ALL") || legacy.Match("FOO") {
		t.Fatalf("legacy Clear/Added EnvFilterDTO decode failed: err=%v", err)
	}
	if _, err := decodeEnvFilterDTO(&EnvFilterDTO{Rules: []string{"LANG"}, Added: []string{"LANG"}}); !errors.Is(err, option.ErrInvalidEnvFilter) {
		t.Fatalf("mixed Rules+Added EnvFilterDTO must fail with ErrInvalidEnvFilter, got %v", err)
	}
}
