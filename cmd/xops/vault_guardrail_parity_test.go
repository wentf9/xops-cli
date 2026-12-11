package main

import (
	"fmt"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/host/vault"
)

type stubVaultControlPort struct {
	ports.VaultControlPort
}

func TestVaultGuardrailParity_StoreNamesAcrossDomainRouterAndYAML(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctrl := &stubVaultControlPort{}
	cases := []struct {
		name    string
		store   string
		wantErr bool
	}{
		{"valid_simple", "offline", false},
		{"valid_punct", "_prod.vault-01", false},
		{"valid_64b", strings.Repeat("a", 64), false},
		{"valid_128b", strings.Repeat("a", 128), false},
		{"reject_empty", "", true},
		{"reject_space", "my vault", true},
		{"reject_slash", "team/prod", true},
		{"reject_backslash", `team\prod`, true},
		{"reject_win_con", "CON", true},
		{"reject_win_con_ext", "con.txt", true},
		{"reject_unicode", "凭据库", true},
		{"reject_leading_dot", ".hidden", true},
		{"reject_trailing_dot", "hidden.", true},
		{"reject_leading_dash", "-dash", true},
		{"reject_over_128b", strings.Repeat("a", 129), true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			valErr := secret.ValidateStoreName(tc.store)
			_, refErr := secret.NewRef(tc.store, "item-1")
			_, routerErr := vault.NewControlRouter(vault.ControlRouterSpec{
				Controls: map[string]ports.VaultControlPort{tc.store: ctrl},
			})
			yamlStoreRaw := fmt.Sprintf("version: 2\ninventory: {}\nvault:\n  stores:\n    %q:\n      kind: none\n", tc.store)
			_, _, yamlStoreErr := yamlcodec.DecodeConfigDocumentYAML([]byte(yamlStoreRaw))

			if (valErr != nil) != tc.wantErr ||
				(refErr != nil) != tc.wantErr ||
				(routerErr != nil) != tc.wantErr ||
				(yamlStoreErr != nil) != tc.wantErr {
				t.Fatalf("store=%q 裁决漂移 (wantErr=%v): ValidateStoreName=%v NewRef=%v ControlRouter=%v YAML=%v",
					tc.store, tc.wantErr, valErr, refErr, routerErr, yamlStoreErr)
			}
			if tc.store != "" {
				yamlDefRaw := fmt.Sprintf("version: 2\ninventory: {}\nvault:\n  default_store: %q\n", tc.store)
				_, _, yamlDefErr := yamlcodec.DecodeConfigDocumentYAML([]byte(yamlDefRaw))
				if (yamlDefErr != nil) != tc.wantErr {
					t.Fatalf("default_store=%q 裁决漂移 (wantErr=%v): YAML=%v", tc.store, tc.wantErr, yamlDefErr)
				}
			}
		})
	}
}

func TestVaultGuardrailParity_ProtectedPathGlobsAcrossDomainAndYAML(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name    string
		glob    string
		wantErr bool
	}{
		{"valid_etc_wildcard", "/etc/*", false},
		{"valid_char_class", "/var/lib/app-[0-9]/*", false},
		{"valid_question_mark", "/opt/svc-?/secret.key", false},
		{"reject_empty", "", true},
		{"reject_unclosed_bracket", "/etc/[unclosed", true},
		{"reject_reversed_range", "/etc/[z-a]", true},
		{"reject_empty_bracket", "/etc/[]", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			domErr := security.ValidateGlob(tc.glob)
			yamlRaw := fmt.Sprintf("version: 2\ninventory: {}\npolicy:\n  guardrail:\n    protected_paths: [%q]\n", tc.glob)
			_, _, yamlErr := yamlcodec.DecodeConfigDocumentYAML([]byte(yamlRaw))
			if (domErr != nil) != tc.wantErr || (yamlErr != nil) != tc.wantErr {
				t.Fatalf("protected_paths glob=%q 裁决漂移 (wantErr=%v): security.ValidateGlob=%v yamlcodec=%v",
					tc.glob, tc.wantErr, domErr, yamlErr)
			}
		})
	}
}
