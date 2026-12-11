package security_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/security"
)

func TestAuditCommandModeParseAndCodec(t *testing.T) {
	assertAuditCommandModeZeroFailClosed(t)
	cases := []struct {
		raw  string
		want security.AuditCommandMode
		str  string
	}{
		{"redacted", security.AuditCommandModeRedacted, "redacted"},
		{"  REDACTED ", security.AuditCommandModeRedacted, "redacted"},
		{"full", security.AuditCommandModeFull, "full"},
		{"off", security.AuditCommandModeOff, "off"},
	}
	for _, tc := range cases {
		assertAuditCommandModeRoundTrip(t, tc.raw, tc.want, tc.str)
	}
	for _, bad := range []string{"", " ", "none", "raw", "invalid"} {
		if _, err := security.ParseAuditCommandMode(bad); !errors.Is(err, security.ErrInvalidAuditCommandMode) {
			t.Fatalf("非法模式 %q 期望 ErrInvalidAuditCommandMode，实际=%v", bad, err)
		}
	}
	dst := security.AuditCommandModeFull
	if err := dst.UnmarshalText([]byte("bogus")); !errors.Is(err, security.ErrInvalidAuditCommandMode) || dst != security.AuditCommandModeInvalid {
		t.Fatalf("非法 UnmarshalText 须重置为零值并报错: dst=%v err=%v", dst, err)
	}
}

func assertAuditCommandModeZeroFailClosed(t *testing.T) {
	t.Helper()
	var zero security.AuditCommandMode
	if zero.IsValid() || !zero.IsZero() || zero.String() != "invalid" {
		t.Fatalf("零值 AuditCommandMode 必须失败关闭: valid=%v zero=%v str=%q", zero.IsValid(), zero.IsZero(), zero.String())
	}
	if _, err := zero.MarshalText(); !errors.Is(err, security.ErrInvalidAuditCommandMode) {
		t.Fatalf("零值 MarshalText 期望 ErrInvalidAuditCommandMode，实际=%v", err)
	}
}

func assertAuditCommandModeRoundTrip(t *testing.T, raw string, want security.AuditCommandMode, str string) {
	t.Helper()
	got, err := security.ParseAuditCommandMode(raw)
	if err != nil || got != want || !got.IsValid() || got.IsZero() || got.String() != str {
		t.Fatalf("ParseAuditCommandMode(%q) = (%v, %v), want %v", raw, got, err, want)
	}
	txt, err := got.MarshalText()
	if err != nil || string(txt) != str {
		t.Fatalf("MarshalText(%v) = (%q, %v)", got, string(txt), err)
	}
	var round security.AuditCommandMode
	if err := round.UnmarshalText(txt); err != nil || round != got {
		t.Fatalf("UnmarshalText(%q) = (%v, %v)", string(txt), round, err)
	}
}

func TestRedactInlineSecretsMatrix(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		forbidden []string
		required  []string
	}{
		{
			name:      "BearerAndBasicHeaders",
			in:        `curl -H "Authorization: Bearer eyJ-secret-jwt" -H "Authorization: Basic dXNlcjpwYXNz" https://api.example.com`,
			forbidden: []string{"eyJ-secret-jwt", "dXNlcjpwYXNz"},
			required:  []string{"Authorization: Bearer [REDACTED]", "Authorization: Basic [REDACTED]", "https://api.example.com"},
		},
		{
			name:      "URLCredentialsAndQueryToken",
			in:        "curl https://alice:s3cr3tPass@api.example.com/v1?token=tok_live_999&page=2",
			forbidden: []string{"s3cr3tPass", "tok_live_999"},
			required:  []string{"https://alice:[REDACTED]@api.example.com/v1?token=[REDACTED]&page=2"},
		},
		{
			name:      "PEMPrivateKeyBlock",
			in:        "cat <<'EOF' > /tmp/k\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeydata\n-----END RSA PRIVATE KEY-----\nEOF",
			forbidden: []string{"MIIEowIBAAKCAQEAsecretkeydata"},
			required:  []string{"[REDACTED_PRIVATE_KEY]", "cat <<'EOF' > /tmp/k"},
		},
		{
			name:      "ToolSpecificShortFlags",
			in:        "sudo sshpass -p hunter2 ssh ops@host && mysql -u root -pmysqlSecret appdb && redis-cli -a redisSecret ping",
			forbidden: []string{"hunter2", "mysqlSecret", "redisSecret"},
			required:  []string{"sshpass -p [REDACTED]", "mysql -u root -p[REDACTED] appdb", "redis-cli -a [REDACTED] ping"},
		},
		{
			name:      "CurlUserPassPreservesSudoUser",
			in:        "sudo -u root curl -u admin:curlPass123 --proxy-user puser:pSecret https://example.com",
			forbidden: []string{"curlPass123", "pSecret"},
			required:  []string{"sudo -u root", "-u admin:[REDACTED]", "--proxy-user puser:[REDACTED]"},
		},
		{
			name:      "CompoundEnvAndJSONPayload",
			in:        `DB_PASSWORD=dbSec1 AWS_SECRET_ACCESS_KEY=awsSec2 curl --db-password cliSec3 -d '{"password":"jsonSec4","user":"bob"}' https://h`,
			forbidden: []string{"dbSec1", "awsSec2", "cliSec3", "jsonSec4"},
			required:  []string{"DB_PASSWORD=[REDACTED]", "AWS_SECRET_ACCESS_KEY=[REDACTED]", "--db-password [REDACTED]", `"password":[REDACTED]`, `"user":"bob"`},
		},
		{
			name:     "BenignCommandsUntouched",
			in:       "pwd && echo basic info && ssh -o PreferredAuthentications=publickey host && mysql -u root -p appdb",
			required: []string{"pwd && echo basic info && ssh -o PreferredAuthentications=publickey host && mysql -u root -p appdb"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := security.RedactInlineSecrets(tc.in)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("未脱敏敏感片段 %q:\nin:  %s\ngot: %s", f, tc.in, got)
				}
			}
			for _, r := range tc.required {
				if !strings.Contains(got, r) {
					t.Fatalf("缺少预期保留/脱敏片段 %q:\nin:  %s\ngot: %s", r, tc.in, got)
				}
			}
		})
	}
}
