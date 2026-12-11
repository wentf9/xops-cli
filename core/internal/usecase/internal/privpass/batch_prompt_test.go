package privpass_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

type captureSecretPromptInteraction struct {
	reqs []ports.SecretPromptRequest
}

func (*captureSecretPromptInteraction) CanInteract() bool { return true }
func (*captureSecretPromptInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*captureSecretPromptInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
//xops:borrowed
func (c *captureSecretPromptInteraction) PromptSecret(_ context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	c.reqs = append(c.reqs, req)
	return secret.WithBytes([]byte("pw"), func(box *secret.SecretBox) error { return fn(box) })
}

func TestFormatBatchNodes(t *testing.T) {
	long60A := strings.Repeat("a", 60)
	long60B := strings.Repeat("b", 60)
	long60C := strings.Repeat("c", 60)
	long128 := strings.Repeat("n", 128)
	longUTF8Bytes150 := strings.Repeat("测", 50)

	cases := []struct {
		name string
		in   []string
		want string
	}{
		{name: "empty_fallback", in: nil, want: "batch"},
		{name: "blank_fallback", in: []string{"", "   "}, want: "batch"},
		{name: "single_node", in: []string{"web-02"}, want: "web-02"},
		{name: "single_dedup", in: []string{"web-02", "web-02"}, want: "web-02"},
		{name: "two_nodes", in: []string{"web-01", "web-02"}, want: "web-01, web-02"},
		{name: "three_nodes", in: []string{"web-01", "web-02", "web-03"}, want: "web-01, web-02, web-03"},
		{name: "five_nodes_truncated", in: []string{"web-01", "web-02", "web-03", "web-04", "web-05"}, want: "web-01, web-02, web-03 +2"},
		{name: "dedup_and_trim", in: []string{" web-01 ", "web-02", "web-01", "web-03", "web-04"}, want: "web-01, web-02, web-03 +1"},
		{name: "byte_budget_reduces_visible", in: []string{long60A, long60B, long60C}, want: long60A + ", " + long60B + " +1"},
		{name: "byte_budget_truncates_first", in: []string{long128, "node-2"}, want: strings.Repeat("n", 122) + "... +1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := privpass.FormatBatchNodes(tc.in)
			if got != tc.want {
				t.Fatalf("FormatBatchNodes(%v) = %q, want %q", tc.in, got, tc.want)
			}
			if len(got) > 128 || !utf8.ValidString(got) {
				t.Fatalf("FormatBatchNodes(%v) 违反有界 UTF-8 不变量: len=%d valid=%v got=%q", tc.in, len(got), utf8.ValidString(got), got)
			}
		})
	}

	gotUTF8 := privpass.FormatBatchNodes([]string{longUTF8Bytes150, "node-2"})
	if len(gotUTF8) > 128 || !utf8.ValidString(gotUTF8) || !strings.HasSuffix(gotUTF8, "... +1") {
		t.Fatalf("多字节 UTF-8 裁剪异常: len=%d valid=%v got=%q", len(gotUTF8), utf8.ValidString(gotUTF8), gotUTF8)
	}
}

func TestFormatBatchMethodLabels(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{in: nil, want: ""},
		{in: []string{"", "  "}, want: ""},
		{in: []string{"sudo", "sudo"}, want: "sudo"},
		{in: []string{"sudo", "doas", "sudo"}, want: "sudo/doas"},
		{in: []string{"su"}, want: "su"},
	}
	for _, tc := range cases {
		if got := privpass.FormatBatchMethodLabels(tc.in); got != tc.want {
			t.Fatalf("FormatBatchMethodLabels(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPromptSecretBatch_BuildsValidRequests(t *testing.T) {
	ctx := context.Background()
	ui := &captureSecretPromptInteraction{}

	cases := []struct {
		name        string
		methods     []string
		nodes       []string
		wantSubject string
		wantPrompt  string
	}{
		{
			name:        "single_node",
			methods:     []string{"sudo"},
			nodes:       []string{"db-02"},
			wantSubject: "db-02",
			wantPrompt:  "Enter sudo password for db-02",
		},
		{
			name:        "mixed_user_group",
			methods:     []string{"sudo", "doas"},
			nodes:       []string{"web-01", "web-02"},
			wantSubject: "web-01, web-02",
			wantPrompt:  "Enter sudo/doas password for web-01, web-02",
		},
		{
			name:        "many_nodes",
			methods:     []string{"sudo", "sudo", "sudo", "sudo"},
			nodes:       []string{"n1", "n2", "n3", "n4"},
			wantSubject: "n1, n2, n3 +1",
			wantPrompt:  "Enter sudo password for n1, n2, n3 +1",
		},
		{
			name:        "ultra_long_nodes_never_rejected",
			methods:     []string{"su", "su"},
			nodes:       []string{strings.Repeat("x", 128), strings.Repeat("y", 128)},
			wantSubject: strings.Repeat("x", 122) + "... +1",
			wantPrompt:  "Enter su password for " + strings.Repeat("x", 122) + "... +1",
		},
	}

	for i, tc := range cases {
		var sawBox bool
		err := privpass.PromptSecretBatch(ctx, ui, tc.methods, tc.nodes, func(box *secret.SecretBox) error {
			sawBox = box != nil
			return nil
		})
		if err != nil || !sawBox {
			t.Fatalf("%s PromptSecretBatch 失败: err=%v sawBox=%v", tc.name, err, sawBox)
		}
		req := ui.reqs[i]
		if req.Subject() != tc.wantSubject || req.Prompt() != tc.wantPrompt {
			t.Fatalf("%s 提示请求失配: subject=%q(want %q) prompt=%q(want %q)",
				tc.name, req.Subject(), tc.wantSubject, req.Prompt(), tc.wantPrompt)
		}
	}

	if err := privpass.PromptSecretBatch(ctx, ui, []string{"sudo"}, []string{"db-01"}, nil); !errors.Is(err, ports.ErrNilCallback) {
		t.Fatalf("nil callback 期望 ErrNilCallback，实际=%v", err)
	}
}

func makePromptTestHop(t *testing.T, user, host string, port uint16) plan.HopSpec {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q): %v", host, err)
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	u, err := option.ParseUsername(user)
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "node-7a3c9e1b", u, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	return hop
}

func TestFormatHopTarget(t *testing.T) {
	v4Hop := makePromptTestHop(t, "ops", "198.51.100.10", 2222)
	if got := privpass.FormatHopTarget(v4Hop, "node-7a3c9e1b"); got != "ops@198.51.100.10:2222" {
		t.Fatalf("IPv4 hop 期望 user@host:port，实际=%q", got)
	}
	v6Hop := makePromptTestHop(t, "root", "2001:db8::1", 22)
	if got := privpass.FormatHopTarget(v6Hop, "node-deadbeef"); got != "root@[2001:db8::1]:22" {
		t.Fatalf("IPv6 hop 期望 user@[host]:port，实际=%q", got)
	}
	longHost := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + ".example.com"
	longHop := makePromptTestHop(t, "deploy", longHost, 2200)
	gotLong := privpass.FormatHopTarget(longHop, "node-long")
	if len(gotLong) > 128 || !utf8.ValidString(gotLong) || !strings.HasPrefix(gotLong, "deploy@...") || !strings.HasSuffix(gotLong, ".example.com:2200") {
		t.Fatalf("超长 FQDN 应保留 user@... 与末尾域名端口且 <= 128 字节: len=%d got=%q", len(gotLong), gotLong)
	}
	var zeroHop plan.HopSpec
	if got := privpass.FormatHopTarget(zeroHop, "fallback-node"); got != "fallback-node" {
		t.Fatalf("无效零值 hop 应回退 fallback，实际=%q", got)
	}
}
