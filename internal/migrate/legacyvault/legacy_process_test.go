package legacyvault_test

import (
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
)

type fakeProcessPort struct {
	ports.ProcessPort
	runFn func(ctx context.Context, spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error)
}

func (f *fakeProcessPort) Run(ctx context.Context, spec ports.ProcessSpec, stdin io.Reader) (ports.ProcessResult, error) {
	var zero ports.ProcessResult
	var in []byte
	if stdin != nil {
		var err error
		in, err = io.ReadAll(stdin)
		if err != nil {
			return zero, err
		}
	}
	return f.runFn(ctx, spec, in)
}

func mustProcResult(t *testing.T, code int32, stdout, stderr string, truncated bool) ports.ProcessResult {
	t.Helper()
	res, err := ports.NewProcessResult(ports.ProcessResultSpec{
		ExitStatus: execution.NewExitCode(code),
		Stdout:     []byte(stdout),
		Stderr:     []byte(stderr),
		Truncated:  truncated,
	})
	if err != nil {
		t.Fatalf("NewProcessResult 失败: %v", err)
	}
	return res
}

func TestReadLegacyPassSecret_SuccessPreserveNewlineAndNonInteractive(t *testing.T) {
	var gotSpec ports.ProcessSpec
	proc := &fakeProcessPort{
		runFn: func(_ context.Context, spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error) {
			gotSpec = spec
			if len(stdin) != 0 {
				t.Fatalf("pass show 不应传递 stdin: %q", string(stdin))
			}
			return mustProcResult(t, 0, "my-pass-secret\n", "", false), nil
		},
	}

	err := legacyvault.ReadLegacyPassSecret(context.Background(), proc, legacyvault.LegacyPassReadRequest{
		StoreID:        "corp-pass",
		ItemID:         "ssh-key",
		Prefix:         "/custom/prefix/",
		Args:           []string{"--clip=false"},
		NonInteractive: true,
	}, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("my-pass-secret\n"), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				t.Fatal("pass 读取内容不匹配或错误裁剪了尾随换行")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("ReadLegacyPassSecret 失败: %v", err)
	}
	if gotSpec.Command() != "pass" || !slices.Equal(gotSpec.Args(), []string{"--clip=false", "show", "custom/prefix/corp-pass/ssh-key"}) {
		t.Fatalf("pass 命令或参数不符: cmd=%q args=%v", gotSpec.Command(), gotSpec.Args())
	}
	if gotSpec.Env()["PASSWORD_STORE_GPG_OPTS"] != "--batch --no-tty --pinentry-mode error" {
		t.Fatalf("NonInteractive 未注入 GPG 禁交互环境变量: env=%v", gotSpec.Env())
	}
}

func TestReadLegacyPassSecret_ErrorClassification(t *testing.T) {
	ctx := context.Background()
	var zeroRes ports.ProcessResult
	cases := []struct {
		name    string
		code    int32
		stdout  string
		stderr  string
		trunc   bool
		runErr  error
		wantErr error
	}{
		{name: "NotFound", code: 1, stderr: "Error: xops/p/k is not in the password store. LEAK_TOKEN_123", wantErr: ports.ErrSecretNotFound},
		{name: "PinentryLocked", code: 2, stderr: "gpg: decryption failed: pinentry canceled", wantErr: ports.ErrVaultLocked},
		{name: "Timeout", runErr: context.DeadlineExceeded, wantErr: context.DeadlineExceeded},
		{name: "Truncated", code: 0, stdout: "partial", trunc: true, wantErr: ports.ErrLimitExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proc := &fakeProcessPort{
				runFn: func(context.Context, ports.ProcessSpec, []byte) (ports.ProcessResult, error) {
					if tc.runErr != nil {
						return zeroRes, tc.runErr
					}
					return mustProcResult(t, tc.code, tc.stdout, tc.stderr, tc.trunc), nil
				},
			}
			err := legacyvault.ReadLegacyPassSecret(ctx, proc, legacyvault.LegacyPassReadRequest{
				StoreID: "p", ItemID: "k",
			}, func(*secret.SecretBox) error { return nil })
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got=%v, want=%v", tc.name, err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "LEAK_TOKEN_123") {
				t.Fatalf("%s: 错误文本不得反射 stderr 内容: %q", tc.name, err.Error())
			}
		})
	}
}

func TestReadLegacyPassSecret_HelperDelegationAndPrefixValidation(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("via-pass-helper"))
	helperProc := &fakeProcessPort{
		runFn: func(_ context.Context, spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error) {
			if !slices.Equal(spec.Args(), []string{"get"}) || !strings.Contains(string(stdin), `"protocolVersion":1`) {
				t.Fatalf("pass-helper 委托契约不符: args=%v stdin=%s", spec.Args(), string(stdin))
			}
			return mustProcResult(t, 0, `{"secret":"`+b64+`"}`, "", false), nil
		},
	}
	if err := legacyvault.ReadLegacyPassSecret(context.Background(), helperProc, legacyvault.LegacyPassReadRequest{
		StoreID: "p", ItemID: "k", Command: "/usr/local/bin/xops-credential-pass",
	}, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("via-pass-helper"), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				t.Fatal("pass-helper 委托内容不匹配")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("pass-helper 委托失败: %v", err)
	}
	if _, err := legacyvault.ResolveLegacyPassPath("../escape", "s", "i"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("穿越前缀 = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := legacyvault.ResolveLegacyPassPath("-opt", "s", "i"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("前导横杠前缀 = %v, 期望 ErrInvalidArgument", err)
	}
}

func TestReadLegacyHelperV1Secret_SuccessAndExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	expFuture := now.Add(2 * time.Hour)
	expPast := now.Add(-2 * time.Hour)
	b64 := base64.StdEncoding.EncodeToString([]byte("helper-v1-secret"))

	var capturedReq map[string]any
	okProc := &fakeProcessPort{
		runFn: func(_ context.Context, spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error) {
			if spec.Command() != "my-helper" || !slices.Equal(spec.Args(), []string{"--flag", "get"}) {
				t.Fatalf("helper argv 不符: cmd=%q args=%v", spec.Command(), spec.Args())
			}
			if err := jsonv2.Unmarshal(stdin, &capturedReq); err != nil {
				t.Fatalf("解析 helper v1 请求 JSON 失败: %v", err)
			}
			resp := `{"secret":"` + b64 + `","expiresAt":"` + expFuture.Format(time.RFC3339) + `"}`
			return mustProcResult(t, 0, resp, "", false), nil
		},
	}
	meta, err := legacyvault.ReadLegacyHelperV1Secret(ctx, okProc, legacyvault.LegacyHelperV1ReadRequest{
		StoreID: "ext-1", ItemID: "prod-pw", Command: "my-helper", Args: []string{"--flag"},
		NonInteractive: true, Expiry: algebraic.Some(legacyvault.ExpiryPolicy{Clock: fixedClock{now: now}}),
	}, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("helper-v1-secret"), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				t.Fatal("helper v1 解码内容不匹配")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("ReadLegacyHelperV1Secret(ok) 失败: %v", err)
	}
	if capturedReq["protocolVersion"] != float64(1) || capturedReq["storeID"] != "ext-1" ||
		capturedReq["itemID"] != "prod-pw" || capturedReq["nonInteractive"] != true {
		t.Fatalf("helper v1 请求字段不符: %+v", capturedReq)
	}
	gotExp, ok := meta.ExpiresAt.Get()
	if !ok || !gotExp.Equal(expFuture) || meta.Expired {
		t.Fatalf("helper v1 元数据异常: %+v", meta)
	}

	assertHelperV1ExpiryToggle(t, b64, now, expPast)
}

func assertHelperV1ExpiryToggle(t *testing.T, b64 string, now, expPast time.Time) {
	t.Helper()
	expiredProc := &fakeProcessPort{
		runFn: func(context.Context, ports.ProcessSpec, []byte) (ports.ProcessResult, error) {
			return mustProcResult(t, 0, `{"secret":"`+b64+`","expiresAt":"`+expPast.Format(time.RFC3339)+`"}`, "", false), nil
		},
	}
	called := false
	meta, err := legacyvault.ReadLegacyHelperV1Secret(context.Background(), expiredProc, legacyvault.LegacyHelperV1ReadRequest{
		StoreID: "ext-1", ItemID: "prod-pw", Command: "my-helper", Expiry: algebraic.Some(legacyvault.ExpiryPolicy{Clock: fixedClock{now: now}}),
	}, func(*secret.SecretBox) error { called = true; return nil })
	if err != nil || called || !meta.Expired {
		t.Fatalf("过期默认跳过异常: meta=%+v called=%v err=%v", meta, called, err)
	}
	meta, err = legacyvault.ReadLegacyHelperV1Secret(context.Background(), expiredProc, legacyvault.LegacyHelperV1ReadRequest{
		StoreID: "ext-1", ItemID: "prod-pw", Command: "my-helper", Expiry: algebraic.Some(legacyvault.ExpiryPolicy{Clock: fixedClock{now: now}, IncludeExpired: true}),
	}, func(*secret.SecretBox) error { called = true; return nil })
	if err != nil || !called || !meta.Expired {
		t.Fatalf("IncludeExpired=true 异常: meta=%+v called=%v err=%v", meta, called, err)
	}
}

func TestReadLegacyHelperV1Secret_FailureModes(t *testing.T) {
	ctx := context.Background()
	b64 := base64.StdEncoding.EncodeToString([]byte("helper-v1-secret"))
	var zeroRes ports.ProcessResult
	errCases := []struct {
		name    string
		code    int32
		stdout  string
		runErr  error
		wantErr error
	}{
		{name: "NotFoundCode", code: 1, stdout: `{"code":"not-found","message":"SECRET_DO_NOT_ECHO"}`, wantErr: ports.ErrSecretNotFound},
		{name: "LockedCode", code: 1, stdout: `{"code":"locked","message":"SECRET_DO_NOT_ECHO"}`, wantErr: ports.ErrVaultLocked},
		{name: "DeniedCode", code: 1, stdout: `{"code":"denied","message":"SECRET_DO_NOT_ECHO"}`, wantErr: ports.ErrPermissionDenied},
		{name: "ReadOnlyCode", code: 1, stdout: `{"code":"read-only"}`, wantErr: ports.ErrPermissionDenied},
		{name: "MalformedJSON", code: 0, stdout: `{not-json`, wantErr: legacyvault.ErrLegacyProtocol},
		{name: "UnknownV2Field", code: 0, stdout: `{"secret_b64":"` + b64 + `"}`, wantErr: legacyvault.ErrLegacyProtocol},
		{name: "BadBase64", code: 0, stdout: `{"secret":"%%%invalid%%%"}`, wantErr: legacyvault.ErrLegacyProtocol},
		{name: "EmptySecret", code: 0, stdout: `{"code":"ok"}`, wantErr: ports.ErrSecretNotFound},
		{name: "Timeout", runErr: context.DeadlineExceeded, wantErr: context.DeadlineExceeded},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakeProcessPort{
				runFn: func(context.Context, ports.ProcessSpec, []byte) (ports.ProcessResult, error) {
					if tc.runErr != nil {
						return zeroRes, tc.runErr
					}
					return mustProcResult(t, tc.code, tc.stdout, "", false), nil
				},
			}
			_, gotErr := legacyvault.ReadLegacyHelperV1Secret(ctx, p, legacyvault.LegacyHelperV1ReadRequest{
				StoreID: "ext-1", ItemID: "prod-pw", Command: "my-helper",
			}, func(*secret.SecretBox) error {
				t.Fatal("错误路径不得触发回调")
				return nil
			})
			if !errors.Is(gotErr, tc.wantErr) {
				t.Fatalf("%s: got=%v, want=%v", tc.name, gotErr, tc.wantErr)
			}
			if strings.Contains(gotErr.Error(), "SECRET_DO_NOT_ECHO") {
				t.Fatalf("%s: 绝不得将 helper message 反射至 error: %q", tc.name, gotErr.Error())
			}
		})
	}
}
