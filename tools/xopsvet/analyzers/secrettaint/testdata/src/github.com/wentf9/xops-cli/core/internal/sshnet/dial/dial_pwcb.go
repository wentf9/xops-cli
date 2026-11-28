package dial

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/crypto/ssh"
)

var (
	globalPWStr    string
	globalPWBytes  []byte
	globalPWStrPtr *string
)

type pwTaintedErr string

func (e pwTaintedErr) Error() string { return string(e) }

type pwCustomStr string

func escapePWStrPtr(p *string) {
	globalPWStrPtr = p
}

func nonSyncPWSink(fn func()) { _ = fn }

// okDialPW1Level 验证 1 层 box.Use 在唯一流向 ssh.PasswordCallback 闭包内写入局部 string 并从槽 0 返回。
func okDialPW1Level(box *secret.SecretBox) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (string, error) {
		var pw string
		err := box.Use(func(plain []byte) error {
			pw = string(plain)
			return nil
		})
		if err != nil {
			return "", err
		}
		return pw, nil
	})
}

// okDialPW2LevelPromptSecret 验证 2 层 PromptSecret -> box.Use 惰性交互口令回调。
func okDialPW2LevelPromptSecret(ctx context.Context, inter ports.InteractionPort) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (string, error) {
		var pw string
		err := inter.PromptSecret(ctx, "password", func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
		})
		if err != nil {
			return "", err
		}
		tmp := pw
		return tmp, nil
	})
}

// okDialPW2LevelCombinedNamedReturn 验证具名返回值 (pw, err) + WithSecret/PromptSecret 双分支 + 3 层嵌套 IIFE。
func okDialPW2LevelCombinedNamedReturn(ctx context.Context, vault ports.SecretVault, inter ports.InteractionPort, ref string, useVault bool) ssh.AuthMethod {
	return ssh.PasswordCallback(func() (pw string, err error) {
		if useVault {
			err = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
				return box.Use(func(plain []byte) error {
					func() {
						pw = string(plain)
					}()
					return nil
				})
			})
		} else {
			err = inter.PromptSecret(ctx, "password", func(box *secret.SecretBox) error {
				return box.Use(func(plain []byte) error {
					pw = string(plain)
					return nil
				})
			})
		}
		if err != nil {
			return "", err
		}
		return pw, nil
	})
}

// badDialPWSinkAndEscapeLeaks 验证 PasswordCallback 闭包内日志、中间层日志、全局/外层/channel/非同步闭包泄漏全量拦截。
func badDialPWSinkAndEscapeLeaks(ctx context.Context, vault ports.SecretVault, ref string, ch chan string) (ssh.AuthMethod, string) {
	var outerCopy string
	m := ssh.PasswordCallback(func() (string, error) {
		var pw string
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			err := box.Use(func(plain []byte) error {
				pw = string(plain)
				slog.Info("leak-in-use", "pw", pw) // want "禁止将明文机密.*传入日志汇点"
				return nil
			})
			slog.Info("leak-middle", "pw", pw) // want "禁止将明文机密.*传入日志汇点"
			return err
		})
		slog.Info("leak-pwfn", "pw", pw) // want "禁止将明文机密.*传入日志汇点"
		globalPWStr = pw                 // want "禁止将明文机密逃逸至外层变量"
		outerCopy = pw                   // want "禁止将明文机密逃逸至外层变量"
		ch <- pw                         // want "禁止将明文机密发送至 channel"
		nonSyncPWSink(func() {           // want "禁止在内层闭包中捕获明文机密变量"
			_ = pw
		})
		return pw, nil
	})
	return m, outerCopy
}

// badDialPWSlot1TaintedError 验证槽 1 error 染毒（errors.New / fmt.Errorf / 自定义 error / 具名返回 / defer 修改 err）一律拦截。
func badDialPWSlot1TaintedError(ctx context.Context, inter ports.InteractionPort, mode int) ssh.AuthMethod {
	_ = ssh.PasswordCallback(func() (string, error) {
		var pw string
		_ = inter.PromptSecret(ctx, "pw", func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
		})
		switch mode {
		case 1:
			return pw, errors.New(pw) // want "禁止将明文机密.*传入错误格式化汇点"
		case 2:
			return pw, fmt.Errorf("bad: %s", pw) // want "禁止将明文机密.*传入错误格式化汇点"
		default:
			return pw, pwTaintedErr(pw) // want "禁止通过 return 返回明文机密"
		}
	})
	_ = ssh.PasswordCallback(func() (pw string, err error) {
		_ = inter.PromptSecret(ctx, "pw", func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
		})
		err = pwTaintedErr(pw)
		return // want "禁止通过 return 返回明文机密"
	})
	return ssh.PasswordCallback(func() (pw string, err error) { // want "禁止通过 return 返回明文机密"
		defer func() {
			if err == nil {
				err = pwTaintedErr(pw)
			}
		}()
		_ = inter.PromptSecret(ctx, "pw", func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain)
				return nil
			})
		})
		return pw, nil // want "禁止通过 return 返回明文机密"
	})
}

// badDialPWTargetAndExclusivity 验证非局部目标、&pw 取址逃逸、结构体字段、非 string 类型及非独占闭包全部 Fail-Closed。
func badDialPWTargetAndExclusivity(ctx context.Context, vault ports.SecretVault, ref string) (ssh.AuthMethod, string) {
	var outerPW string
	_ = ssh.PasswordCallback(func() (string, error) {
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				outerPW = string(plain)     // want "禁止将明文机密逃逸至外层变量"
				globalPWStr = string(plain) // want "禁止将明文机密逃逸至外层变量"
				return nil
			})
		})
		return outerPW, nil
	})

	_ = ssh.PasswordCallback(func() (string, error) {
		var pw string
		escapePWStrPtr(&pw)
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain) // want "禁止将明文机密逃逸至外层变量"
				return nil
			})
		})
		return pw, nil
	})

	_ = ssh.PasswordCallback(func() (string, error) {
		var holder struct{ pw string }
		var custom pwCustomStr
		var raw []byte
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			var midPW string
			_ = box.Use(func(plain []byte) error {
				holder.pw = string(plain)   // want "禁止将明文机密存入结构体或非字节切片容器字面量"
				custom = pwCustomStr(plain) // want "禁止将明文机密逃逸至外层变量"
				raw = plain                 // want "禁止将明文机密逃逸至外层变量"
				midPW = string(plain)       // want "禁止将明文机密逃逸至外层变量"
				return nil
			})
			_ = midPW
			return nil
		})
		globalPWBytes = raw
		_ = holder
		_ = custom
		return "", nil
	})

	cb := func() (string, error) {
		var pw string
		_ = vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			return box.Use(func(plain []byte) error {
				pw = string(plain) // want "禁止将明文机密逃逸至外层变量"
				return nil
			})
		})
		return pw, nil
	}
	_, _ = cb()
	return ssh.PasswordCallback(cb), outerPW
}

// badDialPWNamedAndFakeHelper 验证具名导出函数与非 ssh.PasswordCallback 辅助函数均不得享受豁免。
func ExportedPWCallback() (string, error) {
	var pw string
	_ = secret.WithBytes([]byte("pw"), func(box *secret.SecretBox) error {
		return box.Use(func(plain []byte) error {
			pw = string(plain) // want "禁止将明文机密逃逸至外层变量"
			return nil
		})
	})
	return pw, nil
}

func badDialPWUseExportedAndFake(box *secret.SecretBox) (ssh.AuthMethod, string, error) {
	m := ssh.PasswordCallback(ExportedPWCallback)
	var pw string
	err := box.Use(func(plain []byte) error {
		pw = string(plain) // want "禁止将明文机密逃逸至外层变量"
		return nil
	})
	return m, pw, err
}
