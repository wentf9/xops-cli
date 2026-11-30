package xfrcore

import (
	"context"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// ZeroVal 返回类型 T 的零值。
func ZeroVal[T any]() (z T) { return z }

// PickIf 按条件 c 无分支地二选一返回 yes 或 no。
func PickIf[T any](c bool, yes, no T) T {
	if c {
		return yes
	}
	return no
}

// ValidRFC3339 判断时间非零且年份落在 RFC 3339 可表达区间 [1, 9999] 内。
func ValidRFC3339(t time.Time) bool { y := t.UTC().Year(); return !t.IsZero() && y >= 1 && y <= 9999 }

// DigestFromHash 将 SHA-256 哈希器当前状态折叠为领域摘要。
func DigestFromHash(h hash.Hash) security.Digest {
	return security.DigestFromSHA256([sha256.Size]byte(h.Sum(nil)))
}

// ErrText 返回错误规范英文文本，nil 错误返回空串。
func ErrText(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

// FirstErr 返回首个非 nil 错误。
func FirstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// sendOrDone 向通道发送 v，若 ctx 先行取消则返回取消原因。
func sendOrDone[T any](ctx context.Context, ch chan<- T, v T) error {
	select {
	case ch <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// StageToken 生成暂存文件令牌：deterministic=true 时按域标签与键 SHA-256 确定性派生（支持 Resume 重入），
// 否则自显式熵源读取 12 字节随机令牌。
func StageToken(entropy ports.Entropy, domainTag, key string, deterministic bool) (string, error) {
	if deterministic {
		sum := sha256.Sum256([]byte(domainTag + "\x00" + key))
		return fmt.Sprintf("%x", sum[:12]), nil
	}
	buf := make([]byte, 12)
	_, err := io.ReadFull(entropy, buf)
	return PickIf(err == nil, fmt.Sprintf("%x", buf), ""), PickIf[error](err != nil, domi18n.WrapSentinel(ports.ErrEntropyShortRead, err), nil)
}
