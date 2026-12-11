package xfrcore

import (
	"context"
	"crypto/sha256"
	"fmt"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"hash"
	"io"
	"time"
)

func ValidRFC3339(t time.Time) bool { y := t.UTC().Year(); return !t.IsZero() && y >= 1 && y <= 9999 }

func DigestFromHash(h hash.Hash) security.Digest {
	return security.DigestFromSHA256([sha256.Size]byte(h.Sum(nil)))
}

func ErrText(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

func sendOrDone[T any](ctx context.Context, ch chan<- T, v T) error {
	select {
	case ch <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func StageToken(entropy ports.Entropy, domainTag, key string, deterministic bool) (string, error) {
	if deterministic {
		sum := sha256.Sum256([]byte(domainTag + "\x00" + key))
		return fmt.Sprintf("%x", sum[:12]), nil
	}
	buf := make([]byte, 12)
	if _, err := io.ReadFull(entropy, buf); err != nil {
		return "", domi18n.WrapSentinel(ports.ErrEntropyShortRead, err)
	}
	return fmt.Sprintf("%x", buf), nil
}
