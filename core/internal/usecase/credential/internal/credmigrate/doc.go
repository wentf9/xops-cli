// Package credmigrate 实现跨凭据存储后端的批量凭据迁移编排。
package credmigrate

import (
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	toolCredential       = "credential"
	cleanupEffectTimeout = 5 * time.Second
	maxAllocAttempts     = 4
)

func joinErrors(a, b error) error {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	default:
		return errors.Join(a, b)
	}
}

func optionalRevision(rev ports.Revision) algebraic.Option[ports.Revision] {
	if !rev.IsValid() {
		return algebraic.None[ports.Revision]()
	}
	return algebraic.Some(rev)
}
