// Package credenrollbatch 实现本地 CLI 表格导入时的两阶段原子批量密码入库与崩溃补偿编排。
package credenrollbatch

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
