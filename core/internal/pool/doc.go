// Package pool 实现双通道纯内存 Actor Merkle 多跳连接池与受管资源生命周期管理。
package pool

import (
	"errors"
	"time"
)

const (
	DefaultAcquireBuffer = 64
	DefaultTeardownGrace = 90 * time.Millisecond
	DefaultDomain        = "pool"
)

var (
	ErrPoolNotInitialized       = errors.New("pool: connection pool is not initialized")
	ErrInvalidPoolConfig        = errors.New("pool: invalid pool configuration")
	ErrPoolClosed               = errors.New("pool: connection pool is closed")
	ErrGateHalted               = errors.New("pool: security gate entered Halted state")
	ErrNilContext               = errors.New("pool: context must not be nil")
	ErrNilCallback              = errors.New("pool: scoped callback must not be nil")
	ErrInvalidPlan              = errors.New("pool: invalid connection plan or digest")
	ErrEmptyPlanList            = errors.New("pool: multi-lease plan list must not be empty")
	ErrPoolCapacityExceeded     = errors.New("pool: pool capacity exceeded with no evictable idle connections")
	ErrParentEpochChanged       = errors.New("pool: parent hop epoch changed; refusing stale connection publish")
	ErrInvalidTransportConn     = errors.New("pool: dialed transport connection is invalid or digest mismatches")
	ErrLeaseInvalid             = errors.New("pool: invalid connection lease")
	ErrLeaseExpired             = errors.New("pool: connection lease expired outside its scope")
	ErrLeaseRevoked             = errors.New("pool: connection lease has been revoked")
	ErrHopRetired               = errors.New("pool: transport connection has been retired")
	ErrTeardownEscalated        = errors.New("pool: connection teardown timed out and escalated to root hop")
	ErrInvalidResource          = errors.New("pool: invalid managed resource")
	ErrInvalidHandle            = errors.New("pool: invalid managed handle")
	ErrHandleNotFound           = errors.New("pool: managed handle not found or already released")
	ErrHandleRevoked            = errors.New("pool: managed handle has been revoked")
	ErrHandleGenerationMismatch = errors.New("pool: managed handle generation mismatch")
	ErrHandleBindingMismatch    = errors.New("pool: managed handle binding mismatch")
	ErrHandleTypeMismatch       = errors.New("pool: managed resource type mismatch")
	ErrHandleLimitExceeded      = errors.New("pool: managed handle limit exceeded")
)
