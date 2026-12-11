package agent

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

var _ offline.DEKSessionCache = (*Client)(nil)

//xops:opaque
//xops:failclosed
type Client struct {
	dialer    Dialer
	ioTimeout time.Duration
	valid     bool
}

func NewClient(dialer Dialer, ioTimeout time.Duration) (*Client, error) {
	if dialer == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "Dialer"))
	}
	if ioTimeout < 0 {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostValueMustBeNonNegative, i18n.Str("field", "ioTimeout"))
	}
	if ioTimeout == 0 {
		ioTimeout = DefaultIOTimeout
	}
	return &Client{
		dialer:    dialer,
		ioTimeout: ioTimeout,
		valid:     true,
	}, nil
}

func (c *Client) Store(ctx context.Context, key offline.SessionKey, dek []byte, stores []string, idleTTL time.Duration) error {
	if err := c.checkArgs(ctx); err != nil {
		return err
	}
	reqPayload, err := encodeStoreReq(key, dek, stores, idleTTL)
	if err != nil {
		return err
	}
	defer clear(reqPayload)

	rw, err := c.dialEnsureStarted(ctx)
	if err != nil {
		return err
	}
	status, respPayload, err := c.exchange(ctx, rw, opStore, reqPayload)
	if ctx.Err() == nil && shouldRetryStoreExchange(status, err) {
		clear(respPayload)
		rw2, dErr := c.dialEnsureStarted(ctx)
		if dErr != nil {
			return dErr
		}
		status, respPayload, err = c.exchange(ctx, rw2, opStore, reqPayload)
	}
	defer clear(respPayload)
	if err != nil {
		return err
	}
	if status != statusOK {
		return errAgentBadStatus(status)
	}
	if len(respPayload) != 0 {
		return ErrProtocol
	}
	return nil
}

func shouldRetryStoreExchange(status byte, err error) bool {
	if err != nil {
		return !errors.Is(err, ErrProtocol)
	}
	return status == statusError
}

func (c *Client) Fetch(ctx context.Context, key offline.SessionKey) ([]byte, []string, bool, error) {
	if err := c.checkArgs(ctx); err != nil {
		return nil, nil, false, err
	}
	reqPayload, err := encodeKeyReq(key)
	if err != nil {
		return nil, nil, false, err
	}
	defer clear(reqPayload)

	rw, err := c.dialer.Dial(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	status, respPayload, err := c.exchange(ctx, rw, opFetch, reqPayload)
	defer clear(respPayload)
	if err != nil {
		return nil, nil, false, err
	}
	switch status {
	case statusMiss:
		if len(respPayload) != 0 {
			return nil, nil, false, ErrProtocol
		}
		return nil, nil, false, nil
	case statusOK:
		dek, stores, dErr := decodeFetchResp(respPayload)
		if dErr != nil {
			return nil, nil, false, dErr
		}
		return dek, stores, true, nil
	default:
		return nil, nil, false, errAgentBadStatus(status)
	}
}

func (c *Client) Status(ctx context.Context, key offline.SessionKey) (bool, error) {
	if err := c.checkArgs(ctx); err != nil {
		return false, err
	}
	reqPayload, err := encodeKeyReq(key)
	if err != nil {
		return false, err
	}
	defer clear(reqPayload)

	rw, err := c.dialer.Dial(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	status, respPayload, err := c.exchange(ctx, rw, opStatus, reqPayload)
	defer clear(respPayload)
	if err != nil {
		return false, err
	}
	if len(respPayload) != 0 {
		return false, ErrProtocol
	}
	switch status {
	case statusMiss:
		return false, nil
	case statusOK:
		return true, nil
	default:
		return false, errAgentBadStatus(status)
	}
}

func (c *Client) Evict(ctx context.Context, vaultID [32]byte) error {
	if err := c.checkArgs(ctx); err != nil {
		return err
	}
	rw, err := c.dialer.Dial(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	reqPayload := encodeVaultIDReq(vaultID)
	defer clear(reqPayload)
	status, respPayload, err := c.exchange(ctx, rw, opEvict, reqPayload)
	defer clear(respPayload)
	if err != nil {
		return err
	}
	if status != statusOK {
		return errAgentBadStatus(status)
	}
	if len(respPayload) != 0 {
		return ErrProtocol
	}
	return nil
}

func (c *Client) EvictAll(ctx context.Context) error {
	if err := c.checkArgs(ctx); err != nil {
		return err
	}
	rw, err := c.dialer.Dial(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	status, respPayload, err := c.exchange(ctx, rw, opEvictAll, nil)
	defer clear(respPayload)
	if err != nil {
		return err
	}
	if status != statusOK {
		return errAgentBadStatus(status)
	}
	if len(respPayload) != 0 {
		return ErrProtocol
	}
	return nil
}

func (c *Client) Ping(ctx context.Context) error {
	if err := c.checkArgs(ctx); err != nil {
		return err
	}
	rw, err := c.dialer.Dial(ctx)
	if err != nil {
		return err
	}
	status, respPayload, err := c.exchange(ctx, rw, opPing, nil)
	defer clear(respPayload)
	if err != nil {
		return err
	}
	if status != statusOK {
		return errAgentBadStatus(status)
	}
	if len(respPayload) != 0 {
		return ErrProtocol
	}
	return nil
}

func (c *Client) checkArgs(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || !c.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "agent.Client"))
	}
	return nil
}

func (c *Client) dialEnsureStarted(ctx context.Context) (io.ReadWriteCloser, error) {
	if err := c.dialer.EnsureStarted(ctx); err != nil {
		return nil, err
	}
	rw, err := c.dialer.Dial(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		if sErr := c.dialer.EnsureStarted(ctx); sErr != nil {
			return nil, sErr
		}
		rw, err = c.dialer.Dial(ctx)
	}
	return rw, err
}

func (c *Client) exchange(ctx context.Context, rw io.ReadWriteCloser, op byte, reqPayload []byte) (byte, []byte, error) {
	if rw == nil {
		return 0, nil, ErrProtocol
	}
	var closeOnce sync.Once
	closeRW := func() {
		closeOnce.Do(func() { _ = rw.Close() })
	}
	defer closeRW()
	applyDeadline(ctx, rw, c.ioTimeout)
	stop := context.AfterFunc(ctx, closeRW)
	defer stop()

	if err := writeFrame(rw, op, reqPayload); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, ctxErr
		}
		return 0, nil, err
	}
	status, respPayload, err := readFrame(rw)
	if err != nil {
		clear(respPayload)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, ctxErr
		}
		return 0, nil, err
	}
	return status, respPayload, nil
}

func errAgentBadStatus(status byte) error {
	return i18n.EF(ErrProtocol, i18n.KeyHostVaultAgentBadResponse, i18n.Int("status", int(status)))
}
