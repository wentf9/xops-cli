package agent

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"sync"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func storeRetryBackoff(attempt int) (time.Duration, bool) {
	switch attempt {
	case 0:
		return 2 * time.Millisecond, true
	case 1:
		return 5 * time.Millisecond, true
	case 2:
		return 10 * time.Millisecond, true
	case 3:
		return 20 * time.Millisecond, true
	case 4:
		return 40 * time.Millisecond, true
	default:
		return 0, false
	}
}

func readRetryBackoff(attempt int) (time.Duration, bool) {
	switch attempt {
	case 0:
		return 2 * time.Millisecond, true
	case 1:
		return 5 * time.Millisecond, true
	default:
		return 0, false
	}
}

func closingRetryBackoff(attempt int, degradeOnExhausted bool) (time.Duration, bool) {
	if degradeOnExhausted {
		return readRetryBackoff(attempt)
	}
	return storeRetryBackoff(attempt)
}

var (
	_ offline.DEKSessionCache        = (*Client)(nil)
	_ offline.DEKSessionEpochEvictor = (*Client)(nil)
)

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

	var (
		status      byte
		respPayload []byte
	)
	for attempt := 0; ; attempt++ {
		rw, dErr := c.dialEnsureStarted(ctx)
		if dErr != nil {
			if backoff, ok := storeRetryBackoff(attempt); ok && ctx.Err() == nil && isRetryableStoreDialErr(dErr) {
				if sErr := waitRetryBackoff(ctx, backoff); sErr != nil {
					return sErr
				}
				continue
			}
			return dErr
		}
		status, respPayload, err = c.exchange(ctx, rw, opStore, reqPayload)
		if backoff, ok := storeRetryBackoff(attempt); ok && ctx.Err() == nil && shouldRetryStoreExchange(status, err) {
			clear(respPayload)
			respPayload = nil
			if sErr := waitRetryBackoff(ctx, backoff); sErr != nil {
				return sErr
			}
			continue
		}
		break
	}
	defer clear(respPayload)
	if err != nil {
		return err
	}
	if status == statusStale {
		return domi18n.WrapSentinel(ports.ErrVaultLocked, ports.ErrRevisionConflict)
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

func isRetryableStoreDialErr(err error) bool {
	return errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, osfs.ErrSlotOccupied) ||
		sys.IsConnResetErr(err)
}

func waitRetryBackoff(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type netTimeoutErr interface {
	error
	Timeout() bool
}

// nonNotFoundError prevents fail-closed eviction errors (retry-exhausted or non-retryable,
// e.g. dial-time ECONNRESET/WSAECONNRESET wrapped by vaultagent.Transport when ctx cancels
// right after Dial/exchange) from matching ports.ErrNotFound while keeping the original
// error text and all other wrapped sentinels.
type nonNotFoundError struct {
	err error
}

func (e nonNotFoundError) Error() string { return e.err.Error() }

func (e nonNotFoundError) Is(target error) bool {
	if target == ports.ErrNotFound {
		return false
	}
	return errors.Is(e.err, target)
}

func (e nonNotFoundError) As(target any) bool {
	return errors.As(e.err, target)
}

func isClosingConnErr(err error) bool {
	if err == nil || errors.Is(err, ErrProtocol) {
		return false
	}
	if errors.Is(err, ports.ErrNotFound) ||
		errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, fs.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		sys.IsConnResetErr(err) {
		return true
	}
	var te netTimeoutErr
	return errors.As(err, &te) && !te.Timeout()
}

func (c *Client) exchangeRead(ctx context.Context, op byte, reqPayload []byte) (byte, []byte, bool, error) {
	return c.exchangeWithClosingRetry(ctx, op, reqPayload, true)
}

func (c *Client) exchangeEvict(ctx context.Context, op byte, reqPayload []byte) (byte, []byte, bool, error) {
	return c.exchangeWithClosingRetry(ctx, op, reqPayload, false)
}

func (c *Client) exchangeWithClosingRetry(ctx context.Context, op byte, reqPayload []byte, degradeOnExhausted bool) (byte, []byte, bool, error) {
	for attempt := 0; ; attempt++ {
		status, respPayload, unavailable, retry, err := c.tryExchangeOnce(ctx, op, reqPayload)
		if !retry {
			if !degradeOnExhausted && err != nil && errors.Is(err, ports.ErrNotFound) {
				return 0, nil, false, nonNotFoundError{err: err}
			}
			return status, respPayload, unavailable, err
		}
		backoff, ok := closingRetryBackoff(attempt, degradeOnExhausted)
		if !ok {
			if degradeOnExhausted {
				return 0, nil, true, nil
			}
			if errors.Is(err, ports.ErrNotFound) {
				return 0, nil, false, nonNotFoundError{err: err}
			}
			return 0, nil, false, err
		}
		if sErr := waitRetryBackoff(ctx, backoff); sErr != nil {
			return 0, nil, false, sErr
		}
	}
}

func (c *Client) tryExchangeOnce(ctx context.Context, op byte, reqPayload []byte) (status byte, respPayload []byte, unavailable, retry bool, err error) {
	rw, err := c.dialer.Dial(ctx)
	if err != nil {
		// Check transient connection reset BEFORE ports.ErrNotFound because vaultagent.Transport
		// wraps ECONNRESET/WSAECONNRESET in ports.ErrNotFound for EnsureStarted spawning; EvictAtEpoch
		// must retry and fail closed on reset instead of treating the daemon as absent.
		if sys.IsConnResetErr(err) {
			return 0, nil, false, ctx.Err() == nil, err
		}
		if errors.Is(err, ports.ErrNotFound) {
			return 0, nil, true, false, nil
		}
		return 0, nil, false, false, err
	}
	status, respPayload, err = c.exchange(ctx, rw, op, reqPayload)
	if err == nil {
		return status, respPayload, false, false, nil
	}
	clear(respPayload)
	return 0, nil, false, ctx.Err() == nil && isClosingConnErr(err), err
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

	status, respPayload, unavailable, err := c.exchangeRead(ctx, opFetch, reqPayload)
	defer clear(respPayload)
	if err != nil {
		return nil, nil, false, err
	}
	if unavailable {
		return nil, nil, false, nil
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

	status, respPayload, unavailable, err := c.exchangeRead(ctx, opStatus, reqPayload)
	defer clear(respPayload)
	if err != nil {
		return false, err
	}
	if unavailable {
		return false, nil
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
	return c.EvictAtEpoch(ctx, vaultID, 0)
}

func (c *Client) EvictAtEpoch(ctx context.Context, vaultID [32]byte, minEpoch uint64) error {
	if err := c.checkArgs(ctx); err != nil {
		return err
	}
	reqPayload := encodeEvictReq(vaultID, minEpoch)
	defer clear(reqPayload)
	status, respPayload, unavailable, err := c.exchangeEvict(ctx, opEvict, reqPayload)
	defer clear(respPayload)
	if err != nil {
		return err
	}
	if unavailable {
		return nil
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
	status, respPayload, unavailable, err := c.exchangeEvict(ctx, opEvictAll, nil)
	defer clear(respPayload)
	if err != nil {
		return err
	}
	if unavailable {
		return nil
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
	if status == statusStale {
		return domi18n.WrapSentinel(ports.ErrVaultLocked, ports.ErrRevisionConflict)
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
