package dialconn_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/internal/dialconn"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestNew_NilSSHConnFailsClosedAndClosesRawConn(t *testing.T) {
	t.Parallel()
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()

	tc, err := dialconn.New(dialconn.Config{RawConn: c1})
	if !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("New(nil SSHConn) err = %v, want ErrInvalidArgument", err)
	}
	if tc != nil {
		t.Fatalf("New(nil SSHConn) returned non-nil TransportConn")
	}
	if _, rErr := c2.Read(make([]byte, 1)); rErr == nil {
		t.Fatalf("expected peer net.Pipe read to fail after RawConn closed")
	}
}

func TestZeroValueTransportConn_FailsClosed(t *testing.T) {
	t.Parallel()
	var zero dialconn.TransportConn
	if zero.IsAlive() {
		t.Fatal("zero TransportConn must not be alive")
	}
	if zero.HopDigest().IsValid() {
		t.Fatal("zero TransportConn HopDigest must be invalid")
	}
	if zero.Endpoint().IsValid() {
		t.Fatal("zero TransportConn Endpoint must be invalid")
	}
	if zero.SSHClient() != nil {
		t.Fatal("zero TransportConn SSHClient must be nil")
	}
	select {
	case <-zero.WaitDone():
	default:
		t.Fatal("zero TransportConn WaitDone channel must be closed")
	}
	if err := zero.Close(); err != nil {
		t.Fatalf("zero TransportConn Close() err = %v, want nil", err)
	}
	ctx := context.Background()
	if _, _, err := zero.OpenChannel(ctx, "session", nil); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("OpenChannel err = %v, want ErrClosed", err)
	}
	if _, _, err := zero.SendGlobalRequest(ctx, "keepalive@openssh.com", true, nil); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("SendGlobalRequest err = %v, want ErrClosed", err)
	}
	if _, err := zero.OpenRemoteFS(ctx); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("OpenRemoteFS err = %v, want ErrClosed", err)
	}
	if _, err := zero.ActiveChannels(ctx); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("ActiveChannels err = %v, want ErrClosed", err)
	}
}
