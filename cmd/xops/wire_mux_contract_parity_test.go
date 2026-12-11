package main

import (
	"testing"

	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

var _ muxdaemon.PayloadHandshakeConn = (*sys.DetachedHandshakeConn)(nil)

func TestDetachedHandshakeContractParity(t *testing.T) {
	if muxdaemon.MaxHandshakePayloadBytes != sys.MaxDetachedHandshakeBytes {
		t.Fatalf("muxdaemon.MaxHandshakePayloadBytes (%d) != sys.MaxDetachedHandshakeBytes (%d)",
			muxdaemon.MaxHandshakePayloadBytes, sys.MaxDetachedHandshakeBytes)
	}
}
