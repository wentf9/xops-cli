package ports

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// 零值 VerifiedAuthNone 合法，表示本次握手未消耗交互输入的新机密（Agent/无密私钥/已托管凭据）。
//
//xops:opaque
//xops:failclosed
type VerifiedAuthKind uint8

const (
	VerifiedAuthNone VerifiedAuthKind = iota
	VerifiedAuthPassword
	VerifiedAuthKeyPassphrase
	VerifiedAuthKeyboardInteractive
)

func (k VerifiedAuthKind) IsValid() bool {
	return k <= VerifiedAuthKeyboardInteractive
}

func (k VerifiedAuthKind) IsZero() bool { return k == VerifiedAuthNone }

func (k VerifiedAuthKind) HasSecret() bool {
	return k >= VerifiedAuthPassword && k <= VerifiedAuthKeyboardInteractive
}

func (k VerifiedAuthKind) String() string {
	switch k {
	case VerifiedAuthNone:
		return "none"
	case VerifiedAuthPassword:
		return "password"
	case VerifiedAuthKeyPassphrase:
		return "key_passphrase"
	case VerifiedAuthKeyboardInteractive:
		return "keyboard_interactive"
	default:
		return "invalid"
	}
}

type VerifiedConnectionMeta struct {
	NodeID          string
	Endpoint        netaddr.Endpoint
	User            option.Username
	AuthKind        VerifiedAuthKind
	KeyPath         string
	KeyFingerprint  inventory.KeyFingerprint
	IsAdHoc         bool
	HasSavedNode    bool
	HostKeyVerified bool
	BatchMode       bool
}

type VerifiedConnectionHook interface {
	//xops:syncclosure
	//xops:borrowed
	OnVerifiedConnection(
		ctx context.Context,
		meta VerifiedConnectionMeta,
		//xops:borrowed
		secretBox *secret.SecretBox,
	) error
}
