// Package pathalg 提供本地/远端路径、软链接约束、Unicode 折叠碰撞与受保护路径代数。
package pathalg

import (
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	MaxComponentBytes  = 255
	MaxRemotePathBytes = 4096
	MaxLocalPathBytes  = 32768
	MaxSymlinkHops     = 40
	MaxSymlinkSteps    = 4096
)

var ErrInvalidComponent = domi18n.Sentinel(domi18n.KeyPathalgInvalidComponent)

var ErrInvalidRemoteName = domi18n.Sentinel(domi18n.KeyPathalgInvalidRemoteName)

var ErrInvalidRemotePath = domi18n.Sentinel(domi18n.KeyPathalgInvalidRemotePath)

var ErrInvalidLocalDest = domi18n.Sentinel(domi18n.KeyPathalgInvalidLocalDest)

var ErrInvalidLocalDir = domi18n.Sentinel(domi18n.KeyPathalgInvalidLocalDir)

var ErrInvalidLocalSource = domi18n.Sentinel(domi18n.KeyPathalgInvalidLocalSource)

var ErrInvalidSymlinkPolicy = domi18n.Sentinel(domi18n.KeyPathalgInvalidSymlinkPolicy)

var ErrUnsafeSymlink = domi18n.Sentinel(domi18n.KeyPathalgUnsafeSymlink)

var ErrNameCollision = domi18n.Sentinel(domi18n.KeyPathalgNameCollision)

var ErrInvalidUTF8 = domi18n.Sentinel(domi18n.KeyPathalgInvalidUTF8)

var ErrInvalidProtectedRule = domi18n.Sentinel(domi18n.KeyPathalgInvalidProtectedRule)

var ErrInvalidGlob = domi18n.Sentinel(domi18n.KeyPathalgInvalidGlob)

var ErrNilReceiver = errors.New("pathalg: unmarshal receiver must not be nil")
