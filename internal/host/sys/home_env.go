package sys

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

var _ ports.EnvPort = (*HomeAwareEnv)(nil)

//xops:opaque
//xops:failclosed
type HomeAwareEnv struct {
	base  ports.EnvPort
	valid bool
}

func NewHomeAwareEnv(base ports.EnvPort) *HomeAwareEnv {
	if base == nil {
		return &HomeAwareEnv{}
	}
	return &HomeAwareEnv{base: base, valid: true}
}

func (e *HomeAwareEnv) LookupEnv(key string) (string, bool) {
	if e == nil || !e.valid {
		return "", false
	}
	return e.base.LookupEnv(key)
}

func (e *HomeAwareEnv) Environ() map[string]string {
	if e == nil || !e.valid {
		return nil
	}
	return e.base.Environ()
}

func (e *HomeAwareEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	if e == nil || !e.valid {
		return algebraic.Zero[ports.LocalIdentityInfo](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyCmdEnvNotInitialized)
	}
	id, err := e.base.LookupLocalIdentity()
	if err != nil {
		return algebraic.Zero[ports.LocalIdentityInfo](), err
	}
	envHome := lookupHomeDirOverrideOS(e.base)
	if envHome == "" || envHome == id.HomeDir() {
		return id, nil
	}
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: id.LocalHost(),
		LocalUser: id.LocalUser(),
		LocalUID:  id.LocalUID(),
		HomeDir:   envHome,
	})
}
