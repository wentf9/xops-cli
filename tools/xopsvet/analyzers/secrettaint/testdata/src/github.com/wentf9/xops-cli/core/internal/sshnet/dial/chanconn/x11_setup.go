package chanconn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

type fakeX11Binding interface {
	DialDisplay(ctx context.Context) (net.Conn, error)
}

type x11ConnHolder struct {
	conn net.Conn
}

func dialX11ViaHelper(ctx context.Context, binding ports.X11SessionBinding) (net.Conn, error) {
	return binding.DialDisplay(ctx)
}

func dialFakeViaHelper(ctx context.Context, fake fakeX11Binding) (net.Conn, error) {
	return fake.DialDisplay(ctx)
}

func okX11DisplaySetupWrite(ctx context.Context, binding ports.X11SessionBinding, useHelper bool) error {
	localConn, err := binding.DialDisplay(ctx)
	if err != nil {
		return err
	}
	helperConn, err := dialX11ViaHelper(ctx, binding)
	if err != nil {
		return err
	}
	chosen := localConn
	if useHelper {
		chosen = helperConn
	}
	return binding.WithRealAuthData(func(box *secret.SecretBox) error {
		return box.Use(func(realCookie []byte) error {
			buf := make([]byte, 12+len(realCookie))
			defer clear(buf)
			copy(buf[12:], realCookie)
			if _, wErr := localConn.Write(buf); wErr != nil {
				return wErr
			}
			if _, wErr := helperConn.Write(buf); wErr != nil {
				return wErr
			}
			if _, wErr := chosen.Write(buf); wErr != nil {
				return wErr
			}
			inlineConn, dErr := binding.DialDisplay(ctx)
			if dErr != nil {
				return dErr
			}
			if _, wErr := inlineConn.Write(buf); wErr != nil {
				return wErr
			}
			return nil
		})
	})
}

var leakedX11Cookie []byte

func badX11DisplayWriteViolations(
	ctx context.Context,
	binding ports.X11SessionBinding,
	fake fakeX11Binding,
	paramConn net.Conn,
	useFake bool,
) error {
	localConn, _ := binding.DialDisplay(ctx)
	fakeConn, _ := fake.DialDisplay(ctx)
	helperFakeConn, _ := dialFakeViaHelper(ctx, fake)
	rawDialConn, _ := net.Dial("tcp", "127.0.0.1:6000")
	mixed := localConn
	if useFake {
		mixed = rawDialConn
	}
	var boxedWriter io.Writer = localConn
	holder := &x11ConnHolder{conn: localConn}
	var buf bytes.Buffer
	multiW := io.MultiWriter(localConn, &buf)

	return binding.WithRealAuthData(func(box *secret.SecretBox) error {
		return box.Use(func(plain []byte) error {
			_, _ = paramConn.Write(plain)      // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			_, _ = rawDialConn.Write(plain)    // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			_, _ = fakeConn.Write(plain)       // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			_, _ = helperFakeConn.Write(plain) // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			_, _ = mixed.Write(plain)          // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			_, _ = boxedWriter.Write(plain)    // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			_, _ = holder.conn.Write(plain)    // want "禁止将明文机密传入未经授权的外部调用或未知汇点"
			_, _ = multiW.Write(plain)         // want "禁止将明文机密传入未经授权的外部调用或未知汇点"

			leakedX11Cookie = plain // want "禁止将明文机密逃逸至外层变量"

			if _, err := localConn.Write(plain); err != nil {
				_ = fmt.Errorf("x11 write %s: %w", plain, err) // want "禁止将明文机密.*传入错误格式化汇点"
				return errors.New(string(plain))               // want "禁止将明文机密.*传入错误格式化汇点"
			}
			return nil
		})
	})
}
