package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const dohMediaType = "application/dns-message"

func newIsolatedHTTPTransport(baseTLS *tls.Config) (*http.Transport, *http.Client) {
	tlsCfg := cloneTLSConfig(baseTLS, "")
	tr := &http.Transport{
		Proxy:             nil,  // 严禁读取环境变量代理，防止 DoH 引导环路与 DNS 旁路
		DisableKeepAlives: true, // 每次查询同步闭合连接，确保 0 空闲协程残留与 goleak 100% 干净
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSClientConfig:   tlsCfg,
		DialContext:       bootstrapDialer().DialContext,
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// RFC 8484 DoH 严禁开放重定向，防止被引导至非预期上游。
			return http.ErrUseLastResponse
		},
	}
	return tr, client
}

func bootstrapDialer() *net.Dialer {
	// 域名型自定义 DNS 服务器（如 https://dns.google/dns-query）底层引导显式使用系统 DNS 防递归自环。
	return &net.Dialer{Resolver: net.DefaultResolver}
}

func cloneTLSConfig(base *tls.Config, serverName string) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if serverName != "" {
		cfg.ServerName = serverName
	}
	return cfg
}

// exchangeDNS 在单台服务器上执行指定协议的 DNS 报文交互；
// 每次尝试生成独立随机 txid 并隔离单次尝试超时 tryCtx 与调用方 ctx 生命周期：
// 若调用方 ctx 已取消或已到达截止时间直接返回调用方上下文错误；若仅单次尝试超时则返回包装 ports.ErrDialFailed 的
// 非 DeadlineExceeded 尝试错误，使上层多服务器故障切换与 fallback_to_system 正常推进。
// 非 SSHFP 查询若遇到 FORMERR/NOTIMP 则自动降级无 EDNS0 重试一次。
func (r *Resolver) exchangeDNS(
	ctx context.Context,
	srv domdns.ServerSpec,
	qname string,
	qtype uint16,
) (parsedDNSMessage, error) {
	if outerErr := callerContextErr(ctx); outerErr != nil {
		return parsedDNSMessage{}, outerErr
	}
	tryCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout().Std())
	defer cancel()

	msg, err := r.exchangeSingleMode(tryCtx, srv, qname, qtype, true)
	if err == nil && qtype != dnsTypeSSHFP && (msg.rcode == dnsRcodeFormErr || msg.rcode == dnsRcodeNotImp) {
		if outerErr := callerContextErr(ctx); outerErr != nil {
			return parsedDNSMessage{}, outerErr
		}
		retryMsg, retryErr := r.exchangeSingleMode(tryCtx, srv, qname, qtype, false)
		if retryErr == nil {
			retryMsg.ad = false // 无 EDNS0 DO=1 响应严禁信任 AD
			return retryMsg, nil
		}
		if outerErr := callerContextErr(ctx); outerErr != nil {
			return parsedDNSMessage{}, outerErr
		}
	}
	if err != nil {
		return parsedDNSMessage{}, mapAttemptError(ctx, tryCtx, err)
	}
	return msg, nil
}

// mapAttemptError 将单次尝试超时（tryCtx 过期但外层 ctx 未取消且未到达截止时间）收敛为非 DeadlineExceeded 的
// ports.ErrDialFailed，避免外层故障切换与系统回退被误判为调用方整体超时而提前中断；
// 若外层 ctx 已取消或已过截止时间（含 netpoll 定时器先于 context 取消回调唤醒的竞态窗口），立即透传调用方上下文错误。
func mapAttemptError(outerCtx, tryCtx context.Context, err error) error {
	if outerErr := callerContextErr(outerCtx); outerErr != nil {
		return outerErr
	}
	if callerContextErr(tryCtx) != nil || errors.Is(err, context.DeadlineExceeded) {
		return domi18n.EF(ports.ErrDialFailed, domi18n.KeyCommonTimeout)
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return domi18n.EF(ports.ErrDialFailed, domi18n.KeyCommonTimeout)
	}
	return err
}

func (r *Resolver) exchangeSingleMode(
	ctx context.Context,
	srv domdns.ServerSpec,
	qname string,
	qtype uint16,
	withEDNS0 bool,
) (parsedDNSMessage, error) {
	txid, err := r.nextTxID()
	if err != nil {
		return parsedDNSMessage{}, err
	}
	query, err := buildDNSQuery(txid, qname, qtype, withEDNS0)
	if err != nil {
		return parsedDNSMessage{}, err
	}
	switch srv.Transport() {
	case domdns.TransportUDP:
		return r.exchangeUDPWithTCPFallback(ctx, srv, qname, qtype, txid, query, withEDNS0)
	case domdns.TransportTCP:
		return r.exchangeStreamParsed(ctx, qname, qtype, txid, func(c context.Context) ([]byte, error) {
			return exchangeTCPWire(c, srv.DialAddress(), query)
		})
	case domdns.TransportDoT:
		return r.exchangeStreamParsed(ctx, qname, qtype, txid, func(c context.Context) ([]byte, error) {
			return exchangeDoTWire(c, srv, query, r.baseTLS)
		})
	case domdns.TransportDoH:
		return r.exchangeStreamParsed(ctx, qname, qtype, txid, func(c context.Context) ([]byte, error) {
			return exchangeDoHWire(c, r.httpClient, srv, query)
		})
	default:
		return parsedDNSMessage{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "dns_transport"))
	}
}

func (r *Resolver) exchangeUDPWithTCPFallback(
	ctx context.Context,
	srv domdns.ServerSpec,
	qname string,
	qtype uint16,
	txid uint16,
	query []byte,
	withEDNS0 bool,
) (parsedDNSMessage, error) {
	raw, err := exchangeUDPWire(ctx, srv.DialAddress(), query)
	if err != nil {
		return parsedDNSMessage{}, err
	}
	msg, err := parseDNSResponse(raw, txid, qname, qtype, true)
	if err != nil || !msg.truncated {
		return msg, err
	}
	if cErr := callerContextErr(ctx); cErr != nil {
		return parsedDNSMessage{}, cErr
	}
	// UDP 收到 TC=1 截断时自动生成新 txid 经 TCP 重试，且 TCP 响应严禁再次截断。
	tcpTxID, err := r.nextTxID()
	if err != nil {
		return parsedDNSMessage{}, err
	}
	tcpQuery, err := buildDNSQuery(tcpTxID, qname, qtype, withEDNS0)
	if err != nil {
		return parsedDNSMessage{}, err
	}
	return r.exchangeStreamParsed(ctx, qname, qtype, tcpTxID, func(c context.Context) ([]byte, error) {
		return exchangeTCPWire(c, srv.DialAddress(), tcpQuery)
	})
}

func (r *Resolver) exchangeStreamParsed(
	ctx context.Context,
	qname string,
	qtype uint16,
	txid uint16,
	fn func(context.Context) ([]byte, error),
) (parsedDNSMessage, error) {
	raw, err := fn(ctx)
	if err != nil {
		return parsedDNSMessage{}, err
	}
	// 流式传输（TCP/DoT/DoH）严禁允许 TC=1 截断静默空成功。
	return parseDNSResponse(raw, txid, qname, qtype, false)
}

func exchangeUDPWire(ctx context.Context, addr string, query []byte) ([]byte, error) {
	conn, err := bootstrapDialer().DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	release := bindContextClose(ctx, conn)
	defer release()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	buf := make([]byte, dnsUDPMaxPayload)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	return buf[:n], nil
}

func exchangeTCPWire(ctx context.Context, addr string, query []byte) ([]byte, error) {
	conn, err := bootstrapDialer().DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	return exchangeLengthPrefixedConn(ctx, conn, query)
}

func exchangeDoTWire(ctx context.Context, srv domdns.ServerSpec, query []byte, baseTLS *tls.Config) ([]byte, error) {
	td := &tls.Dialer{
		NetDialer: bootstrapDialer(),
		Config:    cloneTLSConfig(baseTLS, srv.TLSServerName()),
	}
	conn, err := td.DialContext(ctx, "tcp", srv.DialAddress())
	if err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	return exchangeLengthPrefixedConn(ctx, conn, query)
}

func exchangeLengthPrefixedConn(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	release := bindContextClose(ctx, conn)
	defer release()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if len(query) > dnsMaxWireBytes {
		return nil, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("field", "dns_query"), domi18n.Int64("size", int64(len(query))), domi18n.Int64("limit", dnsMaxWireBytes))
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < dnsHeaderBytes {
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	return resp, nil
}

func exchangeDoHWire(ctx context.Context, client *http.Client, srv domdns.ServerSpec, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.DoHURL(), bytes.NewReader(query))
	if err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Accept", dohMediaType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	mt, _, mtErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mtErr != nil || mt != dohMediaType {
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostSSHFPDNSWireMalformed)
	}
	// 严格按 RFC 1035 最大 65535 字节封顶：读取 65536 字节，超限即拒绝而非静默截断解析。
	body, err := io.ReadAll(io.LimitReader(resp.Body, dnsMaxWireBytes+1))
	if err != nil {
		return nil, mapCancelOrErr(ctx, err)
	}
	if len(body) > dnsMaxWireBytes {
		return nil, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("field", "doh_response"), domi18n.Int64("size", int64(len(body))), domi18n.Int64("limit", dnsMaxWireBytes))
	}
	return body, nil
}

func bindContextClose(ctx context.Context, conn net.Conn) func() {
	afterDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(afterDone)
		_ = conn.Close()
	})
	return func() {
		if !stop() {
			<-afterDone
		}
	}
}

// callerContextErr 检查上下文是否已取消或已到达截止时间。
// 当 conn.SetDeadline(dl) 与 context.WithTimeout 共用截止时间 dl 时，netpoll 定时器可能先于
// context 取消回调唤醒并返回 i/o timeout；在 ctx.Err() 尚为 nil 时基于单调时钟核验 ctx.Deadline()，
// 确保调用方截止时间到达后立即返回 context.DeadlineExceeded，绝不继续切上游或回退系统 DNS。
func callerContextErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok && !time.Now().Before(dl) {
		return context.DeadlineExceeded
	}
	return nil
}

func mapCancelOrErr(ctx context.Context, err error) error {
	if cErr := callerContextErr(ctx); cErr != nil {
		return cErr
	}
	return err
}

func (r *Resolver) nextTxID() (uint16, error) {
	var b [2]byte
	if _, err := io.ReadFull(r.entropy, b[:]); err != nil {
		return 0, ports.ErrEntropyShortRead
	}
	return binary.BigEndian.Uint16(b[:]), nil
}
