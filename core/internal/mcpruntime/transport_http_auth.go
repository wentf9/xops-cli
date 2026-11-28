package mcpruntime

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	headerAuthorization   = "Authorization"
	headerWWWAuthenticate = "WWW-Authenticate"
	bearerPrefix          = "Bearer "
)

// validateHTTPBindPolicy 校验 Streamable HTTP 监听地址与鉴权安全门槛：
//   - 未显式放行非回环监听时严格限定 127.0.0.1 / ::1 / localhost；
//   - 当 AllowNonLoopbackHTTP == true 或绑定地址解析为非回环地址时，必须配置 TokenVerifier，否则 fail-closed 拒绝启动。
func validateHTTPBindPolicy(addr string, allowNonLoopback, hasTokenVerifier bool) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyMCPInvalidListenAddr, domi18n.BoundStr("addr", addr))
	}
	isLoopback := checkLoopbackHostName(host) == nil
	if !isLoopback && !allowNonLoopback {
		return domi18n.EF(ErrNonLoopbackAddress, domi18n.KeyMCPNonLoopbackBind, domi18n.BoundStr("addr", addr))
	}
	if (!isLoopback || allowNonLoopback) && !hasTokenVerifier {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "TokenVerifier"))
	}
	return nil
}

// validateHTTPListenerPolicy 对预绑定 net.Listener 的实际监听地址执行非回环与 TokenVerifier 门槛核验。
func validateHTTPListenerPolicy(ln net.Listener, allowNonLoopback, hasTokenVerifier bool) error {
	if ln == nil || ln.Addr() == nil {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "net.Listener"))
	}
	return validateHTTPBindPolicy(ln.Addr().String(), allowNonLoopback, hasTokenVerifier)
}

// parseCanonicalPublicURL 校验并规范化 MCP HTTP 对外公开访问基址（仅允许显式 http/https origin，
// 禁止凭据、非根路径、查询串、片段、通配符、空白与控制字符），返回规范 origin 与去默认端口后的 host。
func parseCanonicalPublicURL(raw string) (origin, host string, err error) {
	if raw == "" {
		return "", "", nil
	}
	if strings.ContainsAny(raw, "*\\ \t\r\n") || hasASCIIControlChar(raw) {
		return "", "", domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "PublicURL"), domi18n.BoundStr("value", raw))
	}
	u, pErr := url.Parse(raw)
	if pErr != nil || !isValidPublicURLParts(u) {
		return "", "", domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "PublicURL"), domi18n.BoundStr("value", raw))
	}
	scheme := strings.ToLower(u.Scheme)
	canonHost, hErr := canonicalHTTPAuthority(scheme, u)
	if hErr != nil {
		return "", "", domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "PublicURL"), domi18n.BoundStr("value", raw))
	}
	return scheme + "://" + canonHost, canonHost, nil
}

func isValidPublicURLParts(u *url.URL) bool {
	if u == nil {
		return false
	}
	schemeOK := strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")
	pathOK := u.Path == "" || u.Path == "/"
	return schemeOK && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.RawQuery == "" && u.Fragment == "" && pathOK
}

func canonicalHTTPAuthority(scheme string, u *url.URL) (string, error) {
	if strings.HasSuffix(u.Host, ":") {
		return "", domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PublicURL"))
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PublicURL"))
		}
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" || (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return host, nil
	}
	return host + ":" + port, nil
}

func hasASCIIControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func appendUniqueCaseFold(base []string, extra string) []string {
	out := append([]string(nil), base...)
	if extra == "" {
		return out
	}
	if slices.ContainsFunc(out, func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), extra) }) {
		return out
	}
	return append(out, extra)
}

// requireHTTPBearerAuth 为受保护端点（/mcp 与 /transfers/*）挂载并发安全 HTTP Bearer 鉴权中间件：
// 鉴权并发槽仅在执行 TokenVerifier 期间占用并立即释放，绝不跨过长驻 SSE 或 10 GiB 流式传输持有。
func (s *Server) requireHTTPBearerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.tokenVerifier != nil {
			if err := s.authenticateHTTPRequest(w, r); err != nil {
				return
			}
		}
		next(w, r)
	}
}

// authenticateHTTPRequest 严格校验查询串禁传令牌与单条 Authorization: Bearer <token> 头，
// 在有界可取消并发槽内调用 TokenVerifier 并在返回前无条件 clear() 临时 []byte 切片。
func (s *Server) authenticateHTTPRequest(w http.ResponseWriter, r *http.Request) error {
	if s.IsClosed() {
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
		return ErrServerClosed
	}
	if err := rejectTokenQueryParams(r.URL.RawQuery); err != nil {
		writeBearerUnauthorized(w, "query parameter bearer tokens are forbidden; use Authorization: Bearer header")
		return err
	}
	tokenBuf, err := extractBearerToken(r.Header)
	if err != nil {
		writeBearerUnauthorized(w, "missing or invalid Bearer authorization header")
		return err
	}
	defer clear(tokenBuf)
	return s.verifyBearerTokenInSlot(w, r.Context(), tokenBuf)
}

func (s *Server) verifyBearerTokenInSlot(w http.ResponseWriter, ctx context.Context, tokenBuf []byte) error {
	if err := s.acquireAuthSlot(ctx); err != nil {
		if errors.Is(err, ErrServerClosed) || s.IsClosed() {
			writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
			return err
		}
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "auth_unavailable", "bearer token verification unavailable", false)
		return err
	}
	defer func() { <-s.authSlots }()

	ok, verifyErr := s.tokenVerifier(ctx, tokenBuf)
	if verifyErr != nil {
		if errors.Is(verifyErr, ports.ErrAuthFailed) {
			writeBearerUnauthorized(w, "invalid Bearer authorization token")
			return verifyErr
		}
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "auth_unavailable", "bearer token verification unavailable", false)
		return verifyErr
	}
	if !ok {
		writeBearerUnauthorized(w, "invalid Bearer authorization token")
		return ports.ErrAuthFailed
	}
	return nil
}

func (s *Server) acquireAuthSlot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.lifeCtx.Err(); err != nil {
		return ErrServerClosed
	}
	select {
	case s.authSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.lifeCtx.Done():
		return ErrServerClosed
	}
}

func rejectTokenQueryParams(rawQuery string) error {
	if rawQuery == "" {
		return nil
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return domi18n.Wrap(err, domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", headerAuthorization), domi18n.Str("value", "query"))
	}
	for k := range values {
		if isForbiddenTokenQueryKey(k) {
			return domi18n.E(domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", headerAuthorization), domi18n.Str("value", "query"))
		}
	}
	return nil
}

func isForbiddenTokenQueryKey(rawKey string) bool {
	switch strings.ToLower(strings.TrimSpace(rawKey)) {
	case "token", "access_token", "auth_token", "bearer", "bearer_token", "api_key", "apikey", "authorization", "auth":
		return true
	default:
		return false
	}
}

func extractBearerToken(header http.Header) ([]byte, error) {
	vals := header.Values(headerAuthorization)
	if len(vals) == 0 {
		return nil, domi18n.E(domi18n.KeyMCPHTTPHeaderMissing, domi18n.Str("header", headerAuthorization))
	}
	if len(vals) > 1 {
		return nil, domi18n.E(domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", headerAuthorization), domi18n.Str("value", "duplicate"))
	}
	raw := vals[0]
	if !strings.HasPrefix(raw, bearerPrefix) {
		return nil, domi18n.E(domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", headerAuthorization), domi18n.Str("value", "scheme"))
	}
	tok := raw[len(bearerPrefix):]
	if !isValidBearerTokenSyntax(tok) {
		return nil, domi18n.E(domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", headerAuthorization), domi18n.Str("value", "token"))
	}
	buf := make([]byte, len(tok))
	copy(buf, tok)
	return buf, nil
}

func isValidBearerTokenSyntax(tok string) bool {
	if len(tok) == 0 || len(tok) > maxBearerTokenBytes || !utf8.ValidString(tok) {
		return false
	}
	for i := range len(tok) {
		if tok[i] <= 0x20 || tok[i] == 0x7f {
			return false
		}
	}
	return true
}

func writeBearerUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set(headerWWWAuthenticate, "Bearer")
	writeHTTPJSONError(w, http.StatusUnauthorized, "unauthorized", msg, false)
}

// validateHTTPHostAndOrigin 校验 Host 与可选 Origin 请求头，抵御 DNS 重绑定与跨站 CSRF 攻击。
func (s *Server) validateHTTPHostAndOrigin(r *http.Request) error {
	if err := s.validateAllowedHost(r.Host); err != nil {
		return err
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	return s.validateAllowedOrigin(origin)
}

func (s *Server) validateAllowedHost(rawHost string) error {
	if rawHost == "" {
		return domi18n.E(domi18n.KeyMCPHTTPHeaderMissing, domi18n.Str("header", "Host"))
	}
	host := rawHost
	if strings.Contains(rawHost, ":") {
		if h, _, err := net.SplitHostPort(rawHost); err == nil {
			host = h
		} else if !strings.HasPrefix(rawHost, "[") {
			host = rawHost
		}
	}
	host = strings.Trim(host, "[]")
	if err := checkLoopbackHostName(host); err == nil {
		return nil
	}
	if slices.ContainsFunc(s.allowedHosts, func(allowed string) bool {
		return strings.EqualFold(strings.TrimSpace(allowed), rawHost) || strings.EqualFold(strings.TrimSpace(allowed), host)
	}) {
		return nil
	}
	return domi18n.E(domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", "Host"), domi18n.BoundStr("value", rawHost))
}

func (s *Server) validateAllowedOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return domi18n.Wrap(err, domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", "Origin"), domi18n.BoundStr("value", origin))
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return domi18n.E(domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", "Origin"), domi18n.BoundStr("value", origin))
	}
	if lbErr := checkLoopbackHostName(u.Hostname()); lbErr == nil {
		return nil
	}
	if slices.ContainsFunc(s.allowedOrigins, func(allowed string) bool {
		return strings.EqualFold(strings.TrimSpace(allowed), origin)
	}) {
		return nil
	}
	return domi18n.E(domi18n.KeyMCPHTTPHeaderReject, domi18n.Str("header", "Origin"), domi18n.BoundStr("value", origin))
}

func checkLoopbackHostName(host string) error {
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if !ip.IsLoopback() {
		return domi18n.EF(ErrNonLoopbackAddress, domi18n.KeyMCPNonLoopbackHost, domi18n.BoundStr("host", host))
	}
	return nil
}

// ensureHTTPServiceReady 在处理业务 HTTP 端点前核验停机状态、Gate Halted 熔断态与启动期 Prepare 就绪态。
func (s *Server) ensureHTTPServiceReady(w http.ResponseWriter, r *http.Request) error {
	if s.IsClosed() {
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
		return ErrServerClosed
	}
	if s.gate.IsHalted() {
		s.registry.ClearTrackedHandles()
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "gate_halted", gate.ErrGateHalted.Error(), true)
		return gate.ErrGateHalted
	}
	if err := s.ensurePrepared(r.Context()); err != nil {
		if errors.Is(err, gate.ErrGateHalted) {
			s.registry.ClearTrackedHandles()
			writeHTTPJSONError(w, http.StatusServiceUnavailable, "gate_halted", gate.ErrGateHalted.Error(), true)
			return err
		}
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "startup_not_ready", protocol.SanitizeErrorMessage(err.Error()), false)
		return err
	}
	return nil
}

func (s *Server) requireExistingHTTPSession(r *http.Request) (string, int, error) {
	given := strings.TrimSpace(r.Header.Get(headerMCPSessionID))
	if given == "" {
		return "", http.StatusBadRequest, domi18n.E(domi18n.KeyMCPHTTPHeaderMissing, domi18n.Str("header", headerMCPSessionID))
	}
	if !s.hasHTTPSession(given) {
		return "", http.StatusNotFound, domi18n.E(domi18n.KeyMCPHTTPSessionMiss)
	}
	return given, 0, nil
}

func (s *Server) createHTTPSession(protoVer string) (string, error) {
	if s.IsClosed() {
		return "", ErrServerClosed
	}
	var raw [sessionIDEntropyLen]byte
	if _, err := io.ReadFull(s.entropy, raw[:]); err != nil {
		return "", domi18n.Wrap(err, domi18n.KeyCommonIDGenFailed, domi18n.Str("kind", "session_id"))
	}
	sid := hex.EncodeToString(raw[:])
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.IsClosed() {
		return "", ErrServerClosed
	}
	if len(s.sessions) >= s.maxHTTPSessions {
		evictOldestHTTPSessionLocked(s.sessions)
	}
	s.sessSeq++
	s.sessions[sid] = mcpHTTPSession{id: sid, protocolVersion: protoVer, seq: s.sessSeq, createdAt: s.clock.Now().UTC()}
	return sid, nil
}

func evictOldestHTTPSessionLocked(sessions map[string]mcpHTTPSession) {
	var oldestKey string
	var oldestSeq uint64
	for k, v := range sessions {
		if oldestKey == "" || v.seq < oldestSeq {
			oldestKey, oldestSeq = k, v.seq
		}
	}
	if oldestKey != "" {
		delete(sessions, oldestKey)
	}
}

func (s *Server) hasHTTPSession(id string) bool {
	s.sessMu.Lock()
	_, ok := s.sessions[id]
	s.sessMu.Unlock()
	return ok
}
