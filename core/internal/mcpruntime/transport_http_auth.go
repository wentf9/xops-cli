package mcpruntime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	headerAuthorization   = "Authorization"
	headerWWWAuthenticate = "WWW-Authenticate"
	bearerPrefix          = "Bearer "
)

func validateHTTPBindPolicy(addr string, allowNonLoopback, hasTokenVerifier bool) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("%w: invalid MCP HTTP listen address %s: %w", ErrInvalidConfig, addr, err)
	}
	isLoopback := netaddr.IsLoopbackBindHost(host)
	if !isLoopback && !allowNonLoopback {
		return domi18n.EF(ErrNonLoopbackAddress, domi18n.KeyMCPNonLoopbackBind, domi18n.BoundStr("addr", addr))
	}
	if (!isLoopback || allowNonLoopback) && !hasTokenVerifier {
		return fmt.Errorf("%w: TokenVerifier is required", ErrInvalidConfig)
	}
	return nil
}

func validateHTTPListenerPolicy(ln net.Listener, allowNonLoopback, hasTokenVerifier bool) error {
	if ln == nil || ln.Addr() == nil {
		return fmt.Errorf("%w: net.Listener must not be nil", ErrInvalidConfig)
	}
	return validateHTTPBindPolicy(ln.Addr().String(), allowNonLoopback, hasTokenVerifier)
}

func parseCanonicalPublicURL(raw string) (origin, host string, err error) {
	if raw == "" {
		return "", "", nil
	}
	origin, host, err = netaddr.ParseHTTPOrigin(raw)
	if err != nil {
		return "", "", fmt.Errorf("%w: invalid PublicURL: %s: %w", ErrInvalidConfig, raw, err)
	}
	return origin, host, nil
}

func appendUniqueCaseFold(base []string, extra string) []string {
	out := append([]string(nil), base...)
	if extra == "" {
		return out
	}
	if slices.ContainsFunc(out, func(v string) bool { return netaddr.EqualFoldASCII(strings.TrimSpace(v), extra) }) {
		return out
	}
	return append(out, extra)
}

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
		return fmt.Errorf("unauthorized or invalid HTTP header %s: query: %w", headerAuthorization, err)
	}
	for k := range values {
		if isForbiddenTokenQueryKey(k) {
			return fmt.Errorf("unauthorized or invalid HTTP header %s: query", headerAuthorization)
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
		return nil, fmt.Errorf("missing required HTTP header %s", headerAuthorization)
	}
	if len(vals) > 1 {
		return nil, fmt.Errorf("unauthorized or invalid HTTP header %s: duplicate", headerAuthorization)
	}
	raw := vals[0]
	if !strings.HasPrefix(raw, bearerPrefix) {
		return nil, fmt.Errorf("unauthorized or invalid HTTP header %s: scheme", headerAuthorization)
	}
	tok := raw[len(bearerPrefix):]
	if !secret.IsValidBearerToken([]byte(tok)) {
		return nil, fmt.Errorf("unauthorized or invalid HTTP header %s: token", headerAuthorization)
	}
	buf := make([]byte, len(tok))
	copy(buf, tok)
	return buf, nil
}

func writeBearerUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set(headerWWWAuthenticate, "Bearer")
	writeHTTPJSONError(w, http.StatusUnauthorized, "unauthorized", msg, false)
}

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
		return errors.New("missing required HTTP header Host")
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
	if netaddr.IsLoopbackBindHost(host) {
		return nil
	}
	if slices.ContainsFunc(s.allowedHosts, func(allowed string) bool {
		return netaddr.EqualFoldASCII(strings.TrimSpace(allowed), rawHost) || netaddr.EqualFoldASCII(strings.TrimSpace(allowed), host)
	}) {
		return nil
	}
	return fmt.Errorf("unauthorized or invalid HTTP header Host: %s", rawHost)
}

func (s *Server) validateAllowedOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("unauthorized or invalid HTTP header Origin: %s: %w", origin, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("unauthorized or invalid HTTP header Origin: %s", origin)
	}
	if netaddr.IsLoopbackBindHost(u.Hostname()) {
		return nil
	}
	if slices.ContainsFunc(s.allowedOrigins, func(allowed string) bool {
		return netaddr.EqualFoldASCII(strings.TrimSpace(allowed), origin)
	}) {
		return nil
	}
	return fmt.Errorf("unauthorized or invalid HTTP header Origin: %s", origin)
}

func checkLoopbackHostName(host string) error {
	if netaddr.IsLoopbackBindHost(host) {
		return nil
	}
	return domi18n.EF(ErrNonLoopbackAddress, domi18n.KeyMCPNonLoopbackHost, domi18n.BoundStr("host", host))
}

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

func (s *Server) lookupHTTPSession(r *http.Request) (*session.Session, int, error) {
	given := strings.TrimSpace(r.Header.Get(headerMCPSessionID))
	if given == "" {
		return nil, http.StatusBadRequest, fmt.Errorf("missing required HTTP header %s", headerMCPSessionID)
	}
	sess, ok := s.getHTTPSession(given)
	if !ok || sess.IsClosed() {
		if ok && sess != nil && errors.Is(sess.CloseCause(), gate.ErrGateHalted) {
			return nil, http.StatusServiceUnavailable, gate.ErrGateHalted
		}
		return nil, http.StatusNotFound, errors.New("Mcp-Session-Id session does not exist or is closed")
	}
	return sess, 0, nil
}

func (s *Server) writeHTTPLookupSessionErr(w http.ResponseWriter, statusCode int, sessErr error) {
	if s.IsClosed() {
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
		return
	}
	if s.gate.IsHalted() || errors.Is(sessErr, gate.ErrGateHalted) {
		s.registry.ClearTrackedHandles()
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "gate_halted", gate.ErrGateHalted.Error(), true)
		return
	}
	writeHTTPJSONError(w, statusCode, "invalid_session", sessErr.Error(), false)
}

func (s *Server) checkSessionWritable() error {
	if s.IsClosed() {
		return ErrServerClosed
	}
	if s.gate.IsHalted() {
		return gate.ErrGateHalted
	}
	return nil
}

func (s *Server) createHTTPSession(protoVer string, caps protocol.ClientCapabilities) (*session.Session, error) {
	if err := s.checkSessionWritable(); err != nil {
		return nil, err
	}
	return s.sessionStore.CreateHTTP(s.entropy, s.clock.Now().UTC(), protoVer, caps, ErrSessionEvicted, s.checkSessionWritable)
}

func (s *Server) hasHTTPSession(id string) bool {
	return s.sessionStore.HasHTTP(id)
}

func (s *Server) getHTTPSession(id string) (*session.Session, bool) {
	return s.sessionStore.GetHTTP(id)
}

func (s *Server) deleteHTTPSession(id string) (*session.Session, bool) {
	return s.sessionStore.DeleteHTTP(id)
}

func (s *Server) registerStdioSession(sess *session.Session) error {
	return s.sessionStore.RegisterStdio(sess, s.checkSessionWritable)
}

func (s *Server) unregisterStdioSession(sess *session.Session) {
	s.sessionStore.UnregisterStdio(sess)
}

func (s *Server) validateMCPProtocolVersionHeader(w http.ResponseWriter, r *http.Request) bool {
	ver := strings.TrimSpace(r.Header.Get(headerMCPProtocolVersion))
	if ver == "" || protocol.IsSupportedProtocolVersion(ver) {
		return true
	}
	writeHTTPJSONError(w, http.StatusBadRequest, "invalid_protocol_version", "unsupported MCP-Protocol-Version header", false)
	return false
}
