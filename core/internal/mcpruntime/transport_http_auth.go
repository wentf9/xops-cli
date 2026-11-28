package mcpruntime

import (
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

// validateHTTPBindAddr 校验 Streamable HTTP 监听地址；未显式放行非回环监听时严格限定 127.0.0.1 / ::1 / localhost。
func validateHTTPBindAddr(addr string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyMCPInvalidListenAddr, domi18n.BoundStr("addr", addr))
	}
	if allowNonLoopback {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, pErr := netip.ParseAddr(host)
	if pErr != nil || !ip.IsLoopback() {
		return domi18n.EF(ErrNonLoopbackAddress, domi18n.KeyMCPNonLoopbackBind, domi18n.BoundStr("addr", addr))
	}
	return nil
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
