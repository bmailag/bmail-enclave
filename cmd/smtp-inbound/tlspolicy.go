package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"
)

// smtpTLS12CipherSuites are the TLS 1.2 suites smtp-inbound offers: ECDHE
// with an AEAD cipher only. CBC suites are left out (padding oracles such as
// POODLE and Lucky13). TLS 1.3 suites are not configurable and are all AEAD.
var smtpTLS12CipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// applySMTPTLSPolicy sets the TLS versions and cipher suites of STARTTLS.
// setting is SMTP_MIN_TLS_VERSION: "1.2" (the default when empty) or "1.3".
//
// A sender that cannot complete STARTTLS does not fall back to plaintext:
// bmail.ag publishes MTA-STS in enforce mode and DANE, so it gives up and
// the mail never arrives. Hence (BMA-14):
//
//   - TLS 1.2 is accepted by default, not only 1.3.
//   - Session tickets are off. In TLS 1.3, Go's server sends a session
//     ticket right after its Finished, before the client's; Microsoft's
//     servers abort the handshake there ("451 4.4.0 Security status
//     Renegotiate" in their trace). mox and maddy, also Go, fixed the same
//     failure this way (mox issue 237, maddy issue 730). MTAs gain little
//     from resumption.
func applySMTPTLSPolicy(cfg *tls.Config, setting string) error {
	cfg.SessionTicketsDisabled = true
	switch setting {
	case "", "1.2":
		cfg.MinVersion = tls.VersionTLS12
		cfg.CipherSuites = smtpTLS12CipherSuites
	case "1.3":
		cfg.MinVersion = tls.VersionTLS13
		cfg.CipherSuites = nil
	default:
		return fmt.Errorf("SMTP_MIN_TLS_VERSION=%q: want 1.2 or 1.3", setting)
	}
	return nil
}

// logRefusedStartTLS makes cfg log every STARTTLS handshake it is about to
// refuse, with the sender's IP and the reason. go-smtp answers a failed
// handshake with "550 Handshake error" and logs nothing; the sender then
// drops the connection and only "connection reset by peer" reaches the log
// (BMA-14).
//
// The check runs on the ClientHello, before the handshake, and changes
// nothing about it: it reports refusals on our side (no common TLS version,
// cipher suite or signature algorithm). A sender that rejects our
// certificate, e.g. for DANE, is not seen here, nor is a TLS 1.3 sender with
// no key-exchange group in common.
//
// go-smtp keeps the connection open after a failed STARTTLS, so one client
// can repeat it; refusals are logged at most once a minute per remote IP,
// with the number left out since the last line.
func logRefusedStartTLS(cfg *tls.Config) {
	limit := newRefusalLimiter(time.Minute, time.Now)
	next := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(cfg.Certificates) > 0 {
			// The server name is left out: with one certificate, Go serves
			// it whatever name the client asks for, so a mismatch does not
			// fail the handshake.
			h := *hello
			h.ServerName = ""
			if err := h.SupportsCertificate(&cfg.Certificates[0]); err != nil {
				remote := remoteHost(hello.Conn)
				if log, suppressed := limit.allow(remote); log {
					slog.Warn("STARTTLS refused",
						"remote", remote,
						"server_name", hello.ServerName,
						"client_max_version", tls.VersionName(maxVersion(hello.SupportedVersions)),
						"reason", err.Error(),
						"suppressed_since_last", suppressed)
				}
			}
		}
		if next != nil {
			return next(hello)
		}
		return nil, nil // handshake with cfg itself
	}
}

// refusalLimiter lets one log line per key through per interval and counts
// the rest.
type refusalLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	now      func() time.Time
	seen     map[string]*refusalEntry
}

type refusalEntry struct {
	last       time.Time
	suppressed int
}

// refusalLimiterMaxKeys bounds the limiter's memory when many addresses
// are refused; past it, entries older than the interval are dropped.
const refusalLimiterMaxKeys = 10000

func newRefusalLimiter(interval time.Duration, now func() time.Time) *refusalLimiter {
	return &refusalLimiter{interval: interval, now: now, seen: map[string]*refusalEntry{}}
}

// allow reports whether to log a refusal for key, and how many were left
// out since the last logged one.
func (l *refusalLimiter) allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.seen[key]
	if ok && now.Sub(e.last) < l.interval {
		e.suppressed++
		return false, 0
	}
	if !ok {
		if len(l.seen) >= refusalLimiterMaxKeys {
			for k, old := range l.seen {
				if now.Sub(old.last) >= l.interval {
					delete(l.seen, k)
				}
			}
		}
		e = &refusalEntry{}
		l.seen[key] = e
	}
	suppressed := e.suppressed
	e.last, e.suppressed = now, 0
	return true, suppressed
}

// maxVersion returns the highest TLS version in versions, ignoring GREASE
// values (RFC 8701).
func maxVersion(versions []uint16) uint16 {
	var max uint16
	for _, v := range versions {
		if v&0x0f0f == 0x0a0a {
			continue
		}
		if v > max {
			max = v
		}
	}
	return max
}

func remoteHost(c net.Conn) string {
	if c == nil {
		return ""
	}
	addr := c.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
