// Package arcshield provides security middleware for Go HTTP servers.
// It includes rate limiting, bot detection, and IP filtering.
package arcshield

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

// Decision represents the result of evaluating a request against shield rules.
type Decision struct {
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason,omitempty"`
	Rule       string `json:"rule,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
}

// Config configures the Shield middleware.
type Config struct {
	RateLimit    *RateLimitConfig
	BotDetection *BotConfig
	IPFilter     *IPFilterConfig

	// OnDenied is called when a request is denied. If nil, a default JSON response is sent.
	OnDenied func(w http.ResponseWriter, r *http.Request, d Decision)

	// TrustedProxies is a list of trusted proxy IPs/CIDRs for extracting client IP.
	TrustedProxies []string
}

// Shield is the main security middleware.
type Shield struct {
	config      Config
	rateLimiter *rateLimiter
	botDetector *botDetector
	ipFilter    *ipFilter
	trustedNets []*net.IPNet
}

// New creates a new Shield with the given configuration.
func New(cfg Config) *Shield {
	s := &Shield{config: cfg}

	// Parse trusted proxies
	for _, p := range cfg.TrustedProxies {
		if _, cidr, err := net.ParseCIDR(p); err == nil {
			s.trustedNets = append(s.trustedNets, cidr)
		} else if ip := net.ParseIP(p); ip != nil {
			mask := net.CIDRMask(128, 128)
			if ip.To4() != nil {
				mask = net.CIDRMask(32, 32)
			}
			s.trustedNets = append(s.trustedNets, &net.IPNet{IP: ip, Mask: mask})
		}
	}

	if cfg.RateLimit != nil {
		s.rateLimiter = newRateLimiter(cfg.RateLimit)
	}
	if cfg.BotDetection != nil {
		s.botDetector = newBotDetector(cfg.BotDetection)
	}
	if cfg.IPFilter != nil {
		s.ipFilter = newIPFilter(cfg.IPFilter)
	}

	return s
}

// Protect returns an http.Handler middleware that applies all configured rules.
// Chain order: IP Filter → Bot Detection → Rate Limit → next handler.
func (s *Shield) Protect() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientIP := s.ClientIP(r)

			// IP filtering
			if s.ipFilter != nil {
				if d := s.ipFilter.check(clientIP); !d.Allowed {
					s.deny(w, r, d)
					return
				}
			}

			// Bot detection
			if s.botDetector != nil {
				ua := r.Header.Get("User-Agent")
				if d := s.botDetector.check(ua); !d.Allowed {
					s.deny(w, r, d)
					return
				}
			}

			// Rate limiting
			if s.rateLimiter != nil {
				key := clientIP
				if s.config.RateLimit.KeyFunc != nil {
					key = s.config.RateLimit.KeyFunc(r)
				}
				if d := s.rateLimiter.check(key, w); !d.Allowed {
					s.deny(w, r, d)
					return
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// Close stops background goroutines (e.g., rate limiter cleanup).
func (s *Shield) Close() {
	if s.rateLimiter != nil {
		s.rateLimiter.close()
	}
}

// ClientIP extracts the real client IP from the request,
// respecting X-Forwarded-For and X-Real-IP headers when behind trusted proxies.
func (s *Shield) ClientIP(r *http.Request) string {
	remoteIP := extractIP(r.RemoteAddr)

	if s.isTrusted(remoteIP) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				ip := strings.TrimSpace(parts[i])
				if !s.isTrusted(ip) {
					return ip
				}
			}
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			return strings.TrimSpace(xri)
		}
	}

	return remoteIP
}

func (s *Shield) isTrusted(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range s.trustedNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

func (s *Shield) deny(w http.ResponseWriter, r *http.Request, d Decision) {
	if s.config.OnDenied != nil {
		s.config.OnDenied(w, r, d)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(d.StatusCode)
	json.NewEncoder(w).Encode(d)
}

func extractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
