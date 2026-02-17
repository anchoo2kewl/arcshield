package arcshield

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestShield_FullChain(t *testing.T) {
	s := New(Config{
		RateLimit: &RateLimitConfig{
			Algorithm: TokenBucket,
			Rate:      100,
			Burst:     100,
			Window:    time.Minute,
		},
		BotDetection: &BotConfig{
			Mode:             "allow",
			DeniedCategories: []BotCategory{CategoryAICrawler},
		},
		IPFilter: &IPFilterConfig{
			DeniedIPs: []string{"6.6.6.6"},
		},
	})
	defer s.Close()

	handler := s.Protect()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))

	// Normal request should pass
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "1.2.3.4:1234"
	req.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Denied IP
	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "6.6.6.6:1234"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("expected 403 for denied IP, got %d", w.Code)
	}

	// AI crawler
	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "1.2.3.4:1234"
	req.Header.Set("User-Agent", "GPTBot/1.0")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("expected 403 for AI crawler, got %d", w.Code)
	}
}

func TestShield_RateLimitOnly(t *testing.T) {
	s := New(Config{
		RateLimit: &RateLimitConfig{
			Algorithm: TokenBucket,
			Rate:      3,
			Burst:     3,
			Window:    time.Second,
		},
	})
	defer s.Close()

	handler := s.Protect()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "1.2.3.4:1234"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("request %d: expected 200, got %d", i+1, w.Code)
		}
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "1.2.3.4:1234"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 429 {
		t.Fatalf("expected 429, got %d", w.Code)
	}

	var d Decision
	json.NewDecoder(w.Body).Decode(&d)
	if d.Rule != "rate_limit" {
		t.Errorf("expected rule 'rate_limit', got %q", d.Rule)
	}
}

func TestShield_OnDeniedCallback(t *testing.T) {
	called := false
	s := New(Config{
		IPFilter: &IPFilterConfig{
			DeniedIPs: []string{"1.2.3.4"},
		},
		OnDenied: func(w http.ResponseWriter, r *http.Request, d Decision) {
			called = true
			w.WriteHeader(http.StatusTeapot)
		},
	})
	defer s.Close()

	handler := s.Protect()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "1.2.3.4:1234"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if !called {
		t.Fatal("OnDenied should have been called")
	}
	if w.Code != http.StatusTeapot {
		t.Fatalf("expected 418, got %d", w.Code)
	}
}

func TestShield_ClientIP_XForwardedFor(t *testing.T) {
	s := New(Config{
		TrustedProxies: []string{"10.0.0.1"},
	})

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.50, 10.0.0.1")

	ip := s.ClientIP(req)
	if ip != "203.0.113.50" {
		t.Errorf("expected 203.0.113.50, got %s", ip)
	}
}

func TestShield_ClientIP_XRealIP(t *testing.T) {
	s := New(Config{
		TrustedProxies: []string{"10.0.0.1"},
	})

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Real-IP", "203.0.113.50")

	ip := s.ClientIP(req)
	if ip != "203.0.113.50" {
		t.Errorf("expected 203.0.113.50, got %s", ip)
	}
}

func TestShield_ClientIP_NoProxy(t *testing.T) {
	s := New(Config{})

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "1.2.3.4:1234"
	req.Header.Set("X-Forwarded-For", "spoofed-ip")

	ip := s.ClientIP(req)
	if ip != "1.2.3.4" {
		t.Errorf("expected 1.2.3.4 (should ignore XFF without trusted proxy), got %s", ip)
	}
}

func TestShield_Close(t *testing.T) {
	s := New(Config{
		RateLimit: &RateLimitConfig{
			Rate:   10,
			Window: time.Second,
		},
	})

	// Should not panic
	s.Close()
}

func TestShield_NoRules(t *testing.T) {
	s := New(Config{})
	defer s.Close()

	handler := s.Protect()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "1.2.3.4:1234"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("expected 200 with no rules, got %d", w.Code)
	}
}
