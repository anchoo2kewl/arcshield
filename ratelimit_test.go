package arcshield

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestTokenBucket_Basic(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm: TokenBucket,
		Rate:      5,
		Burst:     5,
		Window:    time.Second,
	})
	defer rl.close()

	// Should allow 5 requests (burst)
	for i := 0; i < 5; i++ {
		w := httptest.NewRecorder()
		d := rl.check("test-ip", w)
		if !d.Allowed {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}

	// 6th request should be denied
	w := httptest.NewRecorder()
	d := rl.check("test-ip", w)
	if d.Allowed {
		t.Fatal("6th request should be denied")
	}
	if d.StatusCode != 429 {
		t.Errorf("expected 429, got %d", d.StatusCode)
	}
}

func TestTokenBucket_Refill(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm: TokenBucket,
		Rate:      10,
		Burst:     2,
		Window:    time.Second,
	})
	defer rl.close()

	// Use both tokens
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		rl.check("refill-ip", w)
	}

	// Should be denied now
	w := httptest.NewRecorder()
	d := rl.check("refill-ip", w)
	if d.Allowed {
		t.Fatal("should be denied after burst exhausted")
	}

	// Wait for refill (10 per second = 1 token per 100ms)
	time.Sleep(150 * time.Millisecond)

	w = httptest.NewRecorder()
	d = rl.check("refill-ip", w)
	if !d.Allowed {
		t.Fatal("should be allowed after refill")
	}
}

func TestTokenBucket_DifferentKeys(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm: TokenBucket,
		Rate:      2,
		Burst:     2,
		Window:    time.Second,
	})
	defer rl.close()

	// Exhaust key1
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		rl.check("key1", w)
	}
	w := httptest.NewRecorder()
	d := rl.check("key1", w)
	if d.Allowed {
		t.Fatal("key1 should be denied")
	}

	// key2 should still work
	w = httptest.NewRecorder()
	d = rl.check("key2", w)
	if !d.Allowed {
		t.Fatal("key2 should be allowed")
	}
}

func TestFixedWindow_Basic(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm: FixedWindow,
		Rate:      3,
		Window:    time.Second,
	})
	defer rl.close()

	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		d := rl.check("fw-ip", w)
		if !d.Allowed {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}

	w := httptest.NewRecorder()
	d := rl.check("fw-ip", w)
	if d.Allowed {
		t.Fatal("4th request should be denied")
	}
}

func TestFixedWindow_Reset(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm: FixedWindow,
		Rate:      2,
		Window:    100 * time.Millisecond,
	})
	defer rl.close()

	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		rl.check("fwr-ip", w)
	}

	w := httptest.NewRecorder()
	d := rl.check("fwr-ip", w)
	if d.Allowed {
		t.Fatal("should be denied")
	}

	time.Sleep(120 * time.Millisecond)

	w = httptest.NewRecorder()
	d = rl.check("fwr-ip", w)
	if !d.Allowed {
		t.Fatal("should be allowed after window reset")
	}
}

func TestSlidingWindow_Basic(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm: SlidingWindow,
		Rate:      3,
		Window:    time.Second,
	})
	defer rl.close()

	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		d := rl.check("sw-ip", w)
		if !d.Allowed {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}

	w := httptest.NewRecorder()
	d := rl.check("sw-ip", w)
	if d.Allowed {
		t.Fatal("4th request should be denied")
	}
}

func TestRateLimitHeaders(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm: TokenBucket,
		Rate:      5,
		Burst:     5,
		Window:    time.Second,
	})
	defer rl.close()

	w := httptest.NewRecorder()
	rl.check("header-ip", w)

	if w.Header().Get("X-RateLimit-Limit") != "5" {
		t.Errorf("expected limit 5, got %s", w.Header().Get("X-RateLimit-Limit"))
	}
	if w.Header().Get("X-RateLimit-Remaining") == "" {
		t.Error("expected remaining header")
	}
	if w.Header().Get("X-RateLimit-Reset") == "" {
		t.Error("expected reset header")
	}
}

func TestCleanup(t *testing.T) {
	rl := newRateLimiter(&RateLimitConfig{
		Algorithm:       TokenBucket,
		Rate:            5,
		Burst:           5,
		Window:          50 * time.Millisecond,
		CleanupInterval: 50 * time.Millisecond,
	})
	defer rl.close()

	w := httptest.NewRecorder()
	rl.check("stale-ip", w)

	rl.mu.Lock()
	if len(rl.buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(rl.buckets))
	}
	rl.mu.Unlock()

	// Wait for cleanup
	time.Sleep(200 * time.Millisecond)

	rl.mu.Lock()
	if len(rl.buckets) != 0 {
		t.Errorf("expected 0 buckets after cleanup, got %d", len(rl.buckets))
	}
	rl.mu.Unlock()
}
