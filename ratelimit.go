package arcshield

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Algorithm is a rate limiting algorithm.
type Algorithm string

const (
	TokenBucket   Algorithm = "token_bucket"
	FixedWindow   Algorithm = "fixed_window"
	SlidingWindow Algorithm = "sliding_window"
)

// RateLimitConfig configures the rate limiter.
type RateLimitConfig struct {
	// Algorithm to use. Default: TokenBucket.
	Algorithm Algorithm

	// Rate is the number of requests allowed per Window.
	Rate int

	// Burst is the max burst size (token bucket only). Defaults to Rate.
	Burst int

	// Window is the time window for fixed/sliding window algorithms. Default: 1 minute.
	Window time.Duration

	// KeyFunc extracts a rate limit key from a request. Default: client IP.
	KeyFunc func(r *http.Request) string

	// CleanupInterval is how often stale entries are removed. Default: 5 minutes.
	CleanupInterval time.Duration
}

type tokenBucket struct {
	tokens     float64
	maxTokens  float64
	refillRate float64 // tokens per second
	lastRefill time.Time
}

type windowCounter struct {
	count     int
	expiresAt time.Time
}

type slidingEntry struct {
	prevCount int
	currCount int
	prevStart time.Time
	currStart time.Time
	window    time.Duration
}

type rateLimiter struct {
	cfg     *RateLimitConfig
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	windows map[string]*windowCounter
	sliding map[string]*slidingEntry
	done    chan struct{}
}

func newRateLimiter(cfg *RateLimitConfig) *rateLimiter {
	if cfg.Algorithm == "" {
		cfg.Algorithm = TokenBucket
	}
	if cfg.Rate <= 0 {
		cfg.Rate = 60
	}
	if cfg.Burst <= 0 {
		cfg.Burst = cfg.Rate
	}
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.CleanupInterval <= 0 {
		cfg.CleanupInterval = 5 * time.Minute
	}

	rl := &rateLimiter{
		cfg:     cfg,
		buckets: make(map[string]*tokenBucket),
		windows: make(map[string]*windowCounter),
		sliding: make(map[string]*slidingEntry),
		done:    make(chan struct{}),
	}

	go rl.cleanupLoop()
	return rl
}

func (rl *rateLimiter) check(key string, w http.ResponseWriter) Decision {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	switch rl.cfg.Algorithm {
	case FixedWindow:
		return rl.checkFixedWindow(key, w)
	case SlidingWindow:
		return rl.checkSlidingWindow(key, w)
	default:
		return rl.checkTokenBucket(key, w)
	}
}

func (rl *rateLimiter) checkTokenBucket(key string, w http.ResponseWriter) Decision {
	now := time.Now()
	b, ok := rl.buckets[key]
	if !ok {
		b = &tokenBucket{
			tokens:     float64(rl.cfg.Burst),
			maxTokens:  float64(rl.cfg.Burst),
			refillRate: float64(rl.cfg.Rate) / rl.cfg.Window.Seconds(),
			lastRefill: now,
		}
		rl.buckets[key] = b
	}

	// Refill tokens
	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens = math.Min(b.maxTokens, b.tokens+elapsed*b.refillRate)
	b.lastRefill = now

	remaining := int(b.tokens)
	resetTime := now.Add(time.Duration(float64(time.Second) * (b.maxTokens - b.tokens) / b.refillRate))

	setRateLimitHeaders(w, rl.cfg.Burst, remaining, resetTime)

	if b.tokens < 1 {
		return Decision{
			Allowed:    false,
			Reason:     "rate limit exceeded",
			Rule:       "rate_limit",
			StatusCode: http.StatusTooManyRequests,
		}
	}

	b.tokens--
	setRateLimitHeaders(w, rl.cfg.Burst, int(b.tokens), resetTime)
	return Decision{Allowed: true}
}

func (rl *rateLimiter) checkFixedWindow(key string, w http.ResponseWriter) Decision {
	now := time.Now()
	wc, ok := rl.windows[key]
	if !ok || now.After(wc.expiresAt) {
		wc = &windowCounter{
			count:     0,
			expiresAt: now.Add(rl.cfg.Window),
		}
		rl.windows[key] = wc
	}

	remaining := rl.cfg.Rate - wc.count
	setRateLimitHeaders(w, rl.cfg.Rate, remaining, wc.expiresAt)

	if wc.count >= rl.cfg.Rate {
		return Decision{
			Allowed:    false,
			Reason:     "rate limit exceeded",
			Rule:       "rate_limit",
			StatusCode: http.StatusTooManyRequests,
		}
	}

	wc.count++
	setRateLimitHeaders(w, rl.cfg.Rate, rl.cfg.Rate-wc.count, wc.expiresAt)
	return Decision{Allowed: true}
}

func (rl *rateLimiter) checkSlidingWindow(key string, w http.ResponseWriter) Decision {
	now := time.Now()
	se, ok := rl.sliding[key]
	if !ok {
		se = &slidingEntry{
			currStart: now.Truncate(rl.cfg.Window),
			window:    rl.cfg.Window,
		}
		rl.sliding[key] = se
	}

	// Rotate windows if needed
	currWindowStart := now.Truncate(rl.cfg.Window)
	if currWindowStart.After(se.currStart) {
		if currWindowStart.Sub(se.currStart) >= 2*rl.cfg.Window {
			se.prevCount = 0
		} else {
			se.prevCount = se.currCount
		}
		se.prevStart = se.currStart
		se.currStart = currWindowStart
		se.currCount = 0
	}

	// Calculate weighted count
	elapsed := now.Sub(se.currStart)
	weight := 1.0 - (elapsed.Seconds() / rl.cfg.Window.Seconds())
	if weight < 0 {
		weight = 0
	}
	effectiveCount := float64(se.prevCount)*weight + float64(se.currCount)

	remaining := int(float64(rl.cfg.Rate) - effectiveCount)
	if remaining < 0 {
		remaining = 0
	}
	resetTime := se.currStart.Add(rl.cfg.Window)
	setRateLimitHeaders(w, rl.cfg.Rate, remaining, resetTime)

	if effectiveCount >= float64(rl.cfg.Rate) {
		return Decision{
			Allowed:    false,
			Reason:     "rate limit exceeded",
			Rule:       "rate_limit",
			StatusCode: http.StatusTooManyRequests,
		}
	}

	se.currCount++
	effectiveCount++
	remaining = int(float64(rl.cfg.Rate) - effectiveCount)
	if remaining < 0 {
		remaining = 0
	}
	setRateLimitHeaders(w, rl.cfg.Rate, remaining, resetTime)
	return Decision{Allowed: true}
}

func (rl *rateLimiter) cleanupLoop() {
	ticker := time.NewTicker(rl.cfg.CleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			rl.cleanup()
		case <-rl.done:
			return
		}
	}
}

func (rl *rateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	staleThreshold := rl.cfg.Window * 2

	for k, b := range rl.buckets {
		if now.Sub(b.lastRefill) > staleThreshold {
			delete(rl.buckets, k)
		}
	}
	for k, wc := range rl.windows {
		if now.After(wc.expiresAt) {
			delete(rl.windows, k)
		}
	}
	for k, se := range rl.sliding {
		if now.Sub(se.currStart) > staleThreshold {
			delete(rl.sliding, k)
		}
	}
}

func (rl *rateLimiter) close() {
	close(rl.done)
}

func setRateLimitHeaders(w http.ResponseWriter, limit, remaining int, reset time.Time) {
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
	w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
}
