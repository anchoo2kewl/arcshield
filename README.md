# arcshield

Go HTTP security middleware — rate limiting, bot detection, and IP filtering. Zero external dependencies.

## Install

```bash
go get github.com/anchoo2kewl/arcshield
```

## Quick Start

```go
package main

import (
    "net/http"
    "time"

    "github.com/anchoo2kewl/arcshield"
)

func main() {
    shield := arcshield.New(arcshield.Config{
        RateLimit: &arcshield.RateLimitConfig{
            Algorithm: arcshield.TokenBucket,
            Rate:      60,
            Burst:     10,
            Window:    time.Minute,
        },
        BotDetection: &arcshield.BotConfig{
            Mode:             "allow",
            DeniedCategories: []arcshield.BotCategory{
                arcshield.CategoryAICrawler,
                arcshield.CategorySecurityScanner,
            },
        },
        IPFilter: &arcshield.IPFilterConfig{
            DeniedIPs: []string{"1.2.3.4", "10.0.0.0/8"},
        },
    })
    defer shield.Close()

    mux := http.NewServeMux()
    mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte("Hello"))
    })

    http.ListenAndServe(":8080", shield.Protect()(mux))
}
```

## Features

### Rate Limiting

Three algorithms: token bucket, fixed window, sliding window.

```go
// Token bucket (default) — smooth rate limiting with burst support
&arcshield.RateLimitConfig{
    Algorithm: arcshield.TokenBucket,
    Rate:      100,       // 100 requests per window
    Burst:     20,        // allow bursts up to 20
    Window:    time.Minute,
}

// Fixed window — simple counter per time window
&arcshield.RateLimitConfig{
    Algorithm: arcshield.FixedWindow,
    Rate:      100,
    Window:    time.Minute,
}

// Sliding window — weighted average of current and previous window
&arcshield.RateLimitConfig{
    Algorithm: arcshield.SlidingWindow,
    Rate:      100,
    Window:    time.Minute,
}
```

Custom key function:

```go
&arcshield.RateLimitConfig{
    Rate: 100,
    KeyFunc: func(r *http.Request) string {
        return r.Header.Get("X-API-Key") // rate limit per API key
    },
}
```

Response headers: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`.

### Bot Detection

Built-in database of 90+ known bots across 11 categories.

**Allow mode** (default) — allow all bots, deny specific categories:

```go
&arcshield.BotConfig{
    Mode:             "allow",
    DeniedCategories: []arcshield.BotCategory{
        arcshield.CategoryAICrawler,
        arcshield.CategorySEO,
    },
}
```

**Deny mode** — deny all bots, allow specific categories:

```go
&arcshield.BotConfig{
    Mode:              "deny",
    AllowedCategories: []arcshield.BotCategory{
        arcshield.CategorySearchEngine,
        arcshield.CategoryMonitoring,
    },
}
```

Categories: `SEARCH_ENGINE`, `SOCIAL_MEDIA`, `MONITORING`, `AI_CRAWLER`, `FEED_READER`, `SECURITY_SCANNER`, `SEO`, `ADVERTISING`, `ARCHIVE`, `TOOL`, `UNKNOWN`.

Custom rules (evaluated before built-in database):

```go
&arcshield.BotConfig{
    Mode: "allow",
    CustomRules: []arcshield.BotRule{
        {Name: "BadBot", Pattern: "badbot", Action: arcshield.BotDeny},
        {Name: "GoodBot", Pattern: "goodbot", Action: arcshield.BotAllow},
    },
}
```

### IP Filtering

Allow/deny lists with CIDR support (IPv4 and IPv6).

```go
&arcshield.IPFilterConfig{
    DeniedIPs:    []string{"1.2.3.4", "10.0.0.0/8"},
    AllowedIPs:   []string{"192.168.0.0/16"},
    AllowPrivate: true,  // allow 10.x, 172.16.x, 192.168.x, 127.x, ::1
}
```

Deny list is checked before allow list.

### Custom Deny Handler

```go
arcshield.New(arcshield.Config{
    OnDenied: func(w http.ResponseWriter, r *http.Request, d arcshield.Decision) {
        http.Error(w, d.Reason, d.StatusCode)
    },
})
```

### Trusted Proxies

```go
arcshield.New(arcshield.Config{
    TrustedProxies: []string{"10.0.0.0/8", "172.16.0.0/12"},
})
```

When behind trusted proxies, `X-Forwarded-For` and `X-Real-IP` headers are respected.

## Middleware Chain

Requests are evaluated in this order:

```
Request → IP Filter → Bot Detection → Rate Limit → Your Handler
```

If any check fails, the request is rejected immediately with the appropriate status code (403 or 429).

## License

MIT
