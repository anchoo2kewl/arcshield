package arcshield

import (
	"testing"
)

func TestBotDetect_KnownBot(t *testing.T) {
	bd := newBotDetector(&BotConfig{
		Mode:             "allow",
		DeniedCategories: []BotCategory{CategoryAICrawler},
	})

	d := bd.check("Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)")
	if d.Allowed {
		t.Fatal("GPTBot should be denied when AI_CRAWLER is in DeniedCategories")
	}
	if d.StatusCode != 403 {
		t.Errorf("expected 403, got %d", d.StatusCode)
	}
}

func TestBotDetect_AllowedBot(t *testing.T) {
	bd := newBotDetector(&BotConfig{
		Mode:             "allow",
		DeniedCategories: []BotCategory{CategoryAICrawler},
	})

	d := bd.check("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	if !d.Allowed {
		t.Fatal("Googlebot should be allowed when only AI_CRAWLER is denied")
	}
}

func TestBotDetect_DenyMode(t *testing.T) {
	bd := newBotDetector(&BotConfig{
		Mode:              "deny",
		AllowedCategories: []BotCategory{CategorySearchEngine, CategoryMonitoring},
	})

	// Search engine should be allowed
	d := bd.check("Mozilla/5.0 (compatible; Googlebot/2.1)")
	if !d.Allowed {
		t.Fatal("Googlebot should be allowed in deny mode with SEARCH_ENGINE allowed")
	}

	// SEO bot should be denied
	d = bd.check("Mozilla/5.0 (compatible; AhrefsBot/7.0)")
	if d.Allowed {
		t.Fatal("AhrefsBot should be denied in deny mode without SEO allowed")
	}

	// Monitoring should be allowed
	d = bd.check("UptimeRobot/2.0")
	if !d.Allowed {
		t.Fatal("UptimeRobot should be allowed in deny mode with MONITORING allowed")
	}
}

func TestBotDetect_RegularUserAgent(t *testing.T) {
	bd := newBotDetector(&BotConfig{
		Mode:             "deny",
		AllowedCategories: []BotCategory{CategorySearchEngine},
	})

	d := bd.check("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	if !d.Allowed {
		t.Fatal("regular browser should be allowed (not a known bot)")
	}
}

func TestBotDetect_EmptyUA(t *testing.T) {
	bd := newBotDetector(&BotConfig{Mode: "deny"})

	d := bd.check("")
	if !d.Allowed {
		t.Fatal("empty UA should be allowed (not detected as bot)")
	}
}

func TestBotDetect_CustomRules(t *testing.T) {
	bd := newBotDetector(&BotConfig{
		Mode: "allow",
		CustomRules: []BotRule{
			{Name: "MyBot", Category: CategoryUnknown, Pattern: "myspecialbot", Action: BotDeny},
			{Name: "FriendlyBot", Category: CategoryUnknown, Pattern: "friendlybot", Action: BotAllow},
		},
	})

	d := bd.check("MySpecialBot/1.0")
	if d.Allowed {
		t.Fatal("custom deny rule should block MySpecialBot")
	}

	d = bd.check("FriendlyBot/2.0")
	if !d.Allowed {
		t.Fatal("custom allow rule should allow FriendlyBot")
	}
}

func TestBotDetect_CaseInsensitive(t *testing.T) {
	bd := newBotDetector(&BotConfig{
		Mode:             "allow",
		DeniedCategories: []BotCategory{CategorySEO},
	})

	d := bd.check("mozilla/5.0 (compatible; AHREFSBOT/7.0)")
	if d.Allowed {
		t.Fatal("bot detection should be case-insensitive")
	}
}

func TestBotDetect_AllCategories(t *testing.T) {
	bd := newBotDetector(&BotConfig{
		Mode: "allow",
		DeniedCategories: []BotCategory{
			CategoryAICrawler,
			CategorySecurityScanner,
		},
	})

	tests := []struct {
		ua      string
		allowed bool
	}{
		{"Googlebot/2.1", true},
		{"facebookexternalhit/1.1", true},
		{"UptimeRobot/2.0", true},
		{"GPTBot/1.0", false},
		{"ClaudeBot/1.0", false},
		{"Nikto/2.0", false},
		{"Feedly/1.0", true},
		{"AhrefsBot/7.0", true},
		{"curl/7.0", true},
	}

	for _, tt := range tests {
		d := bd.check(tt.ua)
		if d.Allowed != tt.allowed {
			t.Errorf("UA %q: expected allowed=%v, got %v (reason: %s)", tt.ua, tt.allowed, d.Allowed, d.Reason)
		}
	}
}
