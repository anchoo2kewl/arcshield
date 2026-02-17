package arcshield

import (
	"net/http"
	"strings"
)

// BotCategory represents a category of bot.
type BotCategory string

const (
	CategorySearchEngine     BotCategory = "SEARCH_ENGINE"
	CategorySocialMedia      BotCategory = "SOCIAL_MEDIA"
	CategoryMonitoring       BotCategory = "MONITORING"
	CategoryAICrawler        BotCategory = "AI_CRAWLER"
	CategoryFeedReader       BotCategory = "FEED_READER"
	CategorySecurityScanner  BotCategory = "SECURITY_SCANNER"
	CategorySEO              BotCategory = "SEO"
	CategoryAdvertising      BotCategory = "ADVERTISING"
	CategoryArchive          BotCategory = "ARCHIVE"
	CategoryTool             BotCategory = "TOOL"
	CategoryUnknown          BotCategory = "UNKNOWN"
)

// BotAction is what to do when a bot is detected.
type BotAction string

const (
	BotAllow BotAction = "allow"
	BotDeny  BotAction = "deny"
)

// BotRule defines a known bot pattern.
type BotRule struct {
	Name     string      `json:"name"`
	Category BotCategory `json:"category"`
	Pattern  string      `json:"pattern"`
	Action   BotAction   `json:"action"`
}

// BotConfig configures bot detection.
type BotConfig struct {
	// Mode determines the default behavior.
	// "allow" means all bots are allowed unless in DeniedCategories.
	// "deny" means all bots are denied unless in AllowedCategories.
	Mode string

	// AllowedCategories are bot categories to allow (used when Mode is "deny").
	AllowedCategories []BotCategory

	// DeniedCategories are bot categories to deny (used when Mode is "allow").
	DeniedCategories []BotCategory

	// CustomRules are additional bot rules evaluated before the default database.
	CustomRules []BotRule
}

type botDetector struct {
	cfg   *BotConfig
	rules []BotRule
}

func newBotDetector(cfg *BotConfig) *botDetector {
	if cfg.Mode == "" {
		cfg.Mode = "allow"
	}

	rules := make([]BotRule, 0, len(cfg.CustomRules)+len(DefaultBots))
	rules = append(rules, cfg.CustomRules...)
	rules = append(rules, DefaultBots...)

	return &botDetector{cfg: cfg, rules: rules}
}

func (bd *botDetector) check(userAgent string) Decision {
	if userAgent == "" {
		return Decision{Allowed: true}
	}

	uaLower := strings.ToLower(userAgent)

	for _, rule := range bd.rules {
		if !strings.Contains(uaLower, strings.ToLower(rule.Pattern)) {
			continue
		}

		// Custom rule with explicit action
		if rule.Action == BotDeny {
			return Decision{
				Allowed:    false,
				Reason:     "bot denied: " + rule.Name,
				Rule:       "bot_detection",
				StatusCode: http.StatusForbidden,
			}
		}
		if rule.Action == BotAllow {
			return Decision{Allowed: true}
		}

		// Category-based decision
		if bd.cfg.Mode == "deny" {
			if bd.isCategoryAllowed(rule.Category) {
				return Decision{Allowed: true}
			}
			return Decision{
				Allowed:    false,
				Reason:     "bot denied: " + rule.Name,
				Rule:       "bot_detection",
				StatusCode: http.StatusForbidden,
			}
		}

		// Mode is "allow"
		if bd.isCategoryDenied(rule.Category) {
			return Decision{
				Allowed:    false,
				Reason:     "bot denied: " + rule.Name,
				Rule:       "bot_detection",
				StatusCode: http.StatusForbidden,
			}
		}
		return Decision{Allowed: true}
	}

	// No bot detected — allow regular traffic
	return Decision{Allowed: true}
}

func (bd *botDetector) isCategoryAllowed(cat BotCategory) bool {
	for _, c := range bd.cfg.AllowedCategories {
		if c == cat {
			return true
		}
	}
	return false
}

func (bd *botDetector) isCategoryDenied(cat BotCategory) bool {
	for _, c := range bd.cfg.DeniedCategories {
		if c == cat {
			return true
		}
	}
	return false
}
