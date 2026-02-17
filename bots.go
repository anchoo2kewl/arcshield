package arcshield

// DefaultBots is the built-in bot database. Custom rules in BotConfig.CustomRules
// are evaluated before these defaults. You can override this list by providing
// your own rules.
var DefaultBots = []BotRule{
	// Search Engines
	{Name: "Googlebot", Category: CategorySearchEngine, Pattern: "googlebot"},
	{Name: "Google-InspectionTool", Category: CategorySearchEngine, Pattern: "google-inspectiontool"},
	{Name: "Bingbot", Category: CategorySearchEngine, Pattern: "bingbot"},
	{Name: "Yahoo Slurp", Category: CategorySearchEngine, Pattern: "slurp"},
	{Name: "DuckDuckBot", Category: CategorySearchEngine, Pattern: "duckduckbot"},
	{Name: "Baiduspider", Category: CategorySearchEngine, Pattern: "baiduspider"},
	{Name: "YandexBot", Category: CategorySearchEngine, Pattern: "yandexbot"},
	{Name: "Sogou Spider", Category: CategorySearchEngine, Pattern: "sogou"},
	{Name: "Exabot", Category: CategorySearchEngine, Pattern: "exabot"},
	{Name: "Qwantify", Category: CategorySearchEngine, Pattern: "qwantify"},
	{Name: "Naver Yeti", Category: CategorySearchEngine, Pattern: "yeti/"},
	{Name: "Applebot", Category: CategorySearchEngine, Pattern: "applebot"},

	// Social Media
	{Name: "Facebook", Category: CategorySocialMedia, Pattern: "facebookexternalhit"},
	{Name: "Facebook Catalog", Category: CategorySocialMedia, Pattern: "facebookcatalog"},
	{Name: "Twitter", Category: CategorySocialMedia, Pattern: "twitterbot"},
	{Name: "LinkedIn", Category: CategorySocialMedia, Pattern: "linkedinbot"},
	{Name: "Pinterest", Category: CategorySocialMedia, Pattern: "pinterest"},
	{Name: "Slack", Category: CategorySocialMedia, Pattern: "slackbot"},
	{Name: "Discord", Category: CategorySocialMedia, Pattern: "discordbot"},
	{Name: "Telegram", Category: CategorySocialMedia, Pattern: "telegrambot"},
	{Name: "WhatsApp", Category: CategorySocialMedia, Pattern: "whatsapp"},
	{Name: "Mastodon", Category: CategorySocialMedia, Pattern: "mastodon"},

	// Monitoring
	{Name: "UptimeRobot", Category: CategoryMonitoring, Pattern: "uptimerobot"},
	{Name: "Pingdom", Category: CategoryMonitoring, Pattern: "pingdom"},
	{Name: "StatusCake", Category: CategoryMonitoring, Pattern: "statuscake"},
	{Name: "Site24x7", Category: CategoryMonitoring, Pattern: "site24x7"},
	{Name: "Datadog", Category: CategoryMonitoring, Pattern: "datadogsynthetics"},
	{Name: "New Relic", Category: CategoryMonitoring, Pattern: "newrelicpinger"},
	{Name: "Better Uptime", Category: CategoryMonitoring, Pattern: "betteruptime"},
	{Name: "Freshping", Category: CategoryMonitoring, Pattern: "freshping"},
	{Name: "NodePing", Category: CategoryMonitoring, Pattern: "nodeping"},

	// AI Crawlers
	{Name: "GPTBot", Category: CategoryAICrawler, Pattern: "gptbot"},
	{Name: "ChatGPT-User", Category: CategoryAICrawler, Pattern: "chatgpt-user"},
	{Name: "Google-Extended", Category: CategoryAICrawler, Pattern: "google-extended"},
	{Name: "Anthropic", Category: CategoryAICrawler, Pattern: "anthropic-ai"},
	{Name: "ClaudeBot", Category: CategoryAICrawler, Pattern: "claudebot"},
	{Name: "Claude-Web", Category: CategoryAICrawler, Pattern: "claude-web"},
	{Name: "Cohere", Category: CategoryAICrawler, Pattern: "cohere-ai"},
	{Name: "Perplexity", Category: CategoryAICrawler, Pattern: "perplexitybot"},
	{Name: "Bytespider", Category: CategoryAICrawler, Pattern: "bytespider"},
	{Name: "CCBot", Category: CategoryAICrawler, Pattern: "ccbot"},
	{Name: "Meta-ExternalAgent", Category: CategoryAICrawler, Pattern: "meta-externalagent"},

	// Feed Readers
	{Name: "Feedly", Category: CategoryFeedReader, Pattern: "feedly"},
	{Name: "Feedbin", Category: CategoryFeedReader, Pattern: "feedbin"},
	{Name: "Inoreader", Category: CategoryFeedReader, Pattern: "inoreader"},
	{Name: "Miniflux", Category: CategoryFeedReader, Pattern: "miniflux"},
	{Name: "NewsBlur", Category: CategoryFeedReader, Pattern: "newsblur"},
	{Name: "Tiny Tiny RSS", Category: CategoryFeedReader, Pattern: "tiny tiny rss"},

	// SEO
	{Name: "Ahrefs", Category: CategorySEO, Pattern: "ahrefsbot"},
	{Name: "SEMrush", Category: CategorySEO, Pattern: "semrushbot"},
	{Name: "Moz", Category: CategorySEO, Pattern: "dotbot"},
	{Name: "Majestic", Category: CategorySEO, Pattern: "mj12bot"},
	{Name: "Screaming Frog", Category: CategorySEO, Pattern: "screaming frog"},
	{Name: "Sistrix", Category: CategorySEO, Pattern: "sistrix"},
	{Name: "Serpstat", Category: CategorySEO, Pattern: "serpstatbot"},

	// Security Scanners
	{Name: "Nessus", Category: CategorySecurityScanner, Pattern: "nessus"},
	{Name: "Qualys", Category: CategorySecurityScanner, Pattern: "qualys"},
	{Name: "Nikto", Category: CategorySecurityScanner, Pattern: "nikto"},
	{Name: "SQLMap", Category: CategorySecurityScanner, Pattern: "sqlmap"},
	{Name: "ZAP", Category: CategorySecurityScanner, Pattern: "zap/"},
	{Name: "Nuclei", Category: CategorySecurityScanner, Pattern: "nuclei"},
	{Name: "WPScan", Category: CategorySecurityScanner, Pattern: "wpscan"},

	// Advertising
	{Name: "AdsBotGoogle", Category: CategoryAdvertising, Pattern: "adsbot-google"},
	{Name: "MediaPartners", Category: CategoryAdvertising, Pattern: "mediapartners-google"},
	{Name: "AdIdxBot", Category: CategoryAdvertising, Pattern: "adidxbot"},

	// Archive
	{Name: "Internet Archive", Category: CategoryArchive, Pattern: "archive.org_bot"},
	{Name: "Wayback Machine", Category: CategoryArchive, Pattern: "wayback"},
	{Name: "Archive.today", Category: CategoryArchive, Pattern: "archive.today"},

	// Tools
	{Name: "curl", Category: CategoryTool, Pattern: "curl/"},
	{Name: "wget", Category: CategoryTool, Pattern: "wget/"},
	{Name: "HTTPie", Category: CategoryTool, Pattern: "httpie/"},
	{Name: "Python Requests", Category: CategoryTool, Pattern: "python-requests"},
	{Name: "Go-http-client", Category: CategoryTool, Pattern: "go-http-client"},
	{Name: "Node.js", Category: CategoryTool, Pattern: "node-fetch"},
	{Name: "axios", Category: CategoryTool, Pattern: "axios/"},
	{Name: "Postman", Category: CategoryTool, Pattern: "postmanruntime"},
}
