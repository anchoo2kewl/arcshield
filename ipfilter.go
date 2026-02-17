package arcshield

import (
	"net"
	"net/http"
)

// IPFilterConfig configures IP-based filtering.
type IPFilterConfig struct {
	// AllowedIPs is a list of IPs/CIDRs that are always allowed.
	// If non-empty, only these IPs are allowed (allowlist mode).
	AllowedIPs []string

	// DeniedIPs is a list of IPs/CIDRs that are always denied.
	// Checked before AllowedIPs.
	DeniedIPs []string

	// AllowPrivate allows requests from private/internal IP ranges (10.x, 172.16.x, 192.168.x, ::1, fc00::).
	AllowPrivate bool
}

type ipFilter struct {
	cfg        *IPFilterConfig
	allowNets  []*net.IPNet
	denyNets   []*net.IPNet
	hasAllowList bool
}

func newIPFilter(cfg *IPFilterConfig) *ipFilter {
	f := &ipFilter{
		cfg:          cfg,
		hasAllowList: len(cfg.AllowedIPs) > 0,
	}

	f.allowNets = parseIPList(cfg.AllowedIPs)
	f.denyNets = parseIPList(cfg.DeniedIPs)

	return f
}

func (f *ipFilter) check(clientIP string) Decision {
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return Decision{
			Allowed:    false,
			Reason:     "invalid IP address",
			Rule:       "ip_filter",
			StatusCode: http.StatusForbidden,
		}
	}

	// Check deny list first
	for _, n := range f.denyNets {
		if n.Contains(ip) {
			return Decision{
				Allowed:    false,
				Reason:     "IP denied",
				Rule:       "ip_filter",
				StatusCode: http.StatusForbidden,
			}
		}
	}

	// If allow list is configured, only those IPs pass
	if f.hasAllowList {
		for _, n := range f.allowNets {
			if n.Contains(ip) {
				return Decision{Allowed: true}
			}
		}

		// Check private IP exception
		if f.cfg.AllowPrivate && isPrivateIP(ip) {
			return Decision{Allowed: true}
		}

		return Decision{
			Allowed:    false,
			Reason:     "IP not in allow list",
			Rule:       "ip_filter",
			StatusCode: http.StatusForbidden,
		}
	}

	return Decision{Allowed: true}
}

func parseIPList(list []string) []*net.IPNet {
	var nets []*net.IPNet
	for _, entry := range list {
		if _, cidr, err := net.ParseCIDR(entry); err == nil {
			nets = append(nets, cidr)
		} else if ip := net.ParseIP(entry); ip != nil {
			mask := net.CIDRMask(128, 128)
			if ip.To4() != nil {
				mask = net.CIDRMask(32, 32)
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: mask})
		}
	}
	return nets
}

func isPrivateIP(ip net.IP) bool {
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"fc00::/7",
		"::1/128",
	}
	for _, r := range privateRanges {
		_, cidr, _ := net.ParseCIDR(r)
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
