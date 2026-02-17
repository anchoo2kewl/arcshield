package arcshield

import (
	"testing"
)

func TestIPFilter_DenyList(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{
		DeniedIPs: []string{"1.2.3.4", "10.0.0.0/8"},
	})

	d := f.check("1.2.3.4")
	if d.Allowed {
		t.Fatal("1.2.3.4 should be denied")
	}

	d = f.check("10.5.6.7")
	if d.Allowed {
		t.Fatal("10.5.6.7 should be denied (in 10.0.0.0/8)")
	}

	d = f.check("8.8.8.8")
	if !d.Allowed {
		t.Fatal("8.8.8.8 should be allowed")
	}
}

func TestIPFilter_AllowList(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{
		AllowedIPs: []string{"192.168.1.0/24"},
	})

	d := f.check("192.168.1.100")
	if !d.Allowed {
		t.Fatal("192.168.1.100 should be allowed")
	}

	d = f.check("8.8.8.8")
	if d.Allowed {
		t.Fatal("8.8.8.8 should be denied (not in allow list)")
	}
}

func TestIPFilter_DenyBeforeAllow(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{
		AllowedIPs: []string{"10.0.0.0/8"},
		DeniedIPs:  []string{"10.0.0.1"},
	})

	d := f.check("10.0.0.1")
	if d.Allowed {
		t.Fatal("10.0.0.1 should be denied (deny list checked first)")
	}

	d = f.check("10.0.0.2")
	if !d.Allowed {
		t.Fatal("10.0.0.2 should be allowed")
	}
}

func TestIPFilter_IPv6(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{
		DeniedIPs: []string{"2001:db8::/32"},
	})

	d := f.check("2001:db8::1")
	if d.Allowed {
		t.Fatal("2001:db8::1 should be denied")
	}

	d = f.check("2001:db9::1")
	if !d.Allowed {
		t.Fatal("2001:db9::1 should be allowed")
	}
}

func TestIPFilter_InvalidIP(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{})

	d := f.check("not-an-ip")
	if d.Allowed {
		t.Fatal("invalid IP should be denied")
	}
}

func TestIPFilter_AllowPrivate(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{
		AllowedIPs:   []string{"8.8.8.8"},
		AllowPrivate: true,
	})

	d := f.check("192.168.1.1")
	if !d.Allowed {
		t.Fatal("private IP should be allowed with AllowPrivate=true")
	}

	d = f.check("1.2.3.4")
	if d.Allowed {
		t.Fatal("non-private, non-allowlisted IP should be denied")
	}

	d = f.check("8.8.8.8")
	if !d.Allowed {
		t.Fatal("allowlisted IP should be allowed")
	}
}

func TestIPFilter_LoopbackAllowPrivate(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{
		AllowedIPs:   []string{"8.8.8.8"},
		AllowPrivate: true,
	})

	d := f.check("127.0.0.1")
	if !d.Allowed {
		t.Fatal("loopback should be allowed with AllowPrivate=true")
	}

	d = f.check("::1")
	if !d.Allowed {
		t.Fatal("IPv6 loopback should be allowed with AllowPrivate=true")
	}
}

func TestIPFilter_NoDenyNoAllow(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{})

	d := f.check("1.2.3.4")
	if !d.Allowed {
		t.Fatal("any IP should be allowed when no rules configured")
	}
}

func TestIPFilter_SingleIP(t *testing.T) {
	f := newIPFilter(&IPFilterConfig{
		AllowedIPs: []string{"1.2.3.4"},
	})

	d := f.check("1.2.3.4")
	if !d.Allowed {
		t.Fatal("exact IP match should be allowed")
	}

	d = f.check("1.2.3.5")
	if d.Allowed {
		t.Fatal("non-matching IP should be denied")
	}
}
