package traefik_real_ip_plugin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreferHeader(t *testing.T) {
	cfg := CreateConfig()
	cfg.PreferHeader = "Cf-Connecting-Ip"

	var gotRealIP string
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotRealIP = req.Header.Get("X-Real-Ip")
	})

	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cf-Connecting-Ip", "5.173.216.28")
	req.Header.Set("X-Forwarded-For", "5.173.216.28, 2400:cb00::1")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if gotRealIP != "5.173.216.28" {
		t.Errorf("expected 5.173.216.28, got %q", gotRealIP)
	}
}

func TestXFFRightToLeftWithTrustedCIDRs(t *testing.T) {
	cfg := CreateConfig()
	cfg.TrustedCIDRs = []string{"100.64.0.0/16", "2400:cb00::/32"}

	var gotRealIP string
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotRealIP = req.Header.Get("X-Real-Ip")
	})

	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "5.173.216.28, 100.64.0.8")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if gotRealIP != "5.173.216.28" {
		t.Errorf("expected 5.173.216.28, got %q", gotRealIP)
	}
}

func TestXFFWithCloudflareIPv6(t *testing.T) {
	cfg := CreateConfig()
	cfg.TrustedCIDRs = []string{"2400:cb00::/32", "100.64.0.0/16"}

	var gotRealIP string
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotRealIP = req.Header.Get("X-Real-Ip")
	})

	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "2a00:f41:58ce::1, 2400:cb00:1056:1000::1")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if gotRealIP != "2a00:f41:58ce::1" {
		t.Errorf("expected 2a00:f41:58ce::1, got %q", gotRealIP)
	}
}

func TestPreferHeaderTakesPrecedenceOverXFF(t *testing.T) {
	cfg := CreateConfig()
	cfg.PreferHeader = "Cf-Connecting-Ip"
	cfg.TrustedCIDRs = []string{"100.64.0.0/16"}

	var gotRealIP string
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotRealIP = req.Header.Get("X-Real-Ip")
	})

	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cf-Connecting-Ip", "1.2.3.4")
	req.Header.Set("X-Forwarded-For", "5.6.7.8, 100.64.0.8")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if gotRealIP != "1.2.3.4" {
		t.Errorf("expected 1.2.3.4, got %q", gotRealIP)
	}
}

func TestNoPreferHeaderFallsBackToXFF(t *testing.T) {
	cfg := CreateConfig()
	cfg.PreferHeader = "Cf-Connecting-Ip"
	cfg.TrustedCIDRs = []string{"100.64.0.0/16"}

	var gotRealIP string
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotRealIP = req.Header.Get("X-Real-Ip")
	})

	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	// No Cf-Connecting-Ip header — should fall back to XFF.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "9.8.7.6, 100.64.0.1")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if gotRealIP != "9.8.7.6" {
		t.Errorf("expected 9.8.7.6, got %q", gotRealIP)
	}
}

func TestAllTrustedReturnsEmpty(t *testing.T) {
	cfg := CreateConfig()
	cfg.TrustedCIDRs = []string{"10.0.0.0/8", "100.64.0.0/16"}

	var gotRealIP string
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotRealIP = req.Header.Get("X-Real-Ip")
	})

	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "10.0.0.1, 100.64.0.8")
	req.Header.Set("X-Real-Ip", "should-be-preserved")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	// All IPs are trusted, so no real IP found — original X-Real-Ip preserved.
	if gotRealIP != "should-be-preserved" {
		t.Errorf("expected original X-Real-Ip preserved, got %q", gotRealIP)
	}
}

func TestEmptyXFFAndNoPreferHeader(t *testing.T) {
	cfg := CreateConfig()

	var gotRealIP string
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotRealIP = req.Header.Get("X-Real-Ip")
	})

	handler, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Real-Ip", "original-value")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	// No XFF, no prefer header — original preserved.
	if gotRealIP != "original-value" {
		t.Errorf("expected original-value, got %q", gotRealIP)
	}
}

func TestInvalidCIDRReturnsError(t *testing.T) {
	cfg := CreateConfig()
	cfg.TrustedCIDRs = []string{"not-a-cidr"}

	_, err := New(context.Background(), http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}), cfg, "test")
	if err == nil {
		t.Error("expected error for invalid CIDR, got nil")
	}
}
