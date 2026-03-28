// Package traefik_real_ip_plugin extracts the real client IP from proxy headers.
//
// It checks a preferred header first (e.g. Cf-Connecting-Ip for Cloudflare),
// then falls back to parsing X-Forwarded-For right-to-left, skipping IPs that
// belong to trusted proxy CIDRs. The result is written to X-Real-Ip.
package traefik_real_ip_plugin

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Config holds the plugin configuration.
type Config struct {
	// TrustedCIDRs is a list of CIDR ranges whose IPs should be skipped
	// when walking X-Forwarded-For right-to-left.
	TrustedCIDRs []string `json:"trustedCIDRs,omitempty"`

	// PreferHeader is an optional header to read the real IP from directly,
	// bypassing X-Forwarded-For parsing. Typical value: "Cf-Connecting-Ip".
	// If set and the header is present, its value is used as-is.
	PreferHeader string `json:"preferHeader,omitempty"`
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{}
}

// RealIP is the middleware handler.
type RealIP struct {
	next         http.Handler
	name         string
	trustedNets  []*net.IPNet
	preferHeader string
}

// New creates a new RealIP middleware.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	trustedNets := make([]*net.IPNet, 0, len(config.TrustedCIDRs))
	for _, cidr := range config.TrustedCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		trustedNets = append(trustedNets, network)
	}

	return &RealIP{
		next:         next,
		name:         name,
		trustedNets:  trustedNets,
		preferHeader: config.PreferHeader,
	}, nil
}

func (r *RealIP) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	realIP := r.extractRealIP(req)
	if realIP != "" {
		req.Header.Set("X-Real-Ip", realIP)
	}
	r.next.ServeHTTP(rw, req)
}

func (r *RealIP) extractRealIP(req *http.Request) string {
	// 1. Prefer a specific header if configured (e.g. Cf-Connecting-Ip).
	if r.preferHeader != "" {
		if val := req.Header.Get(r.preferHeader); val != "" {
			ip := strings.TrimSpace(val)
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
	}

	// 2. Parse X-Forwarded-For right-to-left, skip trusted CIDRs.
	xff := req.Header.Get("X-Forwarded-For")
	if xff == "" {
		return ""
	}

	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		if !r.isTrusted(parsed) {
			return ip
		}
	}

	return ""
}

func (r *RealIP) isTrusted(ip net.IP) bool {
	for _, n := range r.trustedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
