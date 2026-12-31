package ims

import (
	"testing"
	"time"

	swutunnel "github.com/damonto/ims-go/swu/tunnel"
)

func TestSWUAPNPolicyKeys(t *testing.T) {
	tests := []struct {
		name string
		cfg  swutunnel.Config
		want string
	}{
		{name: "implicit ims apn", want: swutunnel.DefaultAPN},
		{name: "explicit apn", cfg: swutunnel.Config{APN: " Internet "}, want: "internet"},
		{name: "network default apn", cfg: swutunnel.Config{RequestDefaultAPN: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Access: VoWiFi(VoWiFiConfig{Tunnel: tt.cfg})}
			if got := swuBackoffAPNFor(cfg); got != tt.want {
				t.Errorf("swuBackoffAPNFor() = %q, want %q", got, tt.want)
			}
			if got := swuPDNTypeRestrictionAPNFor(tt.cfg); got != tt.want {
				t.Errorf("swuPDNTypeRestrictionAPNFor() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIKEInitBudget(t *testing.T) {
	for _, tc := range []struct {
		addresses   int
		limit, want time.Duration
	}{
		{2, 0, 10 * time.Second}, {1, 0, 15 * time.Second}, {2, time.Second, time.Second}, {2, time.Minute, 10 * time.Second},
	} {
		if got := ikeInitBudget(30*time.Second, tc.addresses, tc.limit); got != tc.want {
			t.Errorf("budget %+v = %v", tc, got)
		}
	}
}
