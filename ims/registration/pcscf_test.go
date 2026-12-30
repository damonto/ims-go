package registration

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/damonto/ims-go/ims/sip"
)

func TestPCSCFFailoverRequired(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		retryAfter string
		marker     bool
		want       bool
	}{
		{name: "use proxy marker", status: sipStatusUseProxy, marker: true, want: true},
		{name: "server timeout", status: sipStatusServerTimeout, want: true},
		{name: "service unavailable without retry after", status: sipStatusServiceUnavailable, want: true},
		{name: "service unavailable longer than timer F", status: sipStatusServiceUnavailable, retryAfter: "33", want: true},
		{name: "service unavailable equal to timer F", status: sipStatusServiceUnavailable, retryAfter: "32"},
		{name: "service unavailable shorter than timer F", status: sipStatusServiceUnavailable, retryAfter: "10"},
		{name: "client error without retry after", status: sipStatusForbidden, want: true},
		{name: "server error without retry after", status: sipStatusServerInternalError, want: true},
		{name: "global error without retry after", status: 600, want: true},
		{name: "ordinary server error with retry after", status: sipStatusServerInternalError, retryAfter: "10"},
		{name: "redirection response", status: 302},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := sip.NewResponse(tt.status, "test response")
			if tt.retryAfter != "" {
				resp.Headers.Add("Retry-After", tt.retryAfter)
			}
			err := initialRegistrationRequiredError(resp)
			if tt.marker {
				err = pcscfReselectionRequiredError(resp)
			}
			if got := PCSCFFailoverRequired(err, 32*time.Second); got != tt.want {
				t.Fatalf("PCSCFFailoverRequired() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPCSCFFailoverUsesCurrentResponse(t *testing.T) {
	unavailable := func(after string) error {
		resp := sip.NewResponse(503, "Service Unavailable")
		resp.Headers.Add("Retry-After", after)
		return registerResponseError(resp)
	}
	short, long := unavailable("10"), unavailable("120")
	bare := sip.NewResponseError(sip.NewResponse(503, "Service Unavailable"))
	redirect := registerResponseError(sip.NewResponse(305, "Use Proxy"))
	for _, tt := range []struct {
		name          string
		first, second error
		delay         time.Duration
		failover      bool
	}{
		{"short then long", short, long, 10 * time.Second, false},
		{"long then short", long, short, 120 * time.Second, true},
		{"first omits delay", bare, short, 0, true},
		{"later proxy requests reselection", short, redirect, 10 * time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := fmt.Errorf("registration attempts: %w", errors.Join(tt.first, tt.second))
			if delay, ok := RetryAfterDelay(err); delay != tt.delay || ok != (tt.delay > 0) {
				t.Errorf("RetryAfterDelay() = %v, %v, want %v, %v", delay, ok, tt.delay, tt.delay > 0)
			}
			if got := PCSCFFailoverRequired(err, 32*time.Second); got != tt.failover {
				t.Errorf("PCSCFFailoverRequired() = %v, want %v", got, tt.failover)
			}
		})
	}
}
