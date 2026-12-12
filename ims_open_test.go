package ims

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOpenIMSClosesTransportOnSessionError(t *testing.T) {
	client := newClient(Config{Logger: testLogger()})
	transport := newGatedCancelTransport(5062, 5060)
	transport.closeErr = errors.New("closing SIP transport")
	setup := &connectSetup{access: smsStartupProbeAccess{transport}}
	setup.imsCfg.SIPTimers.T1 = -time.Second

	err := client.openIMS(t.Context(), setup)
	if !errors.Is(err, transport.closeErr) || !strings.Contains(err.Error(), "T1") {
		t.Fatalf("openIMS() = %v, want timer and transport close errors", err)
	}
	if err := setup.closeIMS(); err != nil {
		t.Fatalf("closeIMS() = %v", err)
	}
	if transport.closeCalls != 1 {
		t.Errorf("transport Close() calls = %d, want 1", transport.closeCalls)
	}
}
