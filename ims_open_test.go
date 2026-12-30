package ims

import (
	"errors"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	imssip "github.com/damonto/ims-go/ims/sip"
	"github.com/damonto/ims-go/lte"
	swutunnel "github.com/damonto/ims-go/swu/tunnel"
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

func TestRediscoveredPCSCFRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := newReadyClient(t, Config{Terminal: TerminalInfo{ID: testIMEI}, Access: VoWiFi(VoWiFiConfig{})})
		a, b := net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::20")
		open := func(ip net.IP, rejectMethod string) (int, error) {
			t.Helper()
			transport := newGatedCancelTransport(5062, 5060)
			transport.remote = &net.TCPAddr{IP: ip, Port: 5060}
			setup := &connectSetup{imsCfg: client.cfg.IMS, access: smsStartupProbeAccess{transport}}
			var writes int
			transport.onWrite = func(data []byte) {
				writes++
				req, err := imssip.ParseMessage(data)
				if err != nil {
					t.Fatal(err)
				}
				resp := newIMSResponse(req, 200, "OK")
				switch {
				case req.Method() == rejectMethod:
					resp = newIMSResponse(req, 503, "Service Unavailable")
					resp.Headers.Add("Retry-After", "120")
				case writes == 1:
					resp = newUnauthorizedRegisterResponse(req, testNonce())
				}
				transport.queueRead(resp)
			}
			err := client.openIMSWithPCSCFFailover(t.Context(), setup)
			if closeErr := setup.closeIMS(); closeErr != nil {
				t.Fatal(closeErr)
			}
			return writes, err
		}
		if writes, err := open(a, "REGISTER"); writes != 1 || err == nil {
			t.Fatalf("first A attempt: writes=%d err=%v", writes, err)
		}
		if _, err := open(b, ""); err != nil {
			t.Fatalf("registering on B: %v", err)
		}
		time.Sleep(20 * time.Second)
		if writes, err := open(a, ""); writes != 0 || reconnectRetryAfter(err) != 100*time.Second {
			t.Fatalf("rediscovered A: writes=%d err=%v", writes, err)
		}
		// Both production access types must filter before opening a socket.
		cfg := accessIMSConfig{pcscfRetry: &client.pcscfRetry}
		blocked := []net.IP{a.To4()}
		for _, access := range []accessSession{
			&voWiFiAccess{info: swutunnel.Info{PCSCFIPs: blocked}},
			&voLTEAccess{info: lte.PDNInfo{LocalIPv4: net.IPv4(192, 0, 2, 1), PCSCFIPs: blocked}},
		} {
			if _, err := access.OpenIMS(t.Context(), cfg); reconnectRetryAfter(err) != 100*time.Second {
				t.Fatalf("%T: %v", access, err)
			}
		}
		time.Sleep(100 * time.Second)
		if writes, err := open(a, "SUBSCRIBE"); writes != 3 || err == nil {
			t.Fatalf("A after expiry: writes=%d err=%v, want REGISTER success then SUBSCRIBE failure", writes, err)
		}
		if writes, err := open(b, ""); writes != 2 || reconnectRetryAfter(err) != 120*time.Second {
			t.Fatalf("B during subscription Retry-After: writes=%d err=%v, want REGISTER only", writes, err)
		}
		if writes, err := open(a, ""); writes != 0 || reconnectRetryAfter(err) != 120*time.Second {
			t.Fatalf("rediscovered A after failed SUBSCRIBE: writes=%d err=%v", writes, err)
		}
		time.Sleep(120 * time.Second)
		if writes, err := open(b, ""); writes != 3 || err != nil {
			t.Fatalf("B after subscription Retry-After: writes=%d err=%v", writes, err)
		}
	})
}

func TestPCSCFRetryDeadlines(t *testing.T) {
	now := time.Now()
	a, b, c := net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.20"), net.ParseIP("192.0.2.30")
	var state pcscfRetryState
	state.deferAddress(a, now.Add(time.Minute))
	state.deferAddress(a, now.Add(time.Second))
	state.deferAddress(b, now.Add(2*time.Minute))
	if got, err := state.available([]net.IP{a, c, b}, now); err != nil || len(got) != 1 || !got[0].Equal(c) {
		t.Fatalf("available = %v, %v; want C", got, err)
	}
	_, err := state.available([]net.IP{b, a}, now)
	unavailable, ok := errors.AsType[*retryDeadline](err)
	if !ok || !unavailable.until.Equal(now.Add(time.Minute)) {
		t.Fatalf("all unavailable: %v", err)
	}
	if got, err := state.available([]net.IP{b, a}, now.Add(time.Minute)); err != nil || len(got) != 1 || !got[0].Equal(a) {
		t.Fatalf("available after expiry = %v, %v; want A", got, err)
	}
}

func TestVoLTEReselectsAfterActualPeer(t *testing.T) {
	a, b := net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.20")
	access := &voLTEAccess{info: lte.PDNInfo{LocalIPv4: net.IPv4(192, 0, 2, 1), PCSCFIPs: []net.IP{a, b}}, currentPCSCF: b}
	if err := access.SelectNextPCSCF(); err != nil {
		t.Fatal(err)
	}
	if got := access.info.DefaultPCSCFIP(); !got.Equal(a) {
		t.Fatalf("next peer = %v, want %v", got, a)
	}
}
