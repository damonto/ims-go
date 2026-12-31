package ims

import (
	"errors"
	"net"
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
	if !errors.Is(err, transport.closeErr) || err.Error() != "normalizing transaction timers: T1 must be >= 0\nclosing SIP transport" {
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
		cfg := Config{Terminal: TerminalInfo{ID: testIMEI}, Access: VoWiFi(VoWiFiConfig{}), IMS: ServiceConfig{RegistrationRetryState: new(RegistrationRetryState)}}
		client := newReadyClient(t, cfg)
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
					resp.Headers.Add("Retry-After", "180")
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
		client = newReadyClient(t, cfg)
		if _, err := open(b, ""); err != nil {
			t.Fatalf("registering on B: %v", err)
		}
		time.Sleep(20 * time.Second)
		if writes, err := open(a, ""); writes != 0 || ConnectRetryAfter(err) != 160*time.Second {
			t.Fatalf("rediscovered A: writes=%d err=%v", writes, err)
		}
		// Both production access types must filter before opening a socket.
		accessCfg := accessIMSConfig{pcscfRetry: client.pcscfRetry}
		blocked := []net.IP{a.To4()}
		for _, access := range []accessSession{
			&voWiFiAccess{info: swutunnel.Info{PCSCFIPs: blocked}},
			&voLTEAccess{info: lte.PDNInfo{LocalIPv4: net.IPv4(192, 0, 2, 1), PCSCFIPs: blocked}},
		} {
			if _, err := access.OpenIMS(t.Context(), accessCfg); ConnectRetryAfter(err) != 160*time.Second {
				t.Fatalf("%T: %v", access, err)
			}
		}
		time.Sleep(160 * time.Second)
		if writes, err := open(a, "SUBSCRIBE"); writes != 3 || err == nil {
			t.Fatalf("A after expiry: writes=%d err=%v, want REGISTER success then SUBSCRIBE failure", writes, err)
		}
		client = newReadyClient(t, cfg)
		if writes, err := open(b, ""); writes != 2 || ConnectRetryAfter(err) != 180*time.Second {
			t.Fatalf("B during subscription Retry-After: writes=%d err=%v, want REGISTER only", writes, err)
		}
		if writes, err := open(a, ""); writes != 0 || ConnectRetryAfter(err) != 180*time.Second {
			t.Fatalf("rediscovered A after failed SUBSCRIBE: writes=%d err=%v", writes, err)
		}
		time.Sleep(180 * time.Second)
		if writes, err := open(b, ""); writes != 3 || err != nil {
			t.Fatalf("B after subscription Retry-After: writes=%d err=%v", writes, err)
		}
	})
}

func TestPCSCFRetryDeadlines(t *testing.T) {
	now := time.Now()
	a, b, c := net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.20"), net.ParseIP("192.0.2.30")
	var state RegistrationRetryState
	state.deferAddress(a, now.Add(time.Minute))
	state.deferAddress(a, now.Add(time.Second))
	state.deferAddress(b, now.Add(2*time.Minute))
	if got, err := state.available([]net.IP{a, c, b}, now); err != nil || len(got) != 1 || !got[0].Equal(c) {
		t.Fatalf("available = %v, %v; want C", got, err)
	}
	_, err := state.available([]net.IP{b, a}, now)
	unavailable, ok := errors.AsType[*pcscfRetryError](err)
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

type retryProbeAccess struct {
	smsStartupProbeAccess
	second *gatedCancelTransport
}

func (a *retryProbeAccess) PCSCFCandidateCount() int { return 2 }
func (a *retryProbeAccess) SelectNextPCSCF() error {
	a.transport = a.second
	return nil
}

func TestRetryAfterAcrossPCSCFs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newReadyClient(t, Config{Terminal: TerminalInfo{ID: testIMEI}, Access: VoWiFi(VoWiFiConfig{})})
		closeClientAfterTest(t, c)
		if tf := c.cfg.IMS.SIPTimers.TF; tf != 128*time.Second {
			t.Fatalf("TF = %v", tf)
		}
		makePeer := func(ip, seconds string) *gatedCancelTransport {
			tr := newGatedCancelTransport(5062, 5060)
			tr.remote = &net.TCPAddr{IP: net.ParseIP(ip), Port: 5060}
			tr.onWrite = func(data []byte) {
				req, err := imssip.ParseMessage(data)
				if err != nil {
					t.Fatal(err)
				}
				resp := newIMSResponse(req, 503, "Service Unavailable")
				if seconds != "" {
					resp.Headers.Add("Retry-After", seconds)
				}
				tr.queueRead(resp)
			}
			return tr
		}
		first := makePeer("192.0.2.10", "3600")
		second := makePeer("192.0.2.20", "10")
		access := &retryProbeAccess{smsStartupProbeAccess{first}, second}
		setup := &connectSetup{access: access, imsCfg: c.cfg.IMS}
		err := c.openIMSWithPCSCFFailover(t.Context(), setup)
		if first.writeCount() != 1 || second.writeCount() != 1 || ConnectRetryAfter(err) != 10*time.Second || !pcscfFailoverRequired(err, c.cfg.IMS.SIPTimers.TF) {
			t.Fatalf("attempts %d/%d, retry %v, err=%v", first.writeCount(), second.writeCount(), ConnectRetryAfter(err), err)
		}
		time.Sleep(4 * time.Second)
		global := &retryDeadline{operation: "SUBSCRIBE", until: time.Now().Add(time.Minute)}
		if ConnectRetryAfter(err) != 6*time.Second || ConnectRetryAfter(errors.Join(err, global)) != time.Minute {
			t.Fatalf("wrong remaining or global delay: %v", err)
		}
		time.Sleep(6 * time.Second)
		peers, err := c.pcscfRetry.available([]net.IP{pcscfIPFromAddr(first.remote), pcscfIPFromAddr(second.remote)}, time.Now())
		if err != nil || len(peers) != 1 || !peers[0].Equal(pcscfIPFromAddr(second.remote)) {
			t.Fatalf("rediscovery returned %v, %v", peers, err)
		}
		short := makePeer("192.0.2.20", "128")
		unused := makePeer("192.0.2.30", "300")
		setup.access = &retryProbeAccess{smsStartupProbeAccess{short}, unused}
		if err := c.openIMSWithPCSCFFailover(t.Context(), setup); ConnectRetryAfter(err) != 128*time.Second || unused.writeCount() != 0 {
			t.Fatalf("short delay must keep current peer: %v", err)
		}

		// Rediscover the second peer before its 128-second deadline.
		// A longer rejection from a new peer must not extend that wait.
		fresh := makePeer("192.0.2.30", "3600")
		blocked := makePeer("192.0.2.20", "600")
		setup.access = &retryProbeAccess{smsStartupProbeAccess{fresh}, blocked}
		err = c.openIMSWithPCSCFFailover(t.Context(), setup)
		if got := ConnectRetryAfter(err); got != 128*time.Second || fresh.writeCount() != 1 || blocked.writeCount() != 0 {
			t.Fatalf("rediscovery attempts %d/%d, delay %v, err=%v", fresh.writeCount(), blocked.writeCount(), got, err)
		}

		// A peer that imposed no delay can be retried on the normal schedule,
		// even while another peer remains unavailable for an hour.
		slow := makePeer("192.0.2.40", "3600")
		ready := makePeer("192.0.2.50", "")
		setup.access = &retryProbeAccess{smsStartupProbeAccess{slow}, ready}
		err = c.openIMSWithPCSCFFailover(t.Context(), setup)
		if err == nil || slow.writeCount() != 1 || ready.writeCount() != 1 || ConnectRetryAfter(err) != 0 {
			t.Fatalf("mixed proxy deadlines: writes=%d/%d, retry=%v, err=%v", slow.writeCount(), ready.writeCount(), ConnectRetryAfter(err), err)
		}
		peers, err = c.pcscfRetry.available([]net.IP{pcscfIPFromAddr(slow.remote), pcscfIPFromAddr(ready.remote)}, time.Now())
		if err != nil || len(peers) != 1 || !peers[0].Equal(pcscfIPFromAddr(ready.remote)) {
			t.Fatalf("rediscovery after mixed failure returned %v, %v", peers, err)
		}
	})
}
