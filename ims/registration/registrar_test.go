package registration

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/damonto/ims-go/ims/pidf"
	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	usim "github.com/damonto/wwan-go/sim"
)

const testNonce = "AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI="

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func closeRegistrarAfterTest(t *testing.T, registrar *Registrar) {
	t.Helper()
	t.Cleanup(func() {
		if err := registrar.Close(); err != nil {
			t.Errorf("Registrar.Close() error = %v", err)
		}
	})
}

func closeSecureResourcesAfterTest(t *testing.T, registrar *Registrar) {
	t.Helper()
	t.Cleanup(func() {
		if err := registrar.closeSecureResources(); err != nil {
			t.Errorf("closeSecureResources() error = %v", err)
		}
	})
}

type stubTransport struct {
	local  net.Addr
	remote net.Addr

	mu         sync.Mutex
	writes     [][]byte
	readCh     chan []byte
	onWrite    func([]byte)
	writeErr   error
	closeCount int
	closeErr   error
}

type keepAliveDisabledTransport struct{ *stubTransport }

func (t *keepAliveDisabledTransport) SupportsSIPKeepAlive() bool { return false }

type stubCard struct{}

type failAfterFirstAKACard struct {
	stubCard
	mu    sync.Mutex
	calls int
}

type sequenceAKACard struct {
	stubCard
	mu      sync.Mutex
	results []usim.AKAResult
}

type identityStubCard struct {
	stubCard
	homeDomain      string
	privateIdentity string
	publicIdentity  string
}

type twoDigitMNCStubCard struct{}

func (t *stubTransport) LocalAddr() net.Addr { return t.local }

func (t *stubTransport) RemoteAddr() net.Addr { return t.remote }

func (t *stubTransport) WritePacket(ctx context.Context, data []byte) error {
	t.mu.Lock()
	if t.writeErr != nil {
		err := t.writeErr
		t.mu.Unlock()
		return err
	}
	t.writes = append(t.writes, append([]byte(nil), data...))
	onWrite := t.onWrite
	t.mu.Unlock()
	if onWrite != nil {
		onWrite(data)
	}
	return nil
}

func (t *stubTransport) ReadPacket(ctx context.Context) ([]byte, net.Addr, error) {
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case pkt := <-t.readCh:
		return pkt, t.remote, nil
	}
}

func (t *stubTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeCount++
	return t.closeErr
}

func (t *stubTransport) queue(msg sip.Message) {
	t.readCh <- marshalSIPMessageForTest(msg)
}

func marshalSIPMessageForTest(msg sip.Message) []byte {
	data, err := msg.MarshalBinary()
	if err != nil {
		panic(err)
	}
	return data
}

func (stubCard) IMSI() string { return "001010123456789" }

func (stubCard) MCC() string { return "001" }

func (stubCard) MNC() string { return "001" }

func (stubCard) AKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error) {
	return usim.AKAResult{
		RES: []byte("password"),
		CK:  []byte("client-test-ck"),
		IK:  []byte("client-test-ik"),
	}, nil
}

func (c *failAfterFirstAKACard) AKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error) {
	c.mu.Lock()
	c.calls++
	calls := c.calls
	c.mu.Unlock()
	if calls > 1 {
		return usim.AKAResult{}, errors.New("authentication rejected")
	}
	return c.stubCard.AKA(ctx, rand, autn)
}

func (c *sequenceAKACard) AKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.results) == 0 {
		return c.stubCard.AKA(ctx, rand, autn)
	}
	result := c.results[0]
	c.results = c.results[1:]
	return result, nil
}

func (twoDigitMNCStubCard) IMSI() string { return "204020123456789" }

func (twoDigitMNCStubCard) MCC() string { return "204" }

func (twoDigitMNCStubCard) MNC() string { return "02" }

func (twoDigitMNCStubCard) AKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error) {
	return stubCard{}.AKA(ctx, rand, autn)
}

func (c identityStubCard) HomeDomain() string { return c.homeDomain }

func (c identityStubCard) PrivateIdentity() string { return c.privateIdentity }

func (c identityStubCard) PublicIdentity() string { return c.publicIdentity }

type testServiceConfig struct {
	registrar Config
	session   session.Config
	transport session.Transport
	card      Card
}

func newTestService(t *testing.T, cfg Config, transport session.Transport, card Card) *Registrar {
	return newConfiguredTestService(t, testServiceConfig{
		registrar: cfg,
		transport: transport,
		card:      card,
	})
}

func newConfiguredTestService(t *testing.T, testCfg testServiceConfig) *Registrar {
	t.Helper()
	cfg := testCfg.registrar
	cfg = withTestIPSecAlgorithms(cfg)
	cfg.Logger = testLogger()
	if cfg.DialSecureTCP == nil {
		cfg.DialSecureTCP = func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return testCfg.transport, nil
		}
	}
	if cfg.DialSecureUDP == nil {
		cfg.DialSecureUDP = func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			return testCfg.transport, nil
		}
	}
	sess, err := session.Open(testCfg.session, testCfg.transport)
	if err != nil {
		t.Fatalf("session.Open() error = %v", err)
	}
	svc, err := New(cfg, sess, testCfg.card)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return svc
}

func withTestIPSecAlgorithms(cfg Config) Config {
	if len(cfg.IPSecIntegrityAlgorithms) == 0 {
		cfg.IPSecIntegrityAlgorithms = []string{"hmac-sha-1-96"}
	}
	if len(cfg.IPSecEncryptionAlgorithms) == 0 {
		cfg.IPSecEncryptionAlgorithms = []string{"null", "aes-cbc"}
	}
	if len(cfg.IPSecModes) == 0 {
		cfg.IPSecModes = []string{"trans", "UDP-enc-tun"}
	}
	return cfg
}

func registerService(t *testing.T, svc *Registrar, transport *stubTransport) {
	t.Helper()
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 0))
		case 2:
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Authentication-Info", Value: authenticationInfoForRequest(t, req, testNonce)}))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}
	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
}

func networkDeregistrationNotify(t *testing.T, svc *Registrar, event regInfoContactEvent) sip.Message {
	t.Helper()
	info := regInfo{
		Version: "1",
		State:   regInfoStateFull,
		Registration: []regInfoRegistration{{
			ID:    "reg-1",
			AOR:   svc.State().PublicIdentity,
			State: regInfoRegistrationStateActive,
			Contact: []regInfoContact{{
				ID:    "contact-1",
				State: regInfoContactStateTerminated,
				Event: event,
				URI:   svc.currentRegisterContactURI(),
			}},
		}},
	}
	body, err := info.MarshalText()
	if err != nil {
		t.Fatalf("marshaling network deregistration NOTIFY: %v", err)
	}
	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Event", regEventPackage)
	notify.Headers.Add("Content-Type", regInfoContentType)
	notify.Body = body
	return notify
}

func TestAwaitRegisterChallengeRetriesNATPortCollision(t *testing.T) {
	tests := []struct {
		name        string
		warningText string
	}{
		{name: "network address format", warningText: "incompatible network address format"},
		{name: "network address type", warningText: "Incompatible network address type"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			closeRegistrarAfterTest(t, svc)
			old := svc.CurrentFlow().SecurityClient
			var retried security.Params
			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				switch countWrites(transport) {
				case 1:
					resp := newResponse(req, sipStatusBadRequest, "Bad Request",
						sip.Header{Name: "Warning", Value: `301 pcscf.example "` + tt.warningText + `"`},
					)
					resp.Headers.Set("Via", req.Header("Via")+";received=198.51.100.10")
					transport.queue(resp)
				case 2:
					if err := retried.UnmarshalText([]byte(req.Header("Security-Client"))); err != nil {
						t.Fatalf("parsing retried Security-Client: %v", err)
					}
					transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 0))
				default:
					t.Fatalf("unexpected write count %d", countWrites(transport))
				}
			}

			resp, err := svc.awaitRegisterChallenge(t.Context())
			if err != nil {
				t.Fatalf("awaitRegisterChallenge() error = %v", err)
			}
			if resp.StatusCode() != sipStatusUnauthorized {
				t.Fatalf("response status = %d, want %d", resp.StatusCode(), sipStatusUnauthorized)
			}
			if len(retried) == 0 {
				t.Fatal("retried Security-Client is empty")
			}
			if retried[0].PortC == old.PortC || retried[0].PortS == old.PortS {
				t.Fatalf("retried ports = %d/%d, want both changed from %d/%d", retried[0].PortC, retried[0].PortS, old.PortC, old.PortS)
			}
		})
	}
}

func TestRefreshRegistrationRetriesNATClientPortCollision(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		wantRetry bool
	}{
		{name: "UDP encapsulated tunnel", mode: "UDP-enc-tun", wantRetry: true},
		{name: "transport mode", mode: "trans"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newUDPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			closeRegistrarAfterTest(t, svc)
			flow := newFlow("198.51.100.10", 5060, ipsecAlgorithmsFromConfig(svc.cfg))
			flow.SecurityVerify = &security.Param{Mod: tt.mode}
			flow.SecurityClient.Mod = tt.mode
			var err error
			flow.SecurityClients, err = reauthenticationSecurityClientCapabilities(flow.SecurityClient, ipsecAlgorithmsFromConfig(svc.cfg))
			if err != nil {
				t.Fatalf("reauthenticationSecurityClientCapabilities() error = %v", err)
			}
			state := refreshRegisterState{flow: flow}
			resp := sip.NewResponse(sipStatusBadRequest, "Bad Request")
			resp.Headers.Add("Warning", `301 pcscf.example "incompatible network address format"`)
			oldClientPort := state.flow.SecurityClient.PortC
			oldServerPort := state.flow.SecurityClient.PortS

			done, err := svc.handleRefreshRegistration(t.Context(), resp, &state, nil)
			if tt.wantRetry {
				if err != nil || done {
					t.Fatalf("handleRefreshRegistration() = done %v, error %v; want retry", done, err)
				}
				if state.flow.SecurityClient.PortC == oldClientPort {
					t.Fatalf("protected client port = %d, want changed from %d", state.flow.SecurityClient.PortC, oldClientPort)
				}
				if state.flow.SecurityClient.PortS != oldServerPort {
					t.Fatalf("protected server port = %d, want unchanged %d", state.flow.SecurityClient.PortS, oldServerPort)
				}
				return
			}
			if err == nil || done {
				t.Fatalf("handleRefreshRegistration() = done %v, error %v; want normal 400 rejection", done, err)
			}
		})
	}
}

func authenticationInfoForRequest(t *testing.T, req sip.Message, nextNonce string) string {
	t.Helper()
	authorization := req.Header("Authorization")
	if authorization == "" {
		authorization = req.Header("Proxy-Authorization")
	}
	username := digestTestDirective(t, authorization, "username")
	realm := digestTestDirective(t, authorization, "realm")
	nonce := digestTestDirective(t, authorization, "nonce")
	uri := digestTestDirective(t, authorization, "uri")
	qop := digestTestDirective(t, authorization, "qop")
	cnonce := digestTestDirective(t, authorization, "cnonce")
	nonceCount := digestTestDirective(t, authorization, "nc")
	h1 := digestTestMD5(username + ":" + realm + ":password")
	h2 := digestTestMD5(":" + uri)
	rspauth := digestTestMD5(h1 + ":" + nonce + ":" + nonceCount + ":" + cnonce + ":" + qop + ":" + h2)
	info := security.Info{
		NextNonce:  nextNonce,
		QOP:        qop,
		RSPAuth:    rspauth,
		CNonce:     cnonce,
		NonceCount: nonceCount,
	}
	text, err := info.MarshalText()
	if err != nil {
		t.Fatalf("marshalling Authentication-Info: %v", err)
	}
	return string(text)
}

func digestTestDirective(t *testing.T, authorization, want string) string {
	t.Helper()
	_, fields, ok := strings.Cut(authorization, " ")
	if !ok {
		t.Fatalf("Authorization = %q, want Digest directives", authorization)
	}
	for _, field := range sip.SplitHeaderList(fields) {
		name, value, found := strings.Cut(strings.TrimSpace(field), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(name), want) {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
			value = strings.ReplaceAll(value, `\"`, `"`)
			value = strings.ReplaceAll(value, `\\`, `\`)
		}
		return value
	}
	t.Fatalf("Authorization = %q, want %s directive", authorization, want)
	return ""
}

func digestTestMD5(value string) string {
	sum := md5.Sum([]byte(value))
	return hex.EncodeToString(sum[:])
}

func newUDPTransport(localPort, remotePort int) *stubTransport {
	return &stubTransport{
		local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPort},
		remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: remotePort},
		readCh: make(chan []byte, 16),
	}
}

func newTCPTransport(localPort, remotePort int) *stubTransport {
	return &stubTransport{
		local:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPort},
		remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: remotePort},
		readCh: make(chan []byte, 16),
	}
}

func mustParseMessage(t *testing.T, data []byte) sip.Message {
	t.Helper()
	msg, err := sip.ParseMessage(data)
	if err != nil {
		t.Fatalf("ParseMessage() error = %v", err)
	}
	return msg
}

func newUnauthorizedRegisterResponse(req sip.Message, nonce string, portC int) sip.Message {
	securityServer := `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=4062;port-s=4060;prot=esp;spi-c=0000001111;spi-s=0000002222`
	if portC != 0 {
		securityServer = `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=` + strconv.Itoa(portC) + `;port-s=4060;prot=esp;spi-c=0000001111;spi-s=0000002222`
	}
	if portC == 4600 {
		securityServer = `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=4600;port-s=4060;prot=esp;spi-c=0000003333;spi-s=0000004444`
	}
	return newResponse(req, 401, "Unauthorized",
		sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + nonce + `",algorithm=AKAv1-MD5,qop="auth",opaque="test-opaque"`},
		sip.Header{Name: "Security-Server", Value: securityServer},
	)
}

func newResponse(req sip.Message, code int, reason string, extra ...sip.Header) sip.Message {
	resp := sip.NewResponse(code, reason)
	resp.Headers = sip.ResponseHeaders(req, code)
	resp.Headers = append(resp.Headers, extra...)
	return resp
}

func newInboundOptions(callID string) sip.Message {
	msg := sip.NewRequest("OPTIONS", "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org")
	msg.Headers = sip.Headers{
		{Name: "Via", Value: "SIP/2.0/TCP pcscf.example;branch=z9hG4bK-" + callID},
		{Name: "From", Value: `<sip:pcscf@ims.example>;tag=` + callID},
		{Name: "To", Value: `<sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>`},
		{Name: "Call-ID", Value: callID},
		{Name: "CSeq", Value: "1 OPTIONS"},
	}
	return msg
}

func countWrites(t *stubTransport) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.writes)
}

func waitForWriteCount(t *testing.T, transport *stubTransport, want int) {
	t.Helper()
	deadline := time.After(time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if got := countWrites(transport); got >= want {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("write count = %d, want at least %d", countWrites(transport), want)
		case <-tick.C:
		}
	}
}

func closeCount(t *stubTransport) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closeCount
}

func waitForCloseCount(t *testing.T, transport *stubTransport, want int) {
	t.Helper()
	deadline := time.After(time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if got := closeCount(transport); got == want {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("closeCount = %d, want %d", closeCount(transport), want)
		case <-tick.C:
		}
	}
}

func lastWrite(t *testing.T, transport *stubTransport) sip.Message {
	t.Helper()
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.writes) == 0 {
		t.Fatal("transport has no writes")
	}
	msg, err := sip.ParseMessage(transport.writes[len(transport.writes)-1])
	if err != nil {
		t.Fatalf("ParseMessage(last write) error = %v", err)
	}
	return msg
}

func expectRegistrationEvent(t *testing.T, svc *Registrar, want error) {
	t.Helper()
	select {
	case err := <-svc.registrationEvents:
		if !errors.Is(err, want) {
			t.Fatalf("registration event = %v, want %v", err, want)
		}
	default:
		t.Fatalf("registration event missing, want %v", want)
	}
}

func waitForRegistrationEvent(t *testing.T, svc *Registrar, want error) {
	t.Helper()
	select {
	case err := <-svc.registrationEvents:
		if !errors.Is(err, want) {
			t.Fatalf("registration event = %v, want %v", err, want)
		}
	case <-time.After(time.Second):
		t.Fatalf("registration event missing, want %v", want)
	}
}

func expectNoRegistrationEvent(t *testing.T, svc *Registrar) {
	t.Helper()
	select {
	case err := <-svc.registrationEvents:
		t.Fatalf("registration event = %v, want none", err)
	default:
	}
}
func TestNewIdentityResolution(t *testing.T) {
	tests := []struct {
		name                string
		cfg                 Config
		card                Card
		wantPrivateIdentity string
		wantPublicIdentity  string
		wantRegisterURI     string
	}{
		{
			name:                "falls back to IMSI",
			cfg:                 Config{},
			card:                stubCard{},
			wantPrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
			wantPublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
			wantRegisterURI:     "sip:ims.mnc001.mcc001.3gppnetwork.org",
		},
		{
			name:                "pads two digit mnc in fallback realm",
			cfg:                 Config{},
			card:                twoDigitMNCStubCard{},
			wantPrivateIdentity: "204020123456789@ims.mnc002.mcc204.3gppnetwork.org",
			wantPublicIdentity:  "sip:204020123456789@ims.mnc002.mcc204.3gppnetwork.org",
			wantRegisterURI:     "sip:ims.mnc002.mcc204.3gppnetwork.org",
		},
		{
			name: "uses identity provider",
			card: identityStubCard{
				homeDomain:      "ims.example.com",
				privateIdentity: "alice@ims.example.com",
				publicIdentity:  "sip:alice@example.com",
			},
			wantPrivateIdentity: "alice@ims.example.com",
			wantPublicIdentity:  "sip:alice@example.com",
			wantRegisterURI:     "sip:ims.example.com",
		},
		{
			name: "explicit private identity overrides card value",
			cfg: Config{
				PrivateIdentity: "bob@ims.example.com",
				PublicIdentity:  "sip:bob@example.com",
				HomeDomain:      "ims.example.com",
			},
			card: identityStubCard{
				homeDomain:      "ignored.example.com",
				privateIdentity: "alice@ignored.example.com",
				publicIdentity:  "sip:alice@ignored.example.com",
			},
			wantPrivateIdentity: "bob@ims.example.com",
			wantPublicIdentity:  "sip:bob@example.com",
			wantRegisterURI:     "sip:ims.example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, tt.cfg, newUDPTransport(5062, 5060), tt.card)
			state := svc.State()
			if state.PrivateIdentity != tt.wantPrivateIdentity {
				t.Fatalf("PrivateIdentity = %q, want %q", state.PrivateIdentity, tt.wantPrivateIdentity)
			}
			if state.PublicIdentity != tt.wantPublicIdentity {
				t.Fatalf("PublicIdentity = %q, want %q", state.PublicIdentity, tt.wantPublicIdentity)
			}
			if state.RegisterURI != tt.wantRegisterURI {
				t.Fatalf("RegisterURI = %q, want %q", state.RegisterURI, tt.wantRegisterURI)
			}
		})
	}
}

func TestContactURIFormatting(t *testing.T) {
	tests := []struct {
		name       string
		cfg        Config
		localAddr  net.Addr
		wantSuffix string
	}{
		{
			name:       "ipv4",
			localAddr:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5062},
			wantSuffix: "@127.0.0.1:5062;transport=tcp",
		},
		{
			name:       "ipv6",
			localAddr:  &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 5062},
			wantSuffix: "@[2001:db8::10]:5062;transport=tcp",
		},
		{
			name:       "udp omits transport parameter",
			localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5062},
			wantSuffix: "@127.0.0.1:5062",
		},
		{
			name:       "subscribe omits sip instance outside REGISTER",
			cfg:        Config{IMEI: "123456789012345"},
			localAddr:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5062},
			wantSuffix: "@127.0.0.1:5062;transport=tcp",
		},
	}

	contactUsers := make(map[string]struct{}, len(tests))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := &stubTransport{
				local:  tt.localAddr,
				remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060},
				readCh: make(chan []byte, 16),
			}
			svc := newTestService(t, tt.cfg, transport, stubCard{})

			registerURI := svc.currentRegisterContactURI()
			var parsed comparableSIPURI
			if err := parsed.UnmarshalText([]byte(registerURI)); err != nil {
				t.Fatalf("parsing Contact URI: %v", err)
			}
			if parsed.userinfo == "" {
				t.Fatalf("currentRegisterContactURI() = %q, want opaque user", registerURI)
			}
			var publicIdentity comparableSIPURI
			if err := publicIdentity.UnmarshalText([]byte(sip.AddressURI(svc.State().PublicIdentity))); err != nil {
				t.Fatalf("parsing public identity: %v", err)
			}
			if parsed.userinfo == publicIdentity.userinfo {
				t.Fatalf("Contact user = %q, want value unrelated to public identity", parsed.userinfo)
			}
			if _, exists := contactUsers[parsed.userinfo]; exists {
				t.Fatalf("Contact user = %q, want globally unique value", parsed.userinfo)
			}
			contactUsers[parsed.userinfo] = struct{}{}
			if !strings.HasSuffix(registerURI, tt.wantSuffix) {
				t.Fatalf("currentRegisterContactURI() = %q, want suffix %q", registerURI, tt.wantSuffix)
			}
			if got := svc.State().ContactURI; got != registerURI {
				t.Fatalf("State().ContactURI = %q, want %q", got, registerURI)
			}

			if got := svc.buildRegister(nil, nil).Header("Contact"); sip.AddressURI(got) != registerURI {
				t.Fatalf("REGISTER Contact = %q, want URI %q", got, registerURI)
			} else if !strings.Contains(got, ";audio;") {
				t.Fatalf("REGISTER Contact = %q, want audio media feature tag", got)
			} else if !strings.Contains(got, "+g.3gpp.smsip") || !strings.Contains(got, "+g.3gpp.smsip-msisdn-less") {
				t.Fatalf("REGISTER Contact = %q, want SMS over IP and MSISDN-less feature tags", got)
			}
			if got := svc.buildRegister(nil, nil).Header("Supported"); !sip.TokenListContains(got, "path") {
				t.Fatalf("REGISTER Supported = %q, want path", got)
			}

			wantSubscribe := fmt.Sprintf("<%s>;text", registerURI)
			if got := svc.buildSubscribe().Header("Contact"); got != wantSubscribe {
				t.Fatalf("SUBSCRIBE Contact = %q, want %q", got, wantSubscribe)
			} else if strings.Contains(got, "+sip.instance") {
				t.Fatalf("SUBSCRIBE Contact = %q, want no +sip.instance", got)
			}
		})
	}
}

func TestSameContactURIUsesRFC3261ComparisonRules(t *testing.T) {
	tests := []struct {
		name  string
		left  string
		right string
		want  bool
	}{
		{name: "same URI", left: "sip:alice@example.com:5060", right: "sip:alice@EXAMPLE.com:5060", want: true},
		{name: "expanded and compressed IPv6 addresses are equivalent", left: "sip:alice@[2001:db8:0:0:0:0:0:1]:5060", right: "sip:alice@[2001:DB8::1]:5060", want: true},
		{name: "userinfo is case sensitive", left: "sip:Alice@example.com:5060", right: "sip:alice@example.com:5060"},
		{name: "semicolon in userinfo is case sensitive", left: "sip:alice;Day=Tue@example.com", right: "sip:alice;day=tue@example.com"},
		{name: "semicolon in userinfo precedes URI parameters", left: "sip:alice;day=tuesday@example.com;transport=udp", right: "sip:alice;day=tuesday@EXAMPLE.COM;TRANSPORT=UDP", want: true},
		{name: "question mark in userinfo is case sensitive", left: "sip:alice?Mode=A@example.com", right: "sip:alice?mode=a@example.com"},
		{name: "different userinfo", left: "sip:alice@example.com:5060", right: "sip:bob@example.com:5060"},
		{name: "SIP and SIPS differ", left: "sip:alice@example.com:5060", right: "sips:alice@example.com:5060"},
		{name: "parameter order is insignificant", left: "sip:alice@example.com:5060;transport=udp;user=phone", right: "sip:alice@example.com:5060;USER=PHONE;TRANSPORT=UDP", want: true},
		{name: "different parameter", left: "sip:alice@example.com:5060;transport=udp", right: "sip:alice@example.com:5060;transport=tcp"},
		{name: "unreserved percent encoding is equivalent", left: "sip:%61lice@example.com", right: "sip:alice@example.com", want: true},
		{name: "one-sided extension parameter is ignored", left: "sip:alice@example.com;newparam=5", right: "sip:alice@example.com", want: true},
		{name: "one-sided transport parameter differs", left: "sip:alice@example.com;transport=udp", right: "sip:alice@example.com"},
		{name: "header order is insignificant", left: "sip:alice@example.com?priority=urgent&subject=project%20x", right: "sip:alice@example.com?subject=project%20x&priority=urgent", want: true},
		{name: "missing header differs", left: "sip:alice@example.com?priority=urgent", right: "sip:alice@example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sameContactURI(tt.left, tt.right); got != tt.want {
				t.Fatalf("sameContactURI(%q, %q) = %t, want %t", tt.left, tt.right, got, tt.want)
			}
		})
	}
}

func TestSameRegisterContactURIUsesSemanticIPv6Comparison(t *testing.T) {
	got := "sip:token@[2001:DB8:0:0:0:0:0:1]:26705;Hpt=example;suid=opaque"
	want := "sip:token@[2001:db8::1]:26705;transport=tcp"
	if !sameRegisterContactURI(got, want) {
		t.Fatalf("sameRegisterContactURI(%q, %q) = false, want true", got, want)
	}
}

func TestAccessNetworkInfo(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "omits unknown access network",
			cfg:  Config{},
			want: "",
		},
		{
			name: "explicit LTE value is preserved",
			cfg: Config{
				AccessNetworkInfo: "3GPP-E-UTRAN-TDD;utran-cell-id-3gpp=4600053AC8C595D0",
			},
			want: "3GPP-E-UTRAN-TDD;utran-cell-id-3gpp=4600053AC8C595D0",
		},
		{
			name: "bare WLAN omits node id",
			cfg: Config{
				AccessNetworkInfo: "IEEE-802.11",
			},
			want: "IEEE-802.11",
		},
		{
			name: "WLAN country omits node id",
			cfg: Config{
				AccessNetworkInfo: "IEEE-802.11;country=GB",
			},
			want: "IEEE-802.11;country=GB",
		},
		{
			name: "bare WLAN uses configured node id",
			cfg: Config{
				AccessNetworkInfo: "IEEE-802.11",
				WLANNodeID:        "01:02:03:04:05:06",
			},
			want: "IEEE-802.11;i-wlan-node-id=010203040506",
		},
		{
			name: "complete WLAN value wins",
			cfg: Config{
				AccessNetworkInfo: "IEEE-802.11ac;i-wlan-node-id=aabbcc",
			},
			want: "IEEE-802.11ac;i-wlan-node-id=aabbcc",
		},
		{
			name: "explicit empty WLAN node id is preserved",
			cfg: Config{
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=",
				WLANNodeID:        "01:02:03:04:05:06",
			},
			want: "IEEE-802.11;i-wlan-node-id=",
		},
		{
			name: "wlan node id adds access info",
			cfg: Config{
				WLANNodeID: "AA:BB:CC",
			},
			want: "IEEE-802.11;i-wlan-node-id=aabbcc",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := accessNetworkInfo(tt.cfg)
			if got != tt.want {
				t.Fatalf("accessNetworkInfo() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBuildRegisterAccessNetworkInfoFollowsSecurityState(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		auth    *security.Authorization
		verify  *security.Param
		prepare func(*Registrar)
		want    string
	}{
		{
			name: "unprotected initial register omits access network info",
			cfg:  Config{WLANNodeID: "AA:BB:CC"},
		},
		{
			name: "LTE bootstrap includes access network info",
			cfg: Config{
				AccessNetworkInfo: "3GPP-E-UTRAN-TDD;utran-cell-id-3gpp=4600053AC8C595D0",
			},
			want: "3GPP-E-UTRAN-TDD;utran-cell-id-3gpp=4600053AC8C595D0",
		},
		{
			name: "protected register includes access network info",
			cfg:  Config{WLANNodeID: "AA:BB:CC"},
			auth: &security.Authorization{
				Username:           "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				Realm:              "ims.mnc001.mcc001.3gppnetwork.org",
				URI:                "sip:ims.mnc001.mcc001.3gppnetwork.org",
				Nonce:              testNonce,
				Response:           "response",
				IntegrityProtected: "yes",
			},
			verify: &security.Param{Mechanism: "ipsec-3gpp"},
			want:   "IEEE-802.11;i-wlan-node-id=aabbcc",
		},
		{
			name: "protected bare WLAN omits node id",
			cfg:  Config{AccessNetworkInfo: "IEEE-802.11"},
			auth: &security.Authorization{
				Username:           "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				Realm:              "ims.mnc001.mcc001.3gppnetwork.org",
				URI:                "sip:ims.mnc001.mcc001.3gppnetwork.org",
				Nonce:              testNonce,
				Response:           "response",
				IntegrityProtected: "yes",
			},
			verify: &security.Param{Mechanism: "ipsec-3gpp"},
			want:   "IEEE-802.11",
		},
		{
			name: "existing security association allows access network info",
			cfg:  Config{WLANNodeID: "AA:BB:CC"},
			prepare: func(svc *Registrar) {
				svc.mu.Lock()
				verify := security.Param{Mechanism: "ipsec-3gpp"}
				svc.flow.SecurityVerify = &verify
				svc.mu.Unlock()
			},
			want: "IEEE-802.11;i-wlan-node-id=aabbcc",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, tt.cfg, newUDPTransport(5062, 5060), stubCard{})
			if tt.prepare != nil {
				tt.prepare(svc)
			}
			msg := svc.buildRegister(tt.auth, tt.verify)
			if got := msg.Header("P-Access-Network-Info"); got != tt.want {
				t.Fatalf("P-Access-Network-Info = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUserAgent(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "empty by default",
		},
		{
			name: "explicit value",
			cfg:  Config{UserAgent: "custom-agent"},
			want: "custom-agent",
		},
		{
			name: "trims explicit value",
			cfg:  Config{UserAgent: " custom-agent "},
			want: "custom-agent",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newUDPTransport(5062, 5060)
			svc := newTestService(t, tt.cfg, transport, stubCard{})

			if got := svc.RequestPolicy().UserAgent; got != tt.want {
				t.Fatalf("RequestPolicy().UserAgent = %q, want %q", got, tt.want)
			}
			if got := svc.buildRegister(nil, nil).Header("User-Agent"); got != tt.want {
				t.Fatalf("REGISTER User-Agent = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDialogRequestPolicyDoesNotFallbackToServiceRoute(t *testing.T) {
	tests := []struct {
		name       string
		dialog     []string
		wantRoutes []string
	}{
		{
			name: "empty dialog route set stays empty",
		},
		{
			name:       "dialog route set is preserved",
			dialog:     []string{"<sip:record-route.example.com;lr>"},
			wantRoutes: []string{"<sip:record-route.example.com;lr>"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})
			svc.mu.Lock()
			svc.flow.ServiceRoutes = []string{"<sip:service-route.example.com;lr>"}
			svc.mu.Unlock()

			msg := sip.NewRequest("BYE", "sip:remote@example.com")
			svc.DialogRequestPolicy(tt.dialog).Apply(&msg)

			if got := msg.HeadersByName("Route"); !slices.Equal(got, tt.wantRoutes) {
				t.Fatalf("Route = %v, want %v", got, tt.wantRoutes)
			}
		})
	}
}

func TestRequestPolicyBuildsPreloadedRoutes(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Registrar)
		want   []string
	}{
		{
			name: "pcscf route without service route",
			want: []string{"<sip:127.0.0.1:5060;lr>"},
		},
		{
			name: "pcscf before service routes",
			mutate: func(svc *Registrar) {
				svc.flow.ServiceRoutes = []string{"<sip:scscf.example.com;lr>"}
			},
			want: []string{"<sip:127.0.0.1:5060;lr>", "<sip:scscf.example.com;lr>"},
		},
		{
			name: "protected pcscf port",
			mutate: func(svc *Registrar) {
				svc.flow.SecurityVerify = &security.Param{PortS: 4060}
				svc.flow.ServiceRoutes = []string{"<sip:scscf.example.com;lr>"}
			},
			want: []string{"<sip:127.0.0.1:4060;lr>", "<sip:scscf.example.com;lr>"},
		},
		{
			name: "duplicate pcscf service route omitted",
			mutate: func(svc *Registrar) {
				svc.flow.ServiceRoutes = []string{"<sip:127.0.0.1:5060;lr>", "<sip:scscf.example.com;lr>"}
			},
			want: []string{"<sip:127.0.0.1:5060;lr>", "<sip:scscf.example.com;lr>"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})
			if tt.mutate != nil {
				svc.mu.Lock()
				tt.mutate(svc)
				svc.mu.Unlock()
			}

			msg := sip.NewRequest("MESSAGE", "sip:remote@example.com")
			svc.RequestPolicy().Apply(&msg)

			if got := msg.HeadersByName("Route"); !slices.Equal(got, tt.want) {
				t.Fatalf("Route = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBuildRegisterOmitsGeolocationByDefault(t *testing.T) {
	svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})

	msg := svc.buildRegister(nil, nil)
	if got := msg.Header("Geolocation"); got != "" {
		t.Fatalf("Geolocation = %q, want empty", got)
	}
	if got := msg.Header("Content-Type"); got != "" {
		t.Fatalf("Content-Type = %q, want empty", got)
	}
	if len(msg.Body) != 0 {
		t.Fatalf("Body length = %d, want 0", len(msg.Body))
	}
}

func TestBuildRegisterIncludesGeolocationPIDFWhenConfigured(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{
			name: "non emergency cellular register",
			cfg: Config{
				CellularAccess:          true,
				GeolocationPIDFRegister: []int{pidf.GeolocationPIDFNonEmergencyCell},
				GeolocationCountry:      "US",
			},
		},
		{
			name: "non emergency wifi register",
			cfg: Config{
				GeolocationPIDFRegister: []int{pidf.GeolocationPIDFNonEmergencyWiFi},
				GeolocationCountry:      "US",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, tt.cfg, newUDPTransport(5062, 5060), stubCard{})

			msg := svc.buildRegister(nil, nil)
			if got := msg.Header("Geolocation"); !strings.HasPrefix(got, "<cid:pidf-") {
				t.Fatalf("Geolocation = %q, want cid PIDF reference", got)
			}
			if got := msg.Header("Geolocation-Routing"); got != "yes" {
				t.Fatalf("Geolocation-Routing = %q, want yes", got)
			}
			if got := msg.Header("Content-Type"); got != "application/pidf+xml" {
				t.Fatalf("Content-Type = %q, want application/pidf+xml", got)
			}
			if got := msg.Header("Content-Disposition"); got != "render;handling=optional" {
				t.Fatalf("Content-Disposition = %q, want render;handling=optional", got)
			}
			if !strings.Contains(string(msg.Body), "<country>US</country>") {
				t.Fatalf("REGISTER body missing PIDF country:\n%s", string(msg.Body))
			}
		})
	}
}

func TestApplyServiceRoutes(t *testing.T) {
	tests := []struct {
		name    string
		headers []sip.Header
		want    []string
	}{
		{
			name: "replaces stored routes with empty list",
		},
		{
			name: "splits comma separated service route values",
			headers: []sip.Header{
				{Name: "Service-Route", Value: `<sip:pcscf-1.example.com;lr>, <sip:pcscf-2.example.com;lr>`},
			},
			want: []string{"<sip:pcscf-1.example.com;lr>", "<sip:pcscf-2.example.com;lr>"},
		},
		{
			name: "preserves header order after splitting",
			headers: []sip.Header{
				{Name: "Service-Route", Value: `<sip:pcscf-1.example.com;lr>, <sip:pcscf-2.example.com;lr>`},
				{Name: "Service-Route", Value: `<sip:pcscf-3.example.com;lr>`},
			},
			want: []string{
				"<sip:pcscf-1.example.com;lr>",
				"<sip:pcscf-2.example.com;lr>",
				"<sip:pcscf-3.example.com;lr>",
			},
		},
		{
			name: "ignores non sip service routes",
			headers: []sip.Header{
				{Name: "Service-Route", Value: `<sip:pcscf-1.example.com;lr>, <http://bad.example.com>, not-a-route, <sips:pcscf-2.example.com;lr>`},
			},
			want: []string{"<sip:pcscf-1.example.com;lr>", "<sips:pcscf-2.example.com;lr>"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})
			svc.mu.Lock()
			svc.flow.ServiceRoutes = []string{"<sip:old.example.com;lr>"}
			svc.mu.Unlock()
			msg := sip.Message{Headers: tt.headers}

			svc.applyServiceRoutes(msg)

			if got := svc.State().ServiceRoutes; !slices.Equal(got, tt.want) {
				t.Fatalf("ServiceRoutes = %v, want %v", got, tt.want)
			}
		})
	}
}
func TestSecureResponseTransportSkipsDuplicateSessionEndpoint(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "duplicates session udp endpoint"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary := newUDPTransport(10553, 6000)
			outboundTCP := newTCPTransport(10553, 6000)
			responseUDP := newUDPTransport(10553, 6000)
			dialUDPCount := 0
			svc := newTestService(t, Config{
				DialSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
					dialUDPCount++
					return responseUDP, nil
				},
			}, primary, stubCard{})
			verify := security.Param{Alg: "hmac-sha-1-96", EAlg: "aes-cbc", PortS: 6000, SPIS: 20}
			flow := Flow{
				SecurityClient: security.Param{PortC: 10553, SPIC: 10},
				SecurityVerify: &verify,
			}

			attachments, err := svc.startSecureResponseTransportsWithKeys(t.Context(), &verify, flow, outboundTCP, []session.Transport{newUDPTransport(28789, 32813)}, []byte("ck"), []byte("ik"))
			if err != nil {
				t.Fatalf("startSecureResponseTransportsWithKeys() error = %v", err)
			}
			if len(attachments) != 0 {
				t.Fatalf("attachments = %d, want 0", len(attachments))
			}
			if dialUDPCount != 0 {
				t.Fatalf("DialSecureUDP calls = %d, want 0", dialUDPCount)
			}
			responseUDP.mu.Lock()
			closeCount := responseUDP.closeCount
			responseUDP.mu.Unlock()
			if closeCount != 0 {
				t.Fatalf("response transport closes = %d, want 0", closeCount)
			}
		})
	}
}

func TestSecureTransportConfigBuildsIntegrityKey(t *testing.T) {
	ik := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F}
	ck := []byte{0x20, 0x21, 0x22, 0x23}
	tests := []struct {
		name string
		alg  string
		want []byte
	}{
		{
			name: "legacy MD5 uses IK unchanged",
			alg:  "hmac-md5-96",
			want: append([]byte(nil), ik...),
		},
		{
			name: "spec spelling",
			alg:  "hmac-sha-1-96",
			want: []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0, 0, 0, 0},
		},
		{
			name: "codec spelling",
			alg:  "hmac-sha1-96",
			want: []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0, 0, 0, 0},
		},
		{
			name: "SHA2 derives 256 bit integrity key",
			alg:  "hmac-sha2-256-128",
			want: []byte{0xbe, 0xb3, 0x46, 0x47, 0x3b, 0xc7, 0xf9, 0x0c, 0x99, 0x14, 0x73, 0x74, 0xe1, 0x36, 0x81, 0x43, 0x6e, 0xd3, 0xb1, 0xb8, 0x74, 0xd0, 0xa3, 0x54, 0xa2, 0xec, 0x49, 0xb6, 0xde, 0xcf, 0x11, 0x8b},
		},
		{
			name: "Samsung SHA2 spelling derives the same key",
			alg:  "hmac-sha-2-256-128",
			want: []byte{0xbe, 0xb3, 0x46, 0x47, 0x3b, 0xc7, 0xf9, 0x0c, 0x99, 0x14, 0x73, 0x74, 0xe1, 0x36, 0x81, 0x43, 0x6e, 0xd3, 0xb1, 0xb8, 0x74, 0xd0, 0xa3, 0x54, 0xa2, 0xec, 0x49, 0xb6, 0xde, 0xcf, 0x11, 0x8b},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := secureTransportConfigWithKeys(secureConfigParams{
				verify:    &security.Param{Alg: tt.alg, EAlg: "aes-cbc"},
				localPort: 40000, remotePort: 5060,
				outboundSPI: 1111, inboundSPI: 2222,
				ck: ck, ik: ik,
			})
			if !bytes.Equal(cfg.IntegrityKey, tt.want) {
				t.Fatalf("IntegrityKey = %X, want %X", cfg.IntegrityKey, tt.want)
			}
			if !bytes.Equal(cfg.EncryptionKey, ck) {
				t.Fatalf("EncryptionKey = %X, want %X", cfg.EncryptionKey, ck)
			}
			cfg.IntegrityKey[0] = 0
			if ik[0] == 0 {
				t.Fatal("input IK was mutated")
			}
		})
	}
}

func TestRegisterRebuildsSecureTransportAfterProtectedRechallenge(t *testing.T) {
	initial := newTCPTransport(5062, 5060)
	firstOutbound := newUDPTransport(45000, 4060)
	firstReliable := newTCPTransport(45002, 4060)
	firstInbound := newUDPTransport(5063, 45000)
	nextOutbound := newUDPTransport(45001, 4600)
	nextReliable := newTCPTransport(45003, 4600)
	nextInbound := newUDPTransport(5063, 45001)

	dialed := 0
	reliableDialed := 0
	listened := 0
	var secondDialCfg session.SecureUDPConfig
	var secondListenCfg session.SecureUDPConfig
	svc := newTestService(t, Config{
		DialSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			dialed++
			if dialed == 2 {
				secondDialCfg = cfg
				return nextOutbound, nil
			}
			return firstOutbound, nil
		},
		ListenSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			listened++
			if listened == 2 {
				secondListenCfg = cfg
				return nextInbound, nil
			}
			return firstInbound, nil
		},
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			reliableDialed++
			if reliableDialed == 2 {
				return nextReliable, nil
			}
			return firstReliable, nil
		},
	}, initial, stubCard{})

	firstNonce := "AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI="
	secondNonce := "AgICAgICAgICAgICAgICAQMDAwMDAwMDAwMDAwMDAwM="
	initial.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		initial.queue(newUnauthorizedRegisterResponse(req, firstNonce, 4062))
	}
	firstReliable.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "REGISTER" {
			t.Fatalf("first secure method = %q, want REGISTER", req.Method())
		}
		firstReliable.queue(newUnauthorizedRegisterResponse(req, secondNonce, 4600))
	}
	nextReliable.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if got := req.Header("Authorization"); !strings.Contains(got, `nonce="`+secondNonce+`"`) {
			t.Fatalf("Authorization = %q, want second nonce", got)
		}
		if got := req.Header("Security-Verify"); !strings.Contains(got, "port-c=4600") {
			t.Fatalf("Security-Verify = %q, want refreshed Security-Server", got)
		}
		nextReliable.queue(newResponse(req, 200, "OK"))
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := svc.Register(ctx); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if dialed != 2 || listened != 2 {
		t.Fatalf("secure transports dialed/listened = %d/%d, want 2/2", dialed, listened)
	}
	if secondDialCfg.RemotePort != 4060 {
		t.Fatalf("second dial remote port = %d, want P-CSCF protected server port 4060", secondDialCfg.RemotePort)
	}
	if secondListenCfg.RemotePort != 4600 {
		t.Fatalf("second listen remote port = %d, want refreshed P-CSCF protected client port 4600", secondListenCfg.RemotePort)
	}
	if got := countWrites(firstReliable); got != 1 {
		t.Fatalf("first reliable writes = %d, want 1", got)
	}
	if got := countWrites(nextReliable); got != 1 {
		t.Fatalf("next reliable writes = %d, want 1", got)
	}
}

func TestRegisterSuccessMaintainsSecureAssociationLifetime(t *testing.T) {
	tests := []struct {
		name          string
		initial       time.Duration
		response      time.Duration
		wantZero      bool
		wantUnchanged bool
		wantExtended  bool
	}{
		{
			name:         "authenticated success starts lifetime",
			response:     time.Minute,
			wantExtended: true,
		},
		{
			name:          "shorter unauthenticated refresh does not decrease lifetime",
			initial:       10 * time.Minute,
			response:      time.Second,
			wantUnchanged: true,
		},
		{
			name:         "longer unauthenticated refresh extends lifetime",
			initial:      time.Minute,
			response:     10 * time.Minute,
			wantExtended: true,
		},
		{
			name:     "unsecured success does not start lifetime",
			response: time.Minute,
			wantZero: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 4060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			closeSecureResourcesAfterTest(t, svc)
			if !tt.wantZero {
				if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
					t.Fatalf("applyRegisterChallenge() error = %v", err)
				}
			}
			var initialExpiresAt time.Time
			if tt.initial > 0 {
				initialExpiresAt = time.Now().Add(tt.initial)
				svc.extendActiveSecureAssociationLifetime(initialExpiresAt)
			}

			resp := newResponse(svc.buildRegister(nil, nil), 200, "OK", sip.Header{Name: "Expires", Value: strconv.Itoa(int(tt.response / time.Second))})
			applyTestRegisterSuccess(t, svc, resp)
			got := svc.currentSecureAssociationExpiresAt()

			switch {
			case tt.wantZero:
				if !got.IsZero() {
					t.Fatalf("secure association expires at = %v, want zero", got)
				}
			case tt.wantUnchanged:
				if !got.Equal(initialExpiresAt) {
					t.Fatalf("secure association expires at = %v, want unchanged %v", got, initialExpiresAt)
				}
			case tt.wantExtended:
				if got.IsZero() {
					t.Fatal("secure association expires at is zero, want scheduled lifetime")
				}
				if !initialExpiresAt.IsZero() && !got.After(initialExpiresAt) {
					t.Fatalf("secure association expires at = %v, want after %v", got, initialExpiresAt)
				}
			}
		})
	}
}

func TestSecureAssociationLifetimeUsesIMSGrace(t *testing.T) {
	tests := []struct {
		name    string
		secured bool
		expires time.Duration
		want    time.Duration
	}{
		{name: "secured registration lifetime adds ims grace", secured: true, expires: 2 * time.Minute, want: 2*time.Minute + secureAssociationLifetimeGrace},
		{name: "unsecured registration has no secure lifetime", expires: 2 * time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 4060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			if tt.secured {
				if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
					t.Fatalf("applyRegisterChallenge() error = %v", err)
				}
			}
			now := time.Unix(1000, 0)
			got := svc.secureAssociationExpiresAt(now, tt.expires)
			if tt.want == 0 {
				if !got.IsZero() {
					t.Fatalf("secureAssociationExpiresAt() = %v, want zero", got)
				}
				return
			}
			want := now.Add(tt.want)
			if !got.Equal(want) {
				t.Fatalf("secureAssociationExpiresAt() = %v, want %v", got, want)
			}
		})
	}
}

func TestSecureAssociationLifetimeExpiryClosesSecureResources(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "active secure resources close and registration event is published"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary := newTCPTransport(5062, 4060)
			activeInbound := newTCPTransport(5063, 4060)
			sess, err := session.Open(session.Config{}, primary)
			if err != nil {
				t.Fatalf("session.Open() error = %v", err)
			}
			activeAttachment, err := sess.AddTransport(activeInbound)
			if err != nil {
				t.Fatalf("AddTransport(active) error = %v", err)
			}
			svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			svc.setRegistered(true)
			svc.replaceSecureServerAttachments([]session.Attachment{activeAttachment})
			svc.extendActiveSecureAssociationLifetime(time.Now().Add(10 * time.Millisecond))

			select {
			case err := <-svc.registrationEvents:
				if !errors.Is(err, errSecureSAExpired) {
					t.Fatalf("registration event = %v, want %v", err, errSecureSAExpired)
				}
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for secure association expiry event")
			}

			waitForCloseCount(t, activeInbound, 1)
			if svc.State().Registered {
				t.Fatal("Registered = true, want false")
			}
			if got := svc.currentSecureAssociationExpiresAt(); !got.IsZero() {
				t.Fatalf("secure association expires at = %v, want zero", got)
			}
			if got := closeCount(primary); got != 0 {
				t.Fatalf("primary closeCount = %d, want 0", got)
			}
		})
	}
}

func TestSecureAssociationLifetimeExtensionCancelsStaleExpiry(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "extended lifetime keeps resources active"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary := newTCPTransport(5062, 4060)
			activeInbound := newTCPTransport(5063, 4060)
			sess, err := session.Open(session.Config{}, primary)
			if err != nil {
				t.Fatalf("session.Open() error = %v", err)
			}
			activeAttachment, err := sess.AddTransport(activeInbound)
			if err != nil {
				t.Fatalf("AddTransport(active) error = %v", err)
			}
			svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			closeSecureResourcesAfterTest(t, svc)

			svc.setRegistered(true)
			svc.replaceSecureServerAttachments([]session.Attachment{activeAttachment})
			svc.extendActiveSecureAssociationLifetime(time.Now().Add(20 * time.Millisecond))
			svc.extendActiveSecureAssociationLifetime(time.Now().Add(time.Hour))

			select {
			case err := <-svc.registrationEvents:
				t.Fatalf("registration event = %v, want none", err)
			case <-time.After(80 * time.Millisecond):
			}
			if !svc.State().Registered {
				t.Fatal("Registered = false, want true")
			}
			if got := closeCount(activeInbound); got != 0 {
				t.Fatalf("active inbound closeCount = %d, want 0", got)
			}
		})
	}
}

func TestSADrainDelayBeforeLifetimeExpiry(t *testing.T) {
	timers := session.TransactionTimers{
		T4: 100 * time.Millisecond,
		TB: 100 * time.Millisecond,
		TD: 100 * time.Millisecond,
		TF: 100 * time.Millisecond,
		TH: 100 * time.Millisecond,
		TJ: 100 * time.Millisecond,
	}
	tests := []struct {
		name      string
		expiresAt time.Time
		want      time.Duration
	}{
		{name: "no lifetime uses transaction drain", want: 100 * time.Millisecond},
		{name: "expired lifetime closes immediately", expiresAt: time.Now().Add(-time.Second), want: 0},
		{name: "later lifetime keeps transaction drain", expiresAt: time.Now().Add(time.Second), want: 100 * time.Millisecond},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := saDrainDelayBefore(tt.expiresAt, timers); got != tt.want {
				t.Fatalf("saDrainDelayBefore() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCloseClosesSecureResources(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "active and draining secure attachments are closed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary := newTCPTransport(5062, 4060)
			activeInbound := newTCPTransport(5063, 4060)
			drainingInbound := newTCPTransport(5064, 4060)
			sess, err := session.Open(session.Config{}, primary)
			if err != nil {
				t.Fatalf("session.Open() error = %v", err)
			}
			activeAttachment, err := sess.AddTransport(activeInbound)
			if err != nil {
				t.Fatalf("AddTransport(active) error = %v", err)
			}
			drainAttachment, err := sess.AddTransport(drainingInbound)
			if err != nil {
				t.Fatalf("AddTransport(draining) error = %v", err)
			}
			svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			svc.setRegistered(true)
			svc.replaceSecureServerAttachments([]session.Attachment{activeAttachment})
			svc.closeAttachmentsAfter([]session.Attachment{drainAttachment}, time.Hour)

			if err := svc.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}

			if svc.State().Registered {
				t.Fatal("Registered = true, want false")
			}
			if got := closeCount(primary); got != 0 {
				t.Fatalf("primary closeCount = %d, want 0", got)
			}
			if got := closeCount(activeInbound); got != 1 {
				t.Fatalf("active inbound closeCount = %d, want 1", got)
			}
			if got := closeCount(drainingInbound); got != 1 {
				t.Fatalf("draining inbound closeCount = %d, want 1", got)
			}
			svc.mu.Lock()
			gotActive := len(svc.secureServerAttachments)
			gotDrains := len(svc.drainTimers)
			svc.mu.Unlock()
			if gotActive != 0 || gotDrains != 0 {
				t.Fatalf("secure resources = active %d drains %d, want 0", gotActive, gotDrains)
			}
		})
	}
}

func TestCloseAttachmentsAfterClosedServiceClosesImmediately(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "closed service"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary := newTCPTransport(5062, 4060)
			draining := newTCPTransport(5064, 4060)
			sess, err := session.Open(session.Config{}, primary)
			if err != nil {
				t.Fatalf("session.Open() error = %v", err)
			}
			attachment, err := sess.AddTransport(draining)
			if err != nil {
				t.Fatalf("AddTransport() error = %v", err)
			}
			svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			if err := svc.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			svc.closeAttachmentsAfter([]session.Attachment{attachment}, time.Hour)
			svc.extendActiveSecureAssociationLifetime(time.Now().Add(time.Hour))

			if got := closeCount(draining); got != 1 {
				t.Fatalf("draining closeCount = %d, want 1", got)
			}
			svc.mu.Lock()
			gotDrains := len(svc.drainTimers)
			expiry := svc.activeSecureSAExpiry
			expiresAt := svc.activeSecureSAExpiresAt
			closed := svc.closed
			svc.mu.Unlock()
			if !closed {
				t.Fatal("closed = false, want true")
			}
			if gotDrains != 0 {
				t.Fatalf("drainTimers = %d, want 0", gotDrains)
			}
			if expiry != nil {
				t.Fatal("activeSecureSAExpiry != nil, want nil")
			}
			if !expiresAt.IsZero() {
				t.Fatalf("activeSecureSAExpiresAt = %v, want zero", expiresAt)
			}
		})
	}
}

func TestEstablishUpgradesSecureTransport(t *testing.T) {
	initial := newTCPTransport(5062, 5060)
	secure := newTCPTransport(45000, 5060)
	serverTCP := newTCPTransport(5063, 45000)
	serverUDP := newUDPTransport(5063, 45000)
	responseUDP := newUDPTransport(45001, 5060)

	var dialCfg session.SecureTCPConfig
	var listenTCPCfg session.SecureTCPConfig
	var listenUDPCfg session.SecureUDPConfig

	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			dialCfg = cfg
			return secure, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			listenTCPCfg = cfg
			return serverTCP, nil
		},
		ListenSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			listenUDPCfg = cfg
			return serverUDP, nil
		},
		DialSecureUDP: func(context.Context, session.SecureUDPConfig) (session.Transport, error) {
			return responseUDP, nil
		},
	}, initial, stubCard{})

	initial.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		initial.queue(newUnauthorizedRegisterResponse(req, "AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI=", 4062))
	}
	secure.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "REGISTER" {
			t.Fatalf("unexpected method %q", req.Method())
		}
		secure.queue(newResponse(req, 200, "OK"))
	}

	if err := svc.Establish(t.Context()); err != nil {
		t.Fatalf("Establish() error = %v", err)
	}
	if dialCfg.LocalPort == 0 || listenTCPCfg.LocalPort == 0 || listenUDPCfg.LocalPort == 0 {
		t.Fatalf("secure transport configs not captured: %+v %+v %+v", dialCfg, listenTCPCfg, listenUDPCfg)
	}
	if initial.closeCount != 0 {
		t.Fatalf("initial closeCount = %d, want retained for security association cleanup", initial.closeCount)
	}
}

func TestClearRegistrationStateRestoresUnprotectedTransport(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "delete promoted security association"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plain := newTCPTransport(5062, 5060)
			secure := newTCPTransport(45000, 4060)
			sess, err := session.Open(session.Config{}, plain)
			if err != nil {
				t.Fatalf("session.Open() error = %v", err)
			}
			secureAttachment, err := sess.AddTransport(secure)
			if err != nil {
				t.Fatalf("AddTransport() error = %v", err)
			}
			svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			registration := &registerSecurity{outbound: secure, outboundAttachment: secureAttachment}
			if err := svc.commitRegisterSecurity(registration); err != nil {
				t.Fatalf("commitRegisterSecurity() error = %v", err)
			}
			if sess.LocalAddr() != secure.LocalAddr() {
				t.Fatalf("LocalAddr() = %v, want secure %v", sess.LocalAddr(), secure.LocalAddr())
			}
			if got := closeCount(plain); got != 0 {
				t.Fatalf("plain closeCount = %d, want retained", got)
			}

			if err := svc.clearRegistrationState(secureCleanupReset); err != nil {
				t.Fatalf("clearRegistrationState() error = %v", err)
			}
			if sess.LocalAddr() != plain.LocalAddr() {
				t.Fatalf("LocalAddr() = %v, want restored plain %v", sess.LocalAddr(), plain.LocalAddr())
			}
			if got := closeCount(secure); got != 1 {
				t.Fatalf("secure closeCount = %d, want deleted once", got)
			}
			if got := closeCount(plain); got != 0 {
				t.Fatalf("plain closeCount = %d, want open", got)
			}
			if svc.unprotectedPrimary != nil {
				t.Fatal("unprotectedPrimary retained after reset")
			}
		})
	}
}

func TestCloseAfterSessionStoppedRestoresPrimary(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "registrar cleanup restores the unprotected session transport"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plain := newTCPTransport(5062, 5060)
			secure := newTCPTransport(45000, 4060)
			sess, err := session.Open(session.Config{}, plain)
			if err != nil {
				t.Fatalf("session.Open() error = %v", err)
			}
			secureAttachment, err := sess.AddTransport(secure)
			if err != nil {
				t.Fatalf("AddTransport() error = %v", err)
			}
			svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if err := svc.commitRegisterSecurity(&registerSecurity{
				outbound:           secure,
				outboundAttachment: secureAttachment,
			}); err != nil {
				t.Fatalf("commitRegisterSecurity() error = %v", err)
			}

			runCtx, runCancel := context.WithCancel(t.Context())
			runErr := make(chan error, 1)
			go func() { runErr <- sess.Run(runCtx) }()
			if err := sess.WaitStarted(t.Context()); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			runCancel()
			if err := <-runErr; !errors.Is(err, context.Canceled) {
				t.Fatalf("Run() error = %v, want context.Canceled", err)
			}

			if err := svc.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if sess.LocalAddr() != plain.LocalAddr() {
				t.Fatalf("LocalAddr() = %v, want restored transport %v", sess.LocalAddr(), plain.LocalAddr())
			}
			if got := closeCount(secure); got != 1 {
				t.Fatalf("secure closeCount before session close = %d, want 1", got)
			}
			if err := sess.Close(); err != nil {
				t.Fatalf("Session.Close() error = %v", err)
			}
			if got := closeCount(secure); got != 1 {
				t.Fatalf("secure closeCount after session close = %d, want 1", got)
			}
		})
	}
}

func TestEstablishKeepsPlainTransportWhenSecureInboundSetupFails(t *testing.T) {
	initial := newTCPTransport(5062, 5060)
	secure := newTCPTransport(45000, 5060)
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return secure, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nil, errors.New("listen rejected")
		},
	}, initial, stubCard{})

	initial.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		initial.queue(newUnauthorizedRegisterResponse(req, testNonce, 4062))
	}

	err := svc.Establish(t.Context())
	if err == nil {
		t.Fatal("Establish() error = nil, want secure inbound setup error")
	}
	if !strings.Contains(err.Error(), "listen rejected") {
		t.Fatalf("Establish() error = %v, want listen rejected", err)
	}
	if svc.sess.LocalAddr() != initial.LocalAddr() {
		t.Fatalf("LocalAddr() = %v, want initial transport %v", svc.sess.LocalAddr(), initial.LocalAddr())
	}
	if got := closeCount(initial); got != 0 {
		t.Fatalf("initial closeCount = %d, want 0", got)
	}
	if got := closeCount(secure); got != 1 {
		t.Fatalf("secure closeCount = %d, want 1", got)
	}
}

func TestRegisterFailureDeletesIncompleteSecurityAssociations(t *testing.T) {
	initial := newTCPTransport(5062, 5060)
	outbound := newTCPTransport(45000, 4060)
	inbound := newTCPTransport(5063, 45000)
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return outbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return inbound, nil
		},
	}, initial, stubCard{})

	initial.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		initial.queue(newUnauthorizedRegisterResponse(req, testNonce, 4062))
	}
	outbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		outbound.queue(newResponse(req, 403, "Forbidden"))
	}

	err := svc.Register(t.Context())
	if err == nil {
		t.Fatal("Register() error = nil, want registration failure")
	}
	if !errors.Is(err, errInitialRegistrationNeeded) {
		t.Fatalf("Register() error = %v, want %v", err, errInitialRegistrationNeeded)
	}
	if got := closeCount(outbound); got != 1 {
		t.Fatalf("outbound closeCount = %d, want incomplete SA closed", got)
	}
	if got := closeCount(inbound); got != 1 {
		t.Fatalf("inbound closeCount = %d, want incomplete SA closed", got)
	}
	if got := closeCount(initial); got != 0 {
		t.Fatalf("initial closeCount = %d, want plain transport retained", got)
	}
	if svc.sess.LocalAddr() != initial.LocalAddr() {
		t.Fatalf("LocalAddr() = %v, want initial transport %v", svc.sess.LocalAddr(), initial.LocalAddr())
	}
}

func TestEstablishUpgradesSecureUDPTransport(t *testing.T) {
	initial := newTCPTransport(5062, 5060)
	secure := newUDPTransport(45000, 5060)
	reliable := newTCPTransport(45001, 5060)
	serverUDP := newUDPTransport(5063, 45000)

	var dialCfg session.SecureUDPConfig
	var listenUDPCfg session.SecureUDPConfig

	svc := newTestService(t, Config{
		DialSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			dialCfg = cfg
			return secure, nil
		},
		ListenSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			listenUDPCfg = cfg
			return serverUDP, nil
		},
		DialSecureTCP: func(context.Context, session.SecureTCPConfig) (session.Transport, error) {
			return reliable, nil
		},
	}, initial, stubCard{})

	initial.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		initial.queue(newUnauthorizedRegisterResponse(req, "AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI=", 4062))
	}
	reliable.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "REGISTER" {
			t.Fatalf("unexpected method %q", req.Method())
		}
		reliable.queue(newResponse(req, 200, "OK"))
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := svc.Establish(ctx); err != nil {
		t.Fatalf("Establish() error = %v", err)
	}
	if dialCfg.LocalPort == 0 || listenUDPCfg.LocalPort == 0 {
		t.Fatalf("secure UDP configs not captured: %+v %+v", dialCfg, listenUDPCfg)
	}
	if initial.closeCount != 0 {
		t.Fatalf("initial closeCount = %d, want retained for security association cleanup", initial.closeCount)
	}
}
func TestApplyRegisterChallengeSelectsHighestQSecurityServer(t *testing.T) {
	svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})

	req := svc.buildRegister(nil, nil)
	resp := newResponse(req, 401, "Unauthorized",
		sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`},
		sip.Header{Name: "Security-Server", Value: `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=4062;port-s=4060;prot=esp;spi-c=0000001111;spi-s=0000002222;q=0.1`},
		sip.Header{Name: "Security-Server", Value: `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=5062;port-s=5063;prot=esp;spi-c=0000000333;spi-s=0000000444;q=0.9`},
	)

	if _, err := svc.applyRegisterChallenge(resp); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}

	state := svc.State()
	if state.SecurityVerify == nil {
		t.Fatal("SecurityVerify = nil, want non-nil")
	}
	if got := state.SecurityVerify.PortC; got != 5062 {
		t.Fatalf("SecurityVerify.PortC = %d, want 5062", got)
	}
	if got := state.SecurityVerify.PortS; got != 5063 {
		t.Fatalf("SecurityVerify.PortS = %d, want 5063", got)
	}
	if got := state.MessagePort; got != state.SecurityClient.PortS {
		t.Fatalf("MessagePort = %d, want %d", got, state.SecurityClient.PortS)
	}
	wantVerify := `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=4062;port-s=4060;prot=esp;spi-c=0000001111;spi-s=0000002222;q=0.1,ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=5062;port-s=5063;prot=esp;spi-c=0000000333;spi-s=0000000444;q=0.9`
	if got := svc.SecurityVerifyValue(); got != wantVerify {
		t.Fatalf("SecurityVerifyValue() = %q, want %q", got, wantVerify)
	}
	if got := len(state.Flow.SecurityServerRaw); got != 2 {
		t.Fatalf("len(Flow.SecurityServerRaw) = %d, want 2", got)
	}
}

func TestApplyRegisterChallengeSelectsSupportedWWWAuthenticate(t *testing.T) {
	tests := []struct {
		name    string
		headers []sip.Header
		wantAlg string
	}{
		{
			name: "skips unsupported digest algorithm",
			headers: []sip.Header{
				{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="legacy",algorithm=MD5,qop="auth"`},
				{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`},
				{Name: "Security-Server", Value: `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=5062;port-s=5063;prot=esp;spi-c=0000000333;spi-s=0000000444`},
			},
			wantAlg: security.AlgorithmAKAv1MD5,
		},
		{
			name: "skips unsupported scheme",
			headers: []sip.Header{
				{Name: "WWW-Authenticate", Value: `Basic realm="ims.mnc001.mcc001.3gppnetwork.org"`},
				{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`},
				{Name: "Security-Server", Value: `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=5062;port-s=5063;prot=esp;spi-c=0000000333;spi-s=0000000444`},
			},
			wantAlg: security.AlgorithmAKAv1MD5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{AuthAlgorithm: tt.wantAlg}, newTCPTransport(5062, 5060), stubCard{})
			resp := newResponse(svc.buildRegister(nil, nil), 401, "Unauthorized", tt.headers...)

			challenge, err := svc.applyRegisterChallenge(resp)
			if err != nil {
				t.Fatalf("applyRegisterChallenge() error = %v", err)
			}
			if challenge.Algorithm != tt.wantAlg {
				t.Fatalf("challenge algorithm = %q, want %q", challenge.Algorithm, tt.wantAlg)
			}
		})
	}
}

func TestRegisterHandlesProxyAuthenticationChallenge(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			if got := req.Header("Authorization"); got == "" {
				t.Fatal("initial Authorization = empty")
			}
			transport.queue(newResponse(req, sipStatusProxyAuthenticationRequired, "Proxy Authentication Required",
				sip.Header{Name: "Proxy-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`},
				sip.Header{Name: "Security-Server", Value: `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=5062;port-s=5063;prot=esp;spi-c=0000000333;spi-s=0000000444`},
			))
		case 2:
			if got := req.Header("Authorization"); got != "" {
				t.Fatalf("Authorization = %q, want empty after 407", got)
			}
			if got := req.Header("Proxy-Authorization"); !strings.Contains(got, `nonce="`+testNonce+`"`) {
				t.Fatalf("Proxy-Authorization = %q, want nonce %q", got, testNonce)
			}
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"}))
		default:
			t.Fatalf("unexpected REGISTER write %d", countWrites(transport))
		}
	}

	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
}

func TestBuildRegisterUsesSpecDefaultExpires(t *testing.T) {
	svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})

	msg := svc.buildRegister(nil, nil)
	if got := msg.Header("Expires"); got != "600000" {
		t.Fatalf("Expires = %q, want 600000", got)
	}
}

func TestBuildRegisterAuthorizationIntegrityProtected(t *testing.T) {
	svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})

	initial := svc.buildRegister(nil, nil)
	if got := initial.Header("Authorization"); !strings.Contains(got, "integrity-protected=no") {
		t.Fatalf("initial Authorization = %q, want integrity-protected=no", got)
	}

	auth, err := svc.buildRegisterAuthorization(t.Context(), security.Challenge{
		Realm:     "ims.mnc001.mcc001.3gppnetwork.org",
		Nonce:     testNonce,
		Algorithm: security.AlgorithmAKAv1MD5,
		QOP:       "auth",
		Opaque:    "test-opaque",
	})
	if err != nil {
		t.Fatalf("buildRegisterAuthorization() error = %v", err)
	}
	protected := svc.buildRegister(auth, nil)
	if got := protected.Header("Authorization"); !strings.Contains(got, "integrity-protected=yes") {
		t.Fatalf("protected Authorization = %q, want integrity-protected=yes", got)
	}
	if got := protected.Header("Authorization"); !strings.Contains(got, `opaque="test-opaque"`) {
		t.Fatalf("protected Authorization = %q, want opaque", got)
	}
}

func TestRegisterUsesChallengeRealm(t *testing.T) {
	tests := []struct {
		name           string
		homeDomain     string
		challengeRealm string
	}{
		{
			name:           "challenge can differ from home domain",
			homeDomain:     "ims.mnc002.mcc460.3gppnetwork.org",
			challengeRealm: "ims.mnc000.mcc460.3gppnetwork.org",
		},
		{
			name:           "challenge can match home domain",
			homeDomain:     "ims.mnc001.mcc001.3gppnetwork.org",
			challengeRealm: "ims.mnc001.mcc001.3gppnetwork.org",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{HomeDomain: tt.homeDomain}, newUDPTransport(5062, 5060), stubCard{})
			initial := svc.buildRegister(nil, nil)
			if got := digestTestDirective(t, initial.Header("Authorization"), "realm"); got != tt.homeDomain {
				t.Fatalf("bootstrap realm = %q, want home domain %q", got, tt.homeDomain)
			}

			resp := newResponse(initial, sipStatusUnauthorized, "Unauthorized",
				sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="` + tt.challengeRealm + `",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`},
				sip.Header{Name: "Security-Server", Value: `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=4062;port-s=4060;prot=esp;spi-c=0000001111;spi-s=0000002222`},
			)
			challenge, err := svc.applyRegisterChallenge(resp)
			if err != nil {
				t.Fatalf("applyRegisterChallenge() error = %v", err)
			}
			auth, err := svc.buildRegisterAuthorization(t.Context(), challenge)
			if err != nil {
				t.Fatalf("buildRegisterAuthorization() error = %v", err)
			}
			protected := svc.buildRegister(auth, nil)
			if got := digestTestDirective(t, protected.Header("Authorization"), "realm"); got != tt.challengeRealm {
				t.Fatalf("protected realm = %q, want challenge realm %q", got, tt.challengeRealm)
			}
		})
	}
}

func TestBuildRegisterAKAv2MD5BootstrapUsesIPSecSecurityAgreement(t *testing.T) {
	svc := newTestService(t, Config{AuthAlgorithm: security.AlgorithmAKAv2MD5}, newUDPTransport(5062, 5060), stubCard{})

	msg := svc.buildRegister(nil, nil)
	auth := msg.Header("Authorization")
	if !strings.Contains(auth, "algorithm=AKAv2-MD5") {
		t.Fatalf("Authorization = %q, want AKAv2-MD5", auth)
	}
	if !strings.Contains(auth, "integrity-protected=no") {
		t.Fatalf("Authorization = %q, want integrity-protected=no", auth)
	}
	var clients security.Params
	if err := clients.UnmarshalText([]byte(msg.Header("Security-Client"))); err != nil {
		t.Fatalf("parsing Security-Client: %v", err)
	}
	wantClients := []struct {
		alg, ealg, mode string
	}{
		{alg: "hmac-sha-1-96", ealg: "null", mode: "trans"},
		{alg: "hmac-sha-1-96", ealg: "null", mode: "UDP-enc-tun"},
		{alg: "hmac-sha-1-96", ealg: "aes-cbc", mode: "trans"},
		{alg: "hmac-sha-1-96", ealg: "aes-cbc", mode: "UDP-enc-tun"},
	}
	if len(clients) != len(wantClients) {
		t.Fatalf("Security-Client count = %d, want %d", len(clients), len(wantClients))
	}
	for i, want := range wantClients {
		if clients[i].Alg != want.alg || clients[i].EAlg != want.ealg || clients[i].Mod != want.mode {
			t.Fatalf("Security-Client[%d] = %s/%s/%s, want %s/%s/%s", i, clients[i].Alg, clients[i].EAlg, clients[i].Mod, want.alg, want.ealg, want.mode)
		}
	}
	if got := msg.Header("Require"); got != "sec-agree" {
		t.Fatalf("Require = %q, want sec-agree", got)
	}
	if got := msg.Header("Proxy-Require"); got != "sec-agree" {
		t.Fatalf("Proxy-Require = %q, want sec-agree", got)
	}
}

func TestBuildRegisterUsesConfiguredIPSecCapabilities(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want []security.Param
	}{
		{
			name: "China Unicom legacy SBC",
			cfg: Config{
				IPSecIntegrityAlgorithms:  []string{"hmac-sha-1-96"},
				IPSecEncryptionAlgorithms: []string{"null", "aes-cbc"},
				IPSecModes:                []string{"trans"},
			},
			want: []security.Param{
				{Alg: "hmac-sha-1-96", EAlg: "null", Mod: "trans"},
				{Alg: "hmac-sha-1-96", EAlg: "aes-cbc", Mod: "trans"},
			},
		},
		{
			name: "expanded carrier capabilities",
			cfg: Config{
				IPSecIntegrityAlgorithms:  []string{"hmac-md5-96", "hmac-sha-1-96"},
				IPSecEncryptionAlgorithms: []string{"null", "aes-cbc"},
				IPSecModes:                []string{"trans", "UDP-enc-tun"},
			},
			want: []security.Param{
				{Alg: "hmac-md5-96", EAlg: "null", Mod: "trans"},
				{Alg: "hmac-md5-96", EAlg: "null", Mod: "UDP-enc-tun"},
				{Alg: "hmac-md5-96", EAlg: "aes-cbc", Mod: "trans"},
				{Alg: "hmac-md5-96", EAlg: "aes-cbc", Mod: "UDP-enc-tun"},
				{Alg: "hmac-sha-1-96", EAlg: "null", Mod: "trans"},
				{Alg: "hmac-sha-1-96", EAlg: "null", Mod: "UDP-enc-tun"},
				{Alg: "hmac-sha-1-96", EAlg: "aes-cbc", Mod: "trans"},
				{Alg: "hmac-sha-1-96", EAlg: "aes-cbc", Mod: "UDP-enc-tun"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, tt.cfg, newUDPTransport(5062, 5060), stubCard{})
			msg := svc.buildRegister(nil, nil)
			var got security.Params
			if err := got.UnmarshalText([]byte(msg.Header("Security-Client"))); err != nil {
				t.Fatalf("parsing Security-Client: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("Security-Client count = %d, want %d", len(got), len(tt.want))
			}
			for i, want := range tt.want {
				if got[i].Alg != want.Alg || got[i].EAlg != want.EAlg || got[i].Mod != want.Mod {
					t.Fatalf("Security-Client[%d] = %s/%s/%s, want %s/%s/%s", i, got[i].Alg, got[i].EAlg, got[i].Mod, want.Alg, want.EAlg, want.Mod)
				}
			}
		})
	}
}

func TestNormalizeConfigRejectsAKAv2SHA256WithoutTLSTransport(t *testing.T) {
	_, err := normalizeConfig(withTestIPSecAlgorithms(Config{AuthAlgorithm: security.AlgorithmAKAv2SHA256}))
	if err == nil {
		t.Fatal("normalizeConfig() error = nil, want AKAv2-SHA-256 TLS transport error")
	}
	if !strings.Contains(err.Error(), "AKAv2-SHA-256 requires TLS SIP transport") {
		t.Fatalf("normalizeConfig() error = %v, want TLS transport error", err)
	}
}

func TestNormalizeConfigRequiresIPSecAlgorithms(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{
			name:    "integrity algorithms",
			cfg:     Config{IPSecEncryptionAlgorithms: []string{"null"}},
			wantErr: "IPsec integrity algorithms are required",
		},
		{
			name:    "encryption algorithms",
			cfg:     Config{IPSecIntegrityAlgorithms: []string{"hmac-sha-1-96"}},
			wantErr: "IPsec encryption algorithms are required",
		},
		{
			name: "compatible algorithm pair",
			cfg: Config{
				IPSecIntegrityAlgorithms:  []string{"aes-gmac-us"},
				IPSecEncryptionAlgorithms: []string{"aes-gcm-us"},
				IPSecModes:                []string{"trans", "UDP-enc-tun"},
			},
			wantErr: "no compatible pair",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := normalizeConfig(tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("normalizeConfig() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestNormalizeConfigRejectsInvalidIMEI(t *testing.T) {
	tests := []struct {
		name string
		imei string
	}{
		{name: "too short", imei: "12345678901234"},
		{name: "too long", imei: "1234567890123456"},
		{name: "non-decimal digit", imei: "12345678901234x"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := normalizeConfig(withTestIPSecAlgorithms(Config{IMEI: tt.imei}))
			if err == nil || !strings.Contains(err.Error(), "imei must contain exactly 15 decimal digits") {
				t.Fatalf("normalizeConfig() error = %v, want invalid IMEI error", err)
			}
		})
	}
}

func TestApplyRegisterChallengeRejectsAKAv2SHA256WithoutSecurityServerTLS(t *testing.T) {
	tests := []struct {
		name    string
		headers []sip.Header
		want    string
	}{
		{
			name: "missing security server",
			headers: []sip.Header{
				{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv2-SHA-256,qop="auth"`},
			},
			want: "requires tls security mechanism",
		},
		{
			name: "tls advertised but unsupported locally",
			headers: []sip.Header{
				{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv2-SHA-256,qop="auth"`},
				{Name: "Security-Server", Value: `tls;q=1.0`},
			},
			want: "over TLS is not supported",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newTCPTransport(5062, 5060), stubCard{})

			_, err := svc.applyRegisterChallenge(newResponse(svc.buildRegister(nil, nil), 401, "Unauthorized", tt.headers...))
			if err == nil {
				t.Fatal("applyRegisterChallenge() error = nil, want AKAv2-SHA-256 rejection")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("applyRegisterChallenge() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRegisterRetriesInitialChallengeWithInvalidSecurityServer(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	var firstCallID string
	var retriedCallID string

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			firstCallID = req.Header("Call-ID")
			transport.queue(newResponse(req, 401, "Unauthorized",
				sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`},
			))
		case 2:
			retriedCallID = req.Header("Call-ID")
			if retriedCallID == "" || retriedCallID == firstCallID {
				t.Fatalf("retried Call-ID = %q, want new value different from %q", retriedCallID, firstCallID)
			}
			if got := req.Header("CSeq"); got != "1 REGISTER" {
				t.Fatalf("retried CSeq = %q, want 1 REGISTER", got)
			}
			transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 4062))
		case 3:
			if got := req.Header("Call-ID"); got != retriedCallID {
				t.Fatalf("authenticated Call-ID = %q, want retried %q", got, retriedCallID)
			}
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"}))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if got := countWrites(transport); got != 3 {
		t.Fatalf("write count = %d, want initial retry plus authenticated REGISTER", got)
	}
}

func TestRegisterTreatsTransportFailureAsInitialRegistrationRequired(t *testing.T) {
	tests := []struct {
		name      string
		transport *stubTransport
	}{
		{"TCP fatal transport error", newTCPTransport(5062, 5060)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cause := errors.New("transport connection lost")
			tt.transport.writeErr = cause
			svc := newTestService(t, Config{}, tt.transport, stubCard{})
			closeRegistrarAfterTest(t, svc)
			err := svc.Register(t.Context())
			if !errors.Is(err, cause) {
				t.Fatalf("Register() error = %v, want %v", err, cause)
			}
			_, ok := errors.AsType[*initialRegistrationRequired](err)
			if !ok {
				t.Fatalf("Register() error = %v, want initial registration required", err)
			}
		})
	}
}

func TestRegisterSynchronizationFailureSendsAUTSAndContinues(t *testing.T) {
	auts := []byte{0x33, 0xd5, 0x8d, 0x39, 0x61, 0x9c, 0x21, 0x33, 0x67, 0xe3, 0x76, 0x11, 0x53, 0x15}
	nextNonce := base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{0x03}, 16), bytes.Repeat([]byte{0x04}, 16)...))
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, &sequenceAKACard{
		results: []usim.AKAResult{
			{AUTS: auts},
			{
				RES: []byte("password"),
				CK:  []byte("client-test-ck"),
				IK:  []byte("client-test-ik"),
			},
		},
	})
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 4062))
		case 2:
			auth := req.Header("Authorization")
			if !strings.Contains(auth, `response=""`) {
				t.Fatalf("synchronization failure Authorization = %q, want empty response", auth)
			}
			if !strings.Contains(auth, `auts="`+base64.StdEncoding.EncodeToString(auts)+`"`) {
				t.Fatalf("synchronization failure Authorization = %q, want auts", auth)
			}
			if !strings.Contains(auth, `opaque="test-opaque"`) {
				t.Fatalf("synchronization failure Authorization = %q, want opaque", auth)
			}
			transport.queue(newUnauthorizedRegisterResponse(req, nextNonce, 4062))
		case 3:
			auth := req.Header("Authorization")
			if strings.Contains(auth, "auts=") {
				t.Fatalf("resynchronized Authorization = %q, want no auts", auth)
			}
			if strings.Contains(auth, `response=""`) {
				t.Fatalf("resynchronized Authorization = %q, want AKA response", auth)
			}
			transport.queue(newResponse(req, 200, "OK"))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if got := countWrites(transport); got != 3 {
		t.Fatalf("write count = %d, want synchronization failure and retry flow", got)
	}
}

func TestRegisterSynchronizationFailureRetryAfter(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, &sequenceAKACard{
		results: []usim.AKAResult{{AUTS: make([]byte, 14)}},
	})
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if countWrites(transport) == 1 {
			transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 4062))
			return
		}
		transport.queue(newResponse(req, 503, "Service Unavailable", sip.Header{Name: "Retry-After", Value: "120"}))
	}

	err := svc.Register(t.Context())
	if delay, ok := RetryAfterDelay(err); !ok || delay != 120*time.Second || InitialRegistrationRequired(err) {
		t.Fatalf("Register() = %v, delay %v, want 120s without initial registration", err, delay)
	}
}

func TestBuildRegisterViaIncludesRFC6223Keep(t *testing.T) {
	tests := []struct {
		name      string
		transport *stubTransport
		wantKeep  bool
	}{
		{name: "udp adds keep", transport: newUDPTransport(5062, 5060), wantKeep: true},
		{name: "tcp adds keep", transport: newTCPTransport(5062, 5060), wantKeep: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, tt.transport, stubCard{})
			msg := svc.buildRegister(nil, nil)
			via := msg.Header("Via")
			if strings.Contains(via, ";keep") != tt.wantKeep {
				t.Fatalf("Via = %q, want keep=%t", via, tt.wantKeep)
			}
		})
	}
}
func TestRegisterAppliesChallengeAndSuccessState(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			transport.queue(newUnauthorizedRegisterResponse(req, "AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI=", 0))
		case 2:
			transport.queue(newResponse(req, 200, "OK",
				sip.Header{Name: "Authentication-Info", Value: authenticationInfoForRequest(t, req, testNonce)},
				sip.Header{Name: "P-Associated-URI", Value: "<tel:+15551234567>"},
				sip.Header{Name: "Service-Route", Value: "<sip:pcscf.example.com;lr>"},
				sip.Header{Name: "Expires", Value: "600"},
			))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	state := svc.State()
	if !state.Registered {
		t.Fatal("Registered = false, want true")
	}
	if state.TelPublicID != "tel:+15551234567" {
		t.Fatalf("TelPublicID = %q, want tel:+15551234567", state.TelPublicID)
	}
	if len(state.ServiceRoutes) != 1 || state.ServiceRoutes[0] != "<sip:pcscf.example.com;lr>" {
		t.Fatalf("ServiceRoutes = %v", state.ServiceRoutes)
	}
	if len(state.Flow.ServiceRoutes) != 1 || state.Flow.ServiceRoutes[0] != "<sip:pcscf.example.com;lr>" {
		t.Fatalf("Flow.ServiceRoutes = %v", state.Flow.ServiceRoutes)
	}
	if state.RegisterExpires != 10*time.Minute {
		t.Fatalf("RegisterExpires = %v, want %v", state.RegisterExpires, 10*time.Minute)
	}
}

func TestRegisterRequiresInitialRegistrationOnInitialRetryStatus(t *testing.T) {
	tests := []struct {
		name   string
		status int
		reason string
	}{
		{name: "forbidden", status: 403, reason: "Forbidden"},
		{name: "timeout", status: 408, reason: "Request Timeout"},
		{name: "server error", status: 500, reason: "Server Internal Error"},
		{name: "gateway timeout", status: 504, reason: "Server Time-out"},
		{name: "busy everywhere", status: 600, reason: "Busy Everywhere"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				transport.queue(newResponse(req, tt.status, tt.reason))
			}

			err := svc.Register(t.Context())
			if err == nil {
				t.Fatal("Register() error = nil, want initial registration required")
			}
			if !errors.Is(err, errInitialRegistrationNeeded) {
				t.Fatalf("Register() error = %v, want %v", err, errInitialRegistrationNeeded)
			}
			if got := countWrites(transport); got != 1 {
				t.Fatalf("write count = %d, want first REGISTER only", got)
			}
		})
	}
}

func TestRegisterRequiresInitialRegistrationOnProtectedRetryStatus(t *testing.T) {
	tests := []struct {
		name   string
		status int
		reason string
	}{
		{name: "forbidden", status: 403, reason: "Forbidden"},
		{name: "timeout", status: 408, reason: "Request Timeout"},
		{name: "server error", status: 500, reason: "Server Internal Error"},
		{name: "gateway timeout", status: 504, reason: "Server Time-out"},
		{name: "busy everywhere", status: 600, reason: "Busy Everywhere"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				switch countWrites(transport) {
				case 1:
					transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 0))
				case 2:
					transport.queue(newResponse(req, tt.status, tt.reason))
				default:
					t.Fatalf("unexpected write count %d", countWrites(transport))
				}
			}

			err := svc.Register(t.Context())
			if err == nil {
				t.Fatal("Register() error = nil, want initial registration required")
			}
			if !errors.Is(err, errInitialRegistrationNeeded) {
				t.Fatalf("Register() error = %v, want %v", err, errInitialRegistrationNeeded)
			}
			if got := countWrites(transport); got != 2 {
				t.Fatalf("write count = %d, want challenge and protected REGISTER", got)
			}
		})
	}
}

func TestRegisterInitialRegistrationErrorCarriesRetryAfter(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		reason     string
		retryAfter string
		want       time.Duration
	}{
		{name: "server error seconds", status: 500, reason: "Server Internal Error", retryAfter: "120", want: 120 * time.Second},
		{name: "service unavailable with duration parameter", status: 503, reason: "Service Unavailable", retryAfter: "180;duration=3600", want: 180 * time.Second},
		{name: "busy with comment", status: 600, reason: "Busy Everywhere", retryAfter: "240 (retry later)", want: 240 * time.Second},
		{name: "malformed retry after is ignored", status: 500, reason: "Server Internal Error", retryAfter: "soon"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				transport.queue(newResponse(req, tt.status, tt.reason, sip.Header{Name: "Retry-After", Value: tt.retryAfter}))
			}

			err := svc.Register(t.Context())
			if err == nil {
				t.Fatal("Register() error = nil, want initial registration required")
			}
			if !errors.Is(err, errInitialRegistrationNeeded) {
				t.Fatalf("Register() error = %v, want %v", err, errInitialRegistrationNeeded)
			}
			got, ok := InitialRegistrationRetryAfter(err)
			if tt.want == 0 {
				if ok {
					t.Fatalf("InitialRegistrationRetryAfter() = %v, true; want false", got)
				}
				return
			}
			if !ok || got != tt.want {
				t.Fatalf("InitialRegistrationRetryAfter() = %v, %v; want %v, true", got, ok, tt.want)
			}
		})
	}
}

func TestRegisterRejectsInvalidAuthenticationInfoRspauth(t *testing.T) {
	tests := []struct {
		name string
		info string
	}{
		{
			name: "rspauth mismatch",
			info: `rspauth="00000000000000000000000000000000"`,
		},
		{
			name: "nextnonce without required qop fields",
			info: `nextnonce="` + testNonce + `"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				switch countWrites(transport) {
				case 1:
					transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 0))
				case 2:
					transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Authentication-Info", Value: tt.info}))
				default:
					t.Fatalf("unexpected write count %d", countWrites(transport))
				}
			}

			err := svc.Register(t.Context())
			if err == nil {
				t.Fatal("Register() error = nil, want rspauth error")
			}
			if !strings.Contains(err.Error(), "authentication-info") {
				t.Fatalf("Register() error = %v, want authentication-info error", err)
			}
			if svc.State().Registered {
				t.Fatal("Registered = true, want false")
			}
		})
	}
}

func TestRegisterRequiresPCSCFReselectionOnUseProxy(t *testing.T) {
	tests := []struct {
		name      string
		protected bool
	}{
		{name: "initial register", protected: false},
		{name: "protected register", protected: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				if !tt.protected {
					transport.queue(newResponse(req, sipStatusUseProxy, "Use Proxy"))
					return
				}
				switch countWrites(transport) {
				case 1:
					transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 0))
				case 2:
					transport.queue(newResponse(req, sipStatusUseProxy, "Use Proxy"))
				default:
					t.Fatalf("unexpected write count %d", countWrites(transport))
				}
			}

			err := svc.Register(t.Context())
			if err == nil {
				t.Fatal("Register() error = nil, want P-CSCF reselection")
			}
			if !PCSCFReselectionRequired(err) {
				t.Fatalf("PCSCFReselectionRequired() = false for %v", err)
			}
			wantWrites := 1
			if tt.protected {
				wantWrites = 2
			}
			if got := countWrites(transport); got != wantWrites {
				t.Fatalf("write count = %d, want %d", got, wantWrites)
			}
		})
	}
}

func TestRegisterInitialRegistrationRequiredStatusClasses(t *testing.T) {
	tests := []struct {
		name   string
		status int
		reason string
	}{
		{name: "client error", status: 403, reason: "Forbidden"},
		{name: "server error", status: 500, reason: "Server Internal Error"},
		{name: "global failure", status: 600, reason: "Busy Everywhere"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				transport.queue(newResponse(req, tt.status, tt.reason))
			}

			err := svc.Register(t.Context())
			if err == nil {
				t.Fatal("Register() error = nil, want initial registration required")
			}
			if !InitialRegistrationRequired(err) {
				t.Fatalf("InitialRegistrationRequired() = false for %v", err)
			}
			if _, ok := InitialRegistrationRetryAfter(err); ok {
				t.Fatal("InitialRegistrationRetryAfter() ok = true, want false")
			}
		})
	}
}

func TestInitialRegistrationRequiredRejectsUnrelatedErrors(t *testing.T) {
	if InitialRegistrationRequired(errors.New("transport closed")) {
		t.Fatal("InitialRegistrationRequired() = true, want false")
	}
	if _, ok := InitialRegistrationRetryAfter(errors.New("transport closed")); ok {
		t.Fatal("InitialRegistrationRetryAfter() ok = true, want false")
	}
	if _, ok := RetryAfterDelay(errors.New("transport closed")); ok {
		t.Fatal("RetryAfterDelay() ok = true, want false")
	}
}

func TestRegisterStoresAssociatedURIsAndExpires(t *testing.T) {
	tests := []struct {
		name       string
		headersFor func(sip.Message) []sip.Header
		checkState func(*testing.T, State)
	}{
		{
			name: "keeps first associated uri as default public identity",
			headersFor: func(sip.Message) []sip.Header {
				return []sip.Header{
					{Name: "P-Associated-URI", Value: "<sip:alice@example.com>,<tel:+15551234567>"},
				}
			},
			checkState: func(t *testing.T, state State) {
				t.Helper()
				if state.DefaultPublicID != "sip:alice@example.com" {
					t.Fatalf("DefaultPublicID = %q, want sip:alice@example.com", state.DefaultPublicID)
				}
				if state.SIPPublicID != "sip:alice@example.com" {
					t.Fatalf("SIPPublicID = %q, want sip:alice@example.com", state.SIPPublicID)
				}
				if state.TelPublicID != "tel:+15551234567" {
					t.Fatalf("TelPublicID = %q, want tel:+15551234567", state.TelPublicID)
				}
			},
		},
		{
			name: "keeps sip alias when tel uri is first",
			headersFor: func(sip.Message) []sip.Header {
				return []sip.Header{
					{Name: "P-Associated-URI", Value: "<tel:+15551234567>,<sip:+15551234567@example.com;user=phone>"},
				}
			},
			checkState: func(t *testing.T, state State) {
				t.Helper()
				if state.DefaultPublicID != "tel:+15551234567" {
					t.Fatalf("DefaultPublicID = %q, want tel:+15551234567", state.DefaultPublicID)
				}
				if state.SIPPublicID != "sip:+15551234567@example.com;user=phone" {
					t.Fatalf("SIPPublicID = %q, want sip:+15551234567@example.com;user=phone", state.SIPPublicID)
				}
				if state.TelPublicID != "tel:+15551234567" {
					t.Fatalf("TelPublicID = %q, want tel:+15551234567", state.TelPublicID)
				}
			},
		},
		{
			name: "prefers matching contact expires over top level expires",
			headersFor: func(req sip.Message) []sip.Header {
				return []sip.Header{
					{Name: "Contact", Value: req.Header("Contact") + `;expires=120`},
					{Name: "Expires", Value: "600"},
				}
			},
			checkState: func(t *testing.T, state State) {
				t.Helper()
				if state.RegisterExpires != 2*time.Minute {
					t.Fatalf("RegisterExpires = %v, want %v", state.RegisterExpires, 2*time.Minute)
				}
			},
		},
		{
			name: "matches registrar response that omits transport",
			headersFor: func(req sip.Message) []sip.Header {
				contact := strings.Replace(req.Header("Contact"), ";transport=tcp", "", 1)
				return []sip.Header{
					{Name: "Contact", Value: contact + `;expires=1800`},
					{Name: "Expires", Value: "600"},
				}
			},
			checkState: func(t *testing.T, state State) {
				t.Helper()
				if state.RegisterExpires != 30*time.Minute {
					t.Fatalf("RegisterExpires = %v, want %v", state.RegisterExpires, 30*time.Minute)
				}
			},
		},
		{
			name: "uses top level expires for own contact without lifetime",
			headersFor: func(req sip.Message) []sip.Header {
				uri, params := sip.AddressURIAndParams(req.Header("Contact"))
				at := strings.IndexByte(uri, '@')
				if at < 0 {
					return []sip.Header{{Name: "Expires", Value: "600"}}
				}
				contact := "sip:another-user" + uri[at:] + params
				return []sip.Header{
					{Name: "Contact", Value: contact + `;expires=1800`},
					{Name: "Contact", Value: req.Header("Contact")},
					{Name: "Expires", Value: "600"},
				}
			},
			checkState: func(t *testing.T, state State) {
				t.Helper()
				if state.RegisterExpires != 10*time.Minute {
					t.Fatalf("RegisterExpires = %v, want %v", state.RegisterExpires, 10*time.Minute)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				switch countWrites(transport) {
				case 1:
					transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 0))
				case 2:
					transport.queue(newResponse(req, 200, "OK", tt.headersFor(req)...))
				default:
					t.Fatalf("unexpected write count %d", countWrites(transport))
				}
			}

			if err := svc.Register(t.Context()); err != nil {
				t.Fatalf("Register() error = %v", err)
			}

			tt.checkState(t, svc.State())
		})
	}
}

func TestRegisterRetries423MinExpires(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{RegisterExpires: time.Minute}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			transport.queue(newResponse(req, 423, "Interval Too Brief", sip.Header{Name: "Min-Expires", Value: "300"}))
		case 2:
			if got := req.Header("Expires"); got != "300" {
				t.Fatalf("retry Expires = %q, want 300", got)
			}
			transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 0))
		case 3:
			transport.queue(newResponse(req, 200, "OK"))
		}
	}

	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
}

func TestRegisterHandlesRechallenge401(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	firstNonce := "AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI="
	secondNonce := "AgICAgICAgICAgICAgICAQMDAwMDAwMDAwMDAwMDAwM="
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			transport.queue(newUnauthorizedRegisterResponse(req, firstNonce, 0))
		case 2:
			if got := req.Header("Authorization"); !strings.Contains(got, `nonce="`+firstNonce+`"`) {
				t.Fatalf("Authorization = %q, want first nonce", got)
			}
			transport.queue(newUnauthorizedRegisterResponse(req, secondNonce, 0))
		case 3:
			if got := req.Header("Authorization"); !strings.Contains(got, `nonce="`+secondNonce+`"`) {
				t.Fatalf("Authorization = %q, want second nonce", got)
			}
			transport.queue(newResponse(req, 200, "OK"))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if !svc.State().Registered {
		t.Fatal("Registered = false, want true")
	}
}

func TestRegisterKeepsUDPResponseTransportForTCPFlow(t *testing.T) {
	initial := newTCPTransport(5062, 5060)
	outboundTCP := newTCPTransport(10553, 6000)
	inboundTCP := newTCPTransport(28789, 32813)
	inboundUDP := newUDPTransport(28789, 32813)
	responseUDP := newUDPTransport(10553, 6000)

	var responseCfg session.SecureUDPConfig
	dialUDPCount := 0
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return outboundTCP, nil
		},
		DialSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			dialUDPCount++
			responseCfg = cfg
			return responseUDP, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return inboundTCP, nil
		},
		ListenSecureUDP: func(ctx context.Context, cfg session.SecureUDPConfig) (session.Transport, error) {
			return inboundUDP, nil
		},
	}, initial, stubCard{})

	initial.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		initial.queue(newUnauthorizedRegisterResponse(req, testNonce, 32813))
	}
	outboundTCP.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		outboundTCP.queue(newResponse(req, 200, "OK", sip.Header{Name: "Authentication-Info", Value: authenticationInfoForRequest(t, req, testNonce)}))
	}

	if err := svc.Register(t.Context()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if dialUDPCount != 1 {
		t.Fatalf("DialSecureUDP calls = %d, want 1", dialUDPCount)
	}
	flow := svc.CurrentFlow()
	if responseCfg.LocalPort != flow.SecurityClient.PortC {
		t.Fatalf("response local port = %d, want UE protected client port %d", responseCfg.LocalPort, flow.SecurityClient.PortC)
	}
	if responseCfg.RemotePort != flow.SecurityVerify.PortS {
		t.Fatalf("response remote port = %d, want P-CSCF protected server port %d", responseCfg.RemotePort, flow.SecurityVerify.PortS)
	}
	if responseCfg.OutboundSPI != flow.SecurityVerify.SPIS || responseCfg.InboundSPI != flow.SecurityClient.SPIC {
		t.Fatalf("response SPIs = outbound %d inbound %d, want %d/%d", responseCfg.OutboundSPI, responseCfg.InboundSPI, flow.SecurityVerify.SPIS, flow.SecurityClient.SPIC)
	}
	svc.mu.Lock()
	responseAttachments := len(svc.secureResponseAttachments)
	svc.mu.Unlock()
	if responseAttachments != 2 {
		t.Fatalf("secure response attachments = %d, want 2", responseAttachments)
	}
	msg := sip.NewRequest("MESSAGE", "sip:user@example.net")
	msg.Headers.Add("Via", "SIP/2.0/UDP 127.0.0.1:6000;branch=z9hG4bK-submit-report")
	msg.Headers.Add("Call-ID", "submit-report-call")
	msg.Headers.Add("From", "<sip:one.att.net>;tag=network")
	msg.Headers.Add("To", "<sip:user@example.net>")
	msg.Headers.Add("CSeq", "1 MESSAGE")
	req := session.Request{Message: msg, Transport: inboundUDP, PeerAddr: inboundUDP.RemoteAddr()}
	if err := svc.sess.WriteStatus(t.Context(), req, 200, "OK"); err != nil {
		t.Fatalf("WriteStatus() error = %v", err)
	}
	if got := countWrites(inboundUDP); got != 0 {
		t.Fatalf("inbound UDP writes = %d, want 0", got)
	}
	if got := countWrites(responseUDP); got != 1 {
		t.Fatalf("response UDP writes = %d, want 1", got)
	}
}
func TestRefreshUsesAuthenticationInfoNextNonce(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	registerService(t, svc, transport)

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if !bytes.Contains([]byte(req.Header("Authorization")), []byte(`nonce="`+testNonce+`"`)) {
			t.Fatalf("Authorization = %q, want next nonce", req.Header("Authorization"))
		}
		transport.queue(newResponse(req, 200, "OK"))
	}

	if err := svc.Refresh(t.Context()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
}

func TestRefreshRequiresInitialRegistrationOnRestartStatus(t *testing.T) {
	tests := []struct {
		name   string
		status int
		reason string
	}{
		{name: "forbidden", status: 403, reason: "Forbidden"},
		{name: "timeout", status: 408, reason: "Request Timeout"},
		{name: "server error", status: 500, reason: "Server Internal Error"},
		{name: "gateway timeout", status: 504, reason: "Server Time-out"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			registerService(t, svc, transport)

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				transport.queue(newResponse(req, tt.status, tt.reason))
			}

			err := svc.Refresh(t.Context())
			if err == nil {
				t.Fatal("Refresh() error = nil, want initial registration required")
			}
			if !errors.Is(err, errInitialRegistrationNeeded) {
				t.Fatalf("Refresh() error = %v, want %v", err, errInitialRegistrationNeeded)
			}
			if !strings.Contains(err.Error(), "initial registration required") {
				t.Fatalf("Refresh() error = %v, want initial registration required", err)
			}
			if got := countWrites(transport); got != 3 {
				t.Fatalf("write count = %d, want one refresh attempt after registration", got)
			}
		})
	}
}

func TestMaintainShortRegisterRetryAfter(t *testing.T) {
	tests := []struct {
		name, expires string
		cancel        bool
		wantRefreshes int
		wantElapsed   time.Duration
	}{
		{"subscription valid", "60", false, 2, 10 * time.Second},
		{"subscription expires during wait", "5", false, 1, 10 * time.Second},
		{"subscription already expired", "0", false, 1, 10 * time.Second},
		{"unknown subscription lifetime", "", false, 1, 0},
		{"stop while waiting", "60", true, 1, time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				transport := newTCPTransport(5062, 5060)
				svc := newTestService(t, Config{}, transport, stubCard{})
				defer svc.sess.Close()
				defer svc.Close()
				registerService(t, svc, transport)
				var refreshes int
				transport.onWrite = func(data []byte) {
					req := mustParseMessage(t, data)
					resp := newResponse(req, 200, "OK")
					if req.Method() == "SUBSCRIBE" {
						if tt.expires != "" {
							resp.Headers.Add("Expires", tt.expires)
						}
					} else {
						refreshes++
						if refreshes == 1 {
							resp = newResponse(req, 503, "Service Unavailable", sip.Header{Name: "Retry-After", Value: "10"})
						}
					}
					transport.queue(resp)
				}
				if err := svc.Subscribe(t.Context()); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tt.cancel {
					timer := time.AfterFunc(time.Second, cancel)
					defer timer.Stop()
				}
				start := time.Now()
				err := svc.maintainRegistration(ctx)
				if elapsed := time.Since(start); elapsed != tt.wantElapsed || refreshes != tt.wantRefreshes {
					t.Fatalf("elapsed=%v refreshes=%d err=%v", elapsed, refreshes, err)
				}
				switch {
				case tt.cancel:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("want cancellation, got %v", err)
					}
				case tt.expires == "5" || tt.expires == "0":
					if !InitialRegistrationRequired(err) {
						t.Fatalf("want initial registration, got %v", err)
					}
					if _, ok := RetryAfterDelay(err); ok {
						t.Fatal("elapsed Retry-After returned again")
					}
				case tt.expires == "":
					if delay, ok := RetryAfterDelay(err); !ok || delay != 10*time.Second {
						t.Fatalf("missing delay: %v", err)
					}
				default:
					if err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

func TestRefreshRetryAfter(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	registerService(t, svc, transport)
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		transport.queue(newResponse(req, 503, "Service Unavailable", sip.Header{Name: "Retry-After", Value: "10"}))
	}

	err := svc.Refresh(t.Context())
	if delay, ok := RetryAfterDelay(err); !ok || delay != 10*time.Second || InitialRegistrationRequired(err) {
		t.Fatalf("Refresh() = %v, delay %v, want 10s without initial registration", err, delay)
	}
	if resp, ok := errors.AsType[*sip.ResponseError](err); !ok || resp.StatusCode != 503 {
		t.Fatalf("Refresh() = %v, want SIP 503", err)
	}
}

func TestRefreshSynchronizationFailureResponse(t *testing.T) {
	for _, tt := range []struct {
		name     string
		status   int
		initial  bool
		reselect bool
	}{
		{"use proxy", 305, false, true},
		{"forbidden", 403, true, false},
		{"service unavailable", 503, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			card := &sequenceAKACard{}
			svc := newTestService(t, Config{}, transport, card)
			closeRegistrarAfterTest(t, svc)
			registerService(t, svc, transport)
			card.results = []usim.AKAResult{{AUTS: make([]byte, 14)}}
			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				switch countWrites(transport) {
				case 3:
					transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
				case 4:
					if !strings.Contains(req.Header("Authorization"), "auts=") {
						t.Fatal("expected an AUTS REGISTER")
					}
					transport.queue(newResponse(req, tt.status, tt.name, sip.Header{Name: "Retry-After", Value: "10"}))
				default:
					t.Fatal("unexpected REGISTER after AUTS response")
				}
			}
			err := svc.Refresh(t.Context())
			if resp, ok := errors.AsType[*sip.ResponseError](err); !ok || resp.StatusCode != tt.status {
				t.Fatalf("Refresh() = %v, want SIP %d", err, tt.status)
			}
			if delay, ok := RetryAfterDelay(err); !ok || delay != 10*time.Second {
				t.Errorf("RetryAfterDelay() = %v, %v, want 10s, true", delay, ok)
			}
			if got := InitialRegistrationRequired(err); got != tt.initial {
				t.Errorf("InitialRegistrationRequired() = %v, want %v", got, tt.initial)
			}
			if got := PCSCFReselectionRequired(err); got != tt.reselect {
				t.Errorf("PCSCFReselectionRequired() = %v, want %v", got, tt.reselect)
			}
		})
	}
}

func TestRefreshReauthenticationRequiresSecureDialer(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	sess, err := session.Open(session.Config{}, transport)
	if err != nil {
		t.Fatalf("session.Open() error = %v", err)
	}
	svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
	}

	err = svc.Refresh(t.Context())
	if err == nil {
		t.Fatal("Refresh() error = nil, want missing secure dialer")
	}
	if !strings.Contains(err.Error(), "TCP dialer is not configured") {
		t.Fatalf("Refresh() error = %v, want missing TCP dialer", err)
	}
}

func TestRefreshReauthenticationRequiresSecureInboundTransport(t *testing.T) {
	old := newTCPTransport(5062, 5060)
	nextOutbound := newTCPTransport(45000, 4060)
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextOutbound, nil
		},
	}, old, stubCard{})

	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}
	old.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		old.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
	}

	err := svc.Refresh(t.Context())
	if err == nil {
		t.Fatal("Refresh() error = nil, want missing secure inbound transport")
	}
	if !strings.Contains(err.Error(), "secure inbound transport is not configured") {
		t.Fatalf("Refresh() error = %v, want missing secure inbound transport", err)
	}
}

func TestRefreshReauthenticatesWithNewSecurityAssociation(t *testing.T) {
	old := newTCPTransport(5062, 5060)
	nextOutbound := newTCPTransport(45000, 4060)
	nextInbound := newTCPTransport(5063, 45000)

	var dialCfg session.SecureTCPConfig
	var listenCfg session.SecureTCPConfig
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			dialCfg = cfg
			return nextOutbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			listenCfg = cfg
			return nextInbound, nil
		},
	}, old, stubCard{})

	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}
	oldSecurityClient := svc.CurrentFlow().SecurityClient
	var challengedSecurityClient string

	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.sess.Run(runCtx)
	}()
	if err := svc.sess.WaitStarted(t.Context()); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}

	old.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if countWrites(old) != 1 {
			t.Fatalf("old write count = %d, want 1", countWrites(old))
		}
		challengedSecurityClient = req.Header("Security-Client")
		var offered security.Params
		if err := offered.UnmarshalText([]byte(challengedSecurityClient)); err != nil {
			t.Fatalf("parsing challenged Security-Client: %v", err)
		}
		if len(offered) == 0 || offered[0].PortC == oldSecurityClient.PortC || offered[0].SPIC == oldSecurityClient.SPIC || offered[0].SPIS == oldSecurityClient.SPIS {
			t.Fatalf("challenged Security-Client = %q, want new port-c and SPIs", challengedSecurityClient)
		}
		old.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
	}
	nextOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if countWrites(nextOutbound) > 1 {
			return
		}
		if req.Method() != "REGISTER" {
			t.Fatalf("new outbound method = %q, want REGISTER", req.Method())
		}
		if got := req.Header("Security-Verify"); !strings.Contains(got, "port-c=4600") {
			t.Fatalf("Security-Verify = %q, want new Security-Server", got)
		}
		if got := req.Header("Security-Client"); got != challengedSecurityClient {
			t.Fatalf("protected Security-Client = %q, want challenged value %q", got, challengedSecurityClient)
		}
		var securityClients security.Params
		if err := securityClients.UnmarshalText([]byte(req.Header("Security-Client"))); err != nil {
			t.Fatalf("parsing Security-Client: %v", err)
		}
		if len(securityClients) != 2 {
			t.Fatalf("Security-Client count = %d, want 2", len(securityClients))
		}
		if strings.Contains(req.Header("Security-Client"), "mod=UDP-enc-tun") {
			t.Fatalf("Security-Client = %q, want transport mode only", req.Header("Security-Client"))
		}
		securityClient := securityClients[0]
		if securityClient.PortS != oldSecurityClient.PortS {
			t.Fatalf("Security-Client port-s = %d, want unchanged protected server port %d", securityClient.PortS, oldSecurityClient.PortS)
		}
		if securityClient.PortC == oldSecurityClient.PortC {
			t.Fatalf("Security-Client port-c = %d, want changed protected client port", securityClient.PortC)
		}
		if securityClient.SPIC == oldSecurityClient.SPIC || securityClient.SPIS == oldSecurityClient.SPIS {
			t.Fatalf("Security-Client SPIs = (%d, %d), want changed from (%d, %d)", securityClient.SPIC, securityClient.SPIS, oldSecurityClient.SPIC, oldSecurityClient.SPIS)
		}
		nextInbound.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"}))
	}

	if err := svc.Refresh(t.Context()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if dialCfg.RemotePort != 4060 || listenCfg.RemotePort != 4600 {
		t.Fatalf("secure cfg remote ports = dial %d listen %d, want 4060 and 4600", dialCfg.RemotePort, listenCfg.RemotePort)
	}
	if dialCfg.LocalPort == oldSecurityClient.PortC {
		t.Fatalf("dial local port = %d, want changed UE protected client port", dialCfg.LocalPort)
	}
	if listenCfg.LocalPort != oldSecurityClient.PortS {
		t.Fatalf("listen local port = %d, want unchanged UE protected server port %d", listenCfg.LocalPort, oldSecurityClient.PortS)
	}
	if dialCfg.InboundSPI == oldSecurityClient.SPIC || listenCfg.InboundSPI == oldSecurityClient.SPIS {
		t.Fatalf("inbound SPIs = dial %d listen %d, want new UE SPIs", dialCfg.InboundSPI, listenCfg.InboundSPI)
	}
	if got := countWrites(nextOutbound); got != 1 {
		t.Fatalf("next outbound write count = %d, want 1", got)
	}
	if err := svc.sess.Send(t.Context(), svc.buildSubscribe()); err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	if got := countWrites(nextOutbound); got != 2 {
		t.Fatalf("next outbound write count after promote = %d, want 2", got)
	}
	nextInbound.queue(newInboundOptions("new-sa-active"))
	waitForCloseCount(t, old, 1)

	runCancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func TestRefreshReauthenticationCompletesBeforeSessionRun(t *testing.T) {
	old := newTCPTransport(5062, 5060)
	nextOutbound := newTCPTransport(45000, 4060)
	nextInbound := newTCPTransport(5063, 45000)
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextOutbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextInbound, nil
		},
	}, old, stubCard{})
	closeRegistrarAfterTest(t, svc)

	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}
	old.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		old.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
	}
	nextOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		nextInbound.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"}))
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := svc.Refresh(ctx); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if svc.sess.LocalAddr() != nextOutbound.LocalAddr() {
		t.Fatalf("LocalAddr() = %v, want promoted transport %v", svc.sess.LocalAddr(), nextOutbound.LocalAddr())
	}
	if got := closeCount(old); got != 0 {
		t.Fatalf("old closeCount = %d, want retained until a later new-SA message or expiry", got)
	}
}

func TestRefreshReauthenticationAcceptsTCPResponseOnOutboundSecurityAssociation(t *testing.T) {
	old := newTCPTransport(5062, 5060)
	nextOutbound := newTCPTransport(45000, 4060)
	nextInbound := newTCPTransport(5063, 45000)
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextOutbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextInbound, nil
		},
	}, old, stubCard{})

	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}

	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.sess.Run(runCtx)
	}()
	if err := svc.sess.WaitStarted(t.Context()); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}

	old.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		old.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
	}
	nextOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		nextOutbound.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"}))
	}

	if err := svc.Refresh(t.Context()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if svc.sess.LocalAddr() != nextOutbound.LocalAddr() {
		t.Fatalf("LocalAddr() = %v, want promoted transport %v", svc.sess.LocalAddr(), nextOutbound.LocalAddr())
	}

	runCancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func TestReauthResponseTransportsFollowProtectedFlowRules(t *testing.T) {
	tests := []struct {
		name     string
		outbound func(localPort, remotePort int) *stubTransport
		inbound  func(localPort, remotePort int) *stubTransport
		want     func(outbound, inbound *stubTransport) []session.Transport
	}{
		{
			name:     "tcp reuses UE established and protected server TCP connections",
			outbound: newTCPTransport,
			inbound:  newTCPTransport,
			want: func(outbound, inbound *stubTransport) []session.Transport {
				return []session.Transport{outbound, inbound}
			},
		},
		{
			name:     "udp receives on protected server UDP flow",
			outbound: newUDPTransport,
			inbound:  newUDPTransport,
			want: func(_, inbound *stubTransport) []session.Transport {
				return []session.Transport{inbound}
			},
		},
		{
			name:     "tcp ignores protected server UDP flow",
			outbound: newTCPTransport,
			inbound:  newUDPTransport,
			want: func(outbound, _ *stubTransport) []session.Transport {
				return []session.Transport{outbound}
			},
		},
		{
			name:     "udp ignores protected server TCP flow",
			outbound: newUDPTransport,
			inbound:  newTCPTransport,
			want: func(_, _ *stubTransport) []session.Transport {
				return nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outbound := tt.outbound(45000, 4060)
			inbound := tt.inbound(5063, 45000)
			got := reauthResponseTransports(outbound, []session.Transport{inbound})
			want := tt.want(outbound, inbound)
			if !slices.Equal(got, want) {
				t.Fatalf("reauthResponseTransports() = %v, want %v", got, want)
			}
		})
	}
}

func TestRefreshReauthenticationDrainsOldInboundSecurityAssociations(t *testing.T) {
	oldOutbound := newTCPTransport(5062, 4060)
	oldInbound := newTCPTransport(5063, 4060)
	nextOutbound := newTCPTransport(45000, 4060)
	nextInbound := newTCPTransport(5063, 45000)
	timers := session.TransactionTimers{
		T1: 100 * time.Millisecond,
		T2: 100 * time.Millisecond,
		T4: 100 * time.Millisecond,
		TB: 100 * time.Millisecond,
		TD: 100 * time.Millisecond,
		TF: 100 * time.Millisecond,
		TH: 100 * time.Millisecond,
		TJ: 100 * time.Millisecond,
	}
	sess, err := session.Open(session.Config{TransactionTimers: timers}, oldOutbound)
	if err != nil {
		t.Fatalf("session.Open() error = %v", err)
	}
	svc, err := New(withTestIPSecAlgorithms(Config{
		Logger: testLogger(),
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextOutbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextInbound, nil
		},
	}), sess, stubCard{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}
	oldInboundAttachment, err := sess.AddTransport(oldInbound)
	if err != nil {
		t.Fatalf("AddTransport(oldInbound) error = %v", err)
	}
	svc.replaceSecureServerAttachments([]session.Attachment{oldInboundAttachment})

	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- sess.Run(runCtx)
	}()
	if err := sess.WaitStarted(t.Context()); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}

	oldOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		oldOutbound.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
	}
	var reauthSuccess sip.Message
	nextOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		reauthSuccess = newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"})
		reauthSuccess.Headers.Set("Via", reauthSuccess.Header("Via")+";received=2001:db8::1;rport=4600")
		nextInbound.queue(reauthSuccess)
	}

	if err := svc.Refresh(t.Context()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if got := closeCount(oldOutbound); got != 0 {
		t.Fatalf("old outbound closeCount = %d, want retained before later new-SA message", got)
	}
	if got := closeCount(oldInbound); got != 0 {
		t.Fatalf("old inbound closeCount = %d, want retained before later new-SA message", got)
	}
	nextInbound.queue(reauthSuccess)
	time.Sleep(20 * time.Millisecond)
	if got := closeCount(oldOutbound); got != 0 {
		t.Fatalf("old outbound closeCount after SM12 retransmission = %d, want 0", got)
	}
	nextInbound.queue(newInboundOptions("new-sa-drain"))
	waitForCloseCount(t, oldOutbound, 1)
	waitForCloseCount(t, oldInbound, 1)
	if got := closeCount(nextInbound); got != 0 {
		t.Fatalf("next inbound closeCount = %d, want active new inbound SA", got)
	}

	runCancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func TestRefreshReauthenticationKeepsOldSAsUntilPendingTransactionCompletes(t *testing.T) {
	oldOutbound := newTCPTransport(5062, 4060)
	oldInbound := newTCPTransport(5063, 4060)
	nextOutbound := newTCPTransport(45000, 4060)
	nextInbound := newTCPTransport(5063, 45000)
	timers := session.TransactionTimers{
		T1: 500 * time.Millisecond,
		T2: 500 * time.Millisecond,
		T4: 500 * time.Millisecond,
		TB: 500 * time.Millisecond,
		TD: 500 * time.Millisecond,
		TF: 500 * time.Millisecond,
		TH: 500 * time.Millisecond,
		TJ: 500 * time.Millisecond,
	}
	sess, err := session.Open(session.Config{TransactionTimers: timers}, oldOutbound)
	if err != nil {
		t.Fatalf("session.Open() error = %v", err)
	}
	svc, err := New(withTestIPSecAlgorithms(Config{
		Logger: testLogger(),
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextOutbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextInbound, nil
		},
	}), sess, stubCard{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}
	oldInboundAttachment, err := sess.AddTransport(oldInbound)
	if err != nil {
		t.Fatalf("AddTransport(oldInbound) error = %v", err)
	}
	svc.replaceSecureServerAttachments([]session.Attachment{oldInboundAttachment})

	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- sess.Run(runCtx)
	}()
	if err := sess.WaitStarted(t.Context()); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}

	pending := sip.NewRequest("MESSAGE", "sip:ims.mnc001.mcc001.3gppnetwork.org")
	pending.Headers = sip.Headers{
		{Name: "Via", Value: "SIP/2.0/TCP 127.0.0.1:5062;branch=z9hG4bK-old-pending"},
		{Name: "From", Value: `<sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>;tag=old`},
		{Name: "To", Value: `<sip:ims.mnc001.mcc001.3gppnetwork.org>`},
		{Name: "Call-ID", Value: "old-pending"},
		{Name: "CSeq", Value: "1 MESSAGE"},
	}
	oldOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(oldOutbound) {
		case 1:
		case 2:
			oldOutbound.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
		default:
			t.Fatalf("unexpected old outbound write count %d", countWrites(oldOutbound))
		}
	}
	nextOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		nextInbound.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"}))
	}
	pendingErrCh := make(chan error, 1)
	go func() {
		_, err := sess.ExchangeWithTransport(t.Context(), oldOutbound, pending, session.ExchangeOptions{})
		pendingErrCh <- err
	}()
	waitForWriteCount(t, oldOutbound, 1)

	if err := svc.Refresh(t.Context()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if got := closeCount(oldOutbound); got != 0 {
		t.Fatalf("old outbound closeCount = %d, want 0 while old transaction is pending", got)
	}
	if got := closeCount(oldInbound); got != 0 {
		t.Fatalf("old inbound closeCount = %d, want 0 while old transaction is pending", got)
	}
	nextInbound.queue(newInboundOptions("new-sa-pending"))
	if got := closeCount(oldOutbound); got != 0 {
		t.Fatalf("old outbound closeCount = %d, want 0 until pending old transaction completes", got)
	}

	oldOutbound.queue(newResponse(pending, 200, "OK"))
	if err := <-pendingErrCh; err != nil {
		t.Fatalf("pending Exchange() error = %v", err)
	}
	waitForCloseCount(t, oldOutbound, 1)
	waitForCloseCount(t, oldInbound, 1)

	runCancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func TestRefreshReauthenticationFailureDeletesIncompleteSecurityAssociations(t *testing.T) {
	old := newTCPTransport(5062, 4060)
	nextOutbound := newTCPTransport(45000, 4060)
	nextInbound := newTCPTransport(5063, 45000)
	nextInbound.closeErr = errors.New("closing incomplete inbound transport")
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextOutbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextInbound, nil
		},
	}, old, stubCard{})
	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}

	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.sess.Run(runCtx)
	}()
	if err := svc.sess.WaitStarted(t.Context()); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}

	old.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		old.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
	}
	nextOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		nextInbound.queue(newResponse(req, 403, "Forbidden"))
	}

	err := svc.Refresh(t.Context())
	if err == nil {
		t.Fatal("Refresh() error = nil, want re-authentication failure")
	}
	if !errors.Is(err, errInitialRegistrationNeeded) {
		t.Fatalf("Refresh() error = %v, want %v", err, errInitialRegistrationNeeded)
	}
	if !errors.Is(err, nextInbound.closeErr) {
		t.Fatalf("Refresh() error = %v, want %v", err, nextInbound.closeErr)
	}
	if got := closeCount(nextOutbound); got != 1 {
		t.Fatalf("next outbound closeCount = %d, want incomplete SA closed", got)
	}
	if got := closeCount(nextInbound); got != 1 {
		t.Fatalf("next inbound closeCount = %d, want incomplete SA closed", got)
	}
	if got := closeCount(old); got != 0 {
		t.Fatalf("old closeCount = %d, want old SA retained", got)
	}
	if svc.sess.LocalAddr() != old.LocalAddr() {
		t.Fatalf("LocalAddr() = %v, want old transport %v", svc.sess.LocalAddr(), old.LocalAddr())
	}

	runCancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func TestMaintainReturnsRegistrationEvent(t *testing.T) {
	svc := newTestService(t, Config{}, newUDPTransport(5062, 5060), stubCard{})
	want := errors.New("network deregistered")
	svc.publishRegistrationEvent(want)

	if err := svc.Maintain(t.Context()); !errors.Is(err, want) {
		t.Fatalf("Maintain() error = %v, want %v", err, want)
	}
}

func TestRefreshReauthenticationSynchronizationFailureRetriesWithAUTS(t *testing.T) {
	auts := []byte{0x33, 0xd5, 0x8d, 0x39, 0x61, 0x9c, 0x21, 0x33, 0x67, 0xe3, 0x76, 0x11, 0x53, 0x15}
	nextNonce := base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{0x05}, 16), bytes.Repeat([]byte{0x06}, 16)...))
	old := newTCPTransport(5062, 4060)
	nextOutbound := newTCPTransport(45000, 4060)
	nextInbound := newTCPTransport(5063, 45000)
	successAKA := usim.AKAResult{
		RES: []byte("password"),
		CK:  []byte("client-test-ck"),
		IK:  []byte("client-test-ik"),
	}
	svc := newTestService(t, Config{
		DialSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextOutbound, nil
		},
		ListenSecureTCP: func(ctx context.Context, cfg session.SecureTCPConfig) (session.Transport, error) {
			return nextInbound, nil
		},
	}, old, &sequenceAKACard{
		results: []usim.AKAResult{
			successAKA,
			{AUTS: auts},
			successAKA,
		},
	})
	if _, err := svc.applyRegisterChallenge(newUnauthorizedRegisterResponse(svc.buildRegister(nil, nil), testNonce, 4062)); err != nil {
		t.Fatalf("applyRegisterChallenge() error = %v", err)
	}

	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.sess.Run(runCtx)
	}()
	if err := svc.sess.WaitStarted(t.Context()); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}

	old.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(old) {
		case 1:
			old.queue(newUnauthorizedRegisterResponse(req, testNonce, 4600))
		case 2:
			auth := req.Header("Authorization")
			if !strings.Contains(auth, `response=""`) {
				t.Fatalf("synchronization failure Authorization = %q, want empty response", auth)
			}
			if !strings.Contains(auth, `auts="`+base64.StdEncoding.EncodeToString(auts)+`"`) {
				t.Fatalf("synchronization failure Authorization = %q, want auts", auth)
			}
			old.queue(newUnauthorizedRegisterResponse(req, nextNonce, 4600))
		default:
			t.Fatalf("unexpected old write count %d", countWrites(old))
		}
	}
	nextOutbound.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if countWrites(nextOutbound) != 1 {
			t.Fatalf("unexpected next outbound write count %d", countWrites(nextOutbound))
		}
		if strings.Contains(req.Header("Authorization"), "auts=") {
			t.Fatalf("recovered Authorization = %q, want no auts", req.Header("Authorization"))
		}
		nextInbound.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "600"}))
	}

	if err := svc.Refresh(t.Context()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if got := countWrites(old); got != 2 {
		t.Fatalf("old write count = %d, want refresh and synchronization failure REGISTER", got)
	}
	if got := countWrites(nextOutbound); got != 1 {
		t.Fatalf("next outbound write count = %d, want recovered SM7 on new outbound SA", got)
	}

	runCancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func TestRegistrationRefreshRejectsConcurrentRefresh(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	started := make(chan struct{})
	unblock := make(chan struct{})
	var startedOnce sync.Once
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			startedOnce.Do(func() { close(started) })
			<-unblock
			transport.queue(newUnauthorizedRegisterResponse(req, testNonce, 4062))
		case 2:
			transport.queue(newResponse(req, 200, "OK"))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	registerErr := make(chan error, 1)
	go func() {
		registerErr <- svc.Register(t.Context())
	}()
	<-started

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	err := svc.Refresh(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Refresh() error = %v, want %v", err, context.DeadlineExceeded)
	}
	close(unblock)
	if err := <-registerErr; err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if got := countWrites(transport); got != 2 {
		t.Fatalf("write count = %d, want only Register writes", got)
	}
}

func TestMaintainRefreshesOnInterval(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{RegisterExpires: 2 * time.Second}, transport, stubCard{})
	registerService(t, svc, transport)

	refreshed := make(chan struct{}, 1)
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		transport.queue(newResponse(req, 200, "OK"))
		if req.Method() == "REGISTER" && countWrites(transport) >= 3 {
			refreshed <- struct{}{}
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.Maintain(ctx)
	}()

	select {
	case <-refreshed:
	case <-time.After(3 * time.Second):
		t.Fatal("waiting for refresh")
	}
	cancel()
	if err := <-errCh; err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		t.Fatalf("Maintain() error = %v", err)
	}
}

func TestMaintainRefreshesRegistrationEventSubscription(t *testing.T) {
	transport := newUDPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.regEvent.expires = 2 * time.Second

	refreshed := make(chan struct{}, 1)
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() == "SUBSCRIBE" {
			refreshed <- struct{}{}
		}
		transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "2"}))
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.Maintain(ctx)
	}()

	select {
	case <-refreshed:
	case <-time.After(3 * time.Second):
		t.Fatal("waiting for subscription refresh")
	}
	cancel()
	if err := <-errCh; err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		t.Fatalf("Maintain() error = %v", err)
	}
}

func TestMaintainIgnoresRegistrationEventSubscriptionRefreshError(t *testing.T) {
	transport := newUDPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.regEvent.expires = 2 * time.Second

	attempted := make(chan struct{}, 1)
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() == "SUBSCRIBE" {
			attempted <- struct{}{}
			transport.queue(newResponse(req, 500, "Server Internal Error"))
			return
		}
		transport.queue(newResponse(req, 200, "OK"))
	}

	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.Maintain(ctx)
	}()

	select {
	case <-attempted:
	case <-time.After(3 * time.Second):
		t.Fatal("waiting for subscription refresh")
	}

	select {
	case err := <-errCh:
		t.Fatalf("Maintain() returned after subscription refresh error: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	if err := <-errCh; err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		t.Fatalf("Maintain() error = %v", err)
	}
}

func TestRefreshIntervalFollowsIMSRegistrationExpiryRules(t *testing.T) {
	tests := []struct {
		name    string
		expires time.Duration
		want    time.Duration
	}{
		{name: "minimum interval", expires: 500 * time.Millisecond, want: time.Second},
		{name: "half below threshold", expires: 2 * time.Second, want: time.Second},
		{name: "half at threshold", expires: 1200 * time.Second, want: 600 * time.Second},
		{name: "six hundred seconds before expiry above threshold", expires: 1201 * time.Second, want: 601 * time.Second},
		{name: "default ims expiry", expires: 600000 * time.Second, want: 599400 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{RegisterExpires: tt.expires}, newUDPTransport(5062, 5060), stubCard{})
			if got := svc.refreshInterval(); got != tt.want {
				t.Fatalf("refreshInterval() = %v, want %v", got, tt.want)
			}
		})
	}
}
func TestDeregisterRetriesAfterChallenge(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	registerService(t, svc, transport)
	svc.mu.Lock()
	svc.flow.ServiceRoutes = []string{"<sip:scscf.example.com;lr>"}
	svc.regEvent.dialog = subscriptionDialog{active: true, callID: "subscription-call"}
	svc.regEvent.version = 3
	svc.regEvent.versionSet = true
	svc.mu.Unlock()

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 3:
			if got := req.Header("Expires"); got != "0" {
				t.Fatalf("Expires = %q, want 0", got)
			}
			if got := req.Header("Contact"); got != "*" {
				t.Fatalf("Contact = %q, want *", got)
			}
			transport.queue(newResponse(req, 401, "Unauthorized", sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`}))
		case 4:
			transport.queue(newResponse(req, 200, "OK"))
		}
	}

	if err := svc.Deregister(t.Context()); err != nil {
		t.Fatalf("Deregister() error = %v", err)
	}
	state := svc.State()
	if state.Registered {
		t.Fatal("Registered = true, want false")
	}
	if len(state.ServiceRoutes) != 0 || state.SecurityVerify != nil {
		t.Fatalf("registration flow after deregistration = %+v, want routes and security cleared", state.Flow)
	}
	if state.MessagePort != state.RegisterPort {
		t.Fatalf("MessagePort = %d, want unprotected RegisterPort %d", state.MessagePort, state.RegisterPort)
	}
	if subscription := svc.currentSubscription(); subscription.active {
		t.Fatalf("subscription after deregistration = %+v, want inactive", subscription)
	}
	if svc.regEvent.versionSet {
		t.Fatal("regInfoVersionSet = true, want false")
	}
	realm, nonce, algorithm, qop := svc.currentAuthState()
	if realm == "" || nonce != "" || algorithm != "" || qop != "" {
		t.Fatalf("auth state after deregistration = %q/%q/%q/%q, want realm fallback and empty challenge", realm, nonce, algorithm, qop)
	}
	if opaque := svc.currentAuthChallenge().Opaque; opaque != "" {
		t.Fatalf("auth opaque after deregistration = %q, want empty", opaque)
	}
}

func TestDeregisterWithRetainedUnprotectedTransport(t *testing.T) {
	tests := []struct {
		name         string
		retire       bool
		shutdown     bool
		status       int
		wantInactive bool
	}{
		{name: "live deregistration restores primary", status: 200},
		{name: "live deregistration reports retired primary", retire: true, status: 200, wantInactive: true},
		{name: "shutdown restores active primary", shutdown: true, status: 200},
		{name: "shutdown accepts retired primary", retire: true, shutdown: true, status: 200},
		{name: "shutdown preserves rejection", retire: true, shutdown: true, status: 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plain := newTCPTransport(5062, 5060)
			secure := newTCPTransport(45000, 4060)
			svc := newTestService(t, Config{}, plain, stubCard{})
			t.Cleanup(func() {
				if err := svc.Close(); err != nil {
					t.Error(err)
				}
				if err := svc.sess.Close(); err != nil {
					t.Error(err)
				}
			})
			registerService(t, svc, plain)
			if _, err := svc.sess.AddTransport(secure); err != nil {
				t.Fatal(err)
			}
			old, err := svc.sess.PromotePrimary(secure)
			if err != nil {
				t.Fatal(err)
			}
			if !svc.retainUnprotectedPrimary(old) {
				t.Fatal("unprotected primary was not retained")
			}
			if tt.retire {
				if err := old.Close(); err != nil {
					t.Fatal(err)
				}
			}
			secure.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				if req.Method() != "REGISTER" || req.Header("Expires") != "0" {
					t.Errorf("request = %s, Expires = %q, want deregistration", req.Method(), req.Header("Expires"))
				}
				secure.queue(newResponse(req, tt.status, "test response"))
			}
			if tt.shutdown {
				err = svc.DeregisterForShutdown(t.Context())
			} else {
				err = svc.Deregister(t.Context())
			}
			if tt.status != 200 {
				if _, ok := errors.AsType[*sip.ResponseError](err); !ok {
					t.Fatalf("deregister error = %v, want SIP rejection", err)
				}
				return
			}
			if tt.wantInactive {
				if !errors.Is(err, session.ErrTransportInactive) {
					t.Fatalf("deregister error = %v, want inactive transport", err)
				}
			} else if err != nil {
				t.Fatalf("deregister: %v", err)
			}
			if svc.State().Registered {
				t.Error("registration remains active after 200 OK")
			}
			if !tt.wantInactive && closeCount(secure) != 1 {
				t.Errorf("secure close count = %d, want 1", closeCount(secure))
			}
		})
	}
}

func TestDeregisterAfterRunExitFallsBackToSynchronousExchange(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	registerService(t, svc, transport)

	runCtx, runCancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.sess.Run(runCtx)
	}()
	if err := svc.sess.WaitStarted(t.Context()); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}
	runCancel()
	if err := <-errCh; err != context.Canceled {
		t.Fatalf("Run() error = %v, want %v", err, context.Canceled)
	}

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 3:
			transport.queue(newResponse(req, 401, "Unauthorized", sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`}))
		case 4:
			transport.queue(newResponse(req, 200, "OK"))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Deregister(t.Context()); err != nil {
		t.Fatalf("Deregister() error = %v", err)
	}
	if svc.State().Registered {
		t.Fatal("Registered = true, want false")
	}
}

func TestDeregisterHandlesChallenge(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	registerService(t, svc, transport)

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 3:
			if got := req.Header("Expires"); got != "0" {
				t.Fatalf("Expires = %q, want 0", got)
			}
			if got := req.Header("Contact"); got != "*" {
				t.Fatalf("Contact = %q, want *", got)
			}
			transport.queue(newResponse(req, 401, "Unauthorized", sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="` + testNonce + `",algorithm=AKAv1-MD5,qop="auth"`}))
		case 4:
			transport.queue(newResponse(req, 200, "OK"))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Deregister(t.Context()); err != nil {
		t.Fatalf("Deregister() error = %v", err)
	}
	if svc.State().Registered {
		t.Fatal("Registered = true, want false")
	}
	if got := countWrites(transport); got != 4 {
		t.Fatalf("write count = %d, want 4", got)
	}
}

func TestDeregisterReusesDigestCredential(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	card := &failAfterFirstAKACard{}
	svc := newTestService(t, Config{}, transport, card)
	registerService(t, svc, transport)

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 3:
			if got := req.Header("Authorization"); !strings.Contains(got, `nonce="`+testNonce+`"`) {
				t.Fatalf("Authorization = %q, want cached nonce", got)
			}
			transport.queue(newResponse(req, 200, "OK"))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Deregister(t.Context()); err != nil {
		t.Fatalf("Deregister() error = %v", err)
	}
	if svc.State().Registered {
		t.Fatal("Registered = true, want false")
	}
	if got := countWrites(transport); got != 3 {
		t.Fatalf("write count = %d, want 3", got)
	}
	card.mu.Lock()
	calls := card.calls
	card.mu.Unlock()
	if calls != 1 {
		t.Fatalf("AKA calls = %d, want 1", calls)
	}
}
func TestBuildSubscribeUsesSpecDefaultExpires(t *testing.T) {
	svc := newTestService(t, Config{RegisterExpires: 30 * time.Second}, newUDPTransport(5062, 5060), stubCard{})

	msg := svc.buildSubscribe()
	if got := msg.Header("Expires"); got != "600000" {
		t.Fatalf("Expires = %q, want 600000", got)
	}
	if got := msg.Header("Accept"); got != "application/reginfo+xml" {
		t.Fatalf("Accept = %q, want application/reginfo+xml", got)
	}
}

func TestBuildSubscribeUsesSubscriptionIdentity(t *testing.T) {
	tests := []struct {
		name            string
		publicIdentity  string
		defaultPublicID string
		wantIdentity    string
	}{
		{
			name:            "prefers default public identity from registration success",
			publicIdentity:  "sip:530011120348761@ims.mnc001.mcc530.3gppnetwork.org",
			defaultPublicID: "sip:+64210647889@ims.mnc001.mcc530.3gppnetwork.org",
			wantIdentity:    "sip:+64210647889@ims.mnc001.mcc530.3gppnetwork.org",
		},
		{
			name:           "falls back to registration identity when default is absent",
			publicIdentity: "sip:alice@example.com",
			wantIdentity:   "sip:alice@example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newTCPTransport(5062, 5060), stubCard{})
			svc.mu.Lock()
			svc.state.PublicIdentity = tt.publicIdentity
			svc.state.DefaultPublicID = tt.defaultPublicID
			svc.mu.Unlock()

			msg := svc.buildSubscribe()
			if msg.StartLine != fmt.Sprintf("SUBSCRIBE %s SIP/2.0", tt.wantIdentity) {
				t.Fatalf("StartLine = %q, want SUBSCRIBE %s SIP/2.0", msg.StartLine, tt.wantIdentity)
			}
			if got := msg.Header("To"); got != fmt.Sprintf("<%s>", tt.wantIdentity) {
				t.Fatalf("To = %q, want <%s>", got, tt.wantIdentity)
			}
			from := msg.Header("From")
			if !strings.HasPrefix(from, fmt.Sprintf("<%s>;tag=", tt.wantIdentity)) {
				t.Fatalf("From = %q, want prefix <%s>;tag=", from, tt.wantIdentity)
			}
		})
	}
}

func TestSubscribeIgnoresUnsupportedRegistrationEventPackage(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "SUBSCRIBE" {
			t.Fatalf("method = %q, want SUBSCRIBE", req.Method())
		}
		transport.queue(newResponse(req, 489, "Bad Event"))
	}

	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	if !svc.isSubscribeUnsupported() {
		t.Fatal("subscribeUnsupported = false, want true")
	}
}

func TestSubscribeStoresExpires(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "SUBSCRIBE" {
			t.Fatalf("method = %q, want SUBSCRIBE", req.Method())
		}
		transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
	}

	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	if got := svc.currentSubscribeExpires(); got != 2*time.Minute {
		t.Fatalf("currentSubscribeExpires() = %v, want 2m", got)
	}
	if svc.isSubscribeUnsupported() {
		t.Fatal("subscribeUnsupported = true, want false")
	}
}

func TestSubscribeBeforeSessionRunReadsProtectedTCPResponseFlows(t *testing.T) {
	tests := []struct {
		name                 string
		responseOnServer     bool
		notifyBeforeResponse bool
	}{
		{name: "outbound TCP flow"},
		{name: "protected server TCP flow", responseOnServer: true},
		{name: "active NOTIFY confirms subscription before response", notifyBeforeResponse: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outbound := newTCPTransport(5062, 4060)
			server := newTCPTransport(5063, 4061)
			svc := newTestService(t, Config{}, outbound, stubCard{})
			attachment, err := svc.sess.AddTransport(server)
			if err != nil {
				t.Fatalf("AddTransport(server) error = %v", err)
			}
			svc.replaceSecureServerAttachments([]session.Attachment{attachment})

			outbound.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				if tt.notifyBeforeResponse {
					notify := sip.NewRequest("NOTIFY", sip.AddressURI(req.Header("Contact")))
					notify.Headers = sip.Headers{
						{Name: "Via", Value: "SIP/2.0/TCP 127.0.0.1:4061;branch=z9hG4bK-notify-before-response"},
						{Name: "From", Value: sip.WithTag(req.Header("To"), "", "remote-subscription")},
						{Name: "To", Value: req.Header("From")},
						{Name: "Call-ID", Value: req.Header("Call-ID")},
						{Name: "CSeq", Value: "1 NOTIFY"},
						{Name: "Contact", Value: "<sip:notifier.example.com>"},
						{Name: "Record-Route", Value: "<sip:pcscf.example.com;lr>"},
						{Name: "Event", Value: regEventPackage},
						{Name: "Subscription-State", Value: "active;expires=90"},
						{Name: "Max-Forwards", Value: "70"},
						{Name: "Content-Length", Value: "0"},
					}
					server.queue(notify)
					return
				}
				responseTransport := outbound
				if tt.responseOnServer {
					responseTransport = server
				}
				responseTransport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
			}

			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := svc.Subscribe(ctx); err != nil {
				t.Fatalf("Subscribe() error = %v", err)
			}
			if tt.notifyBeforeResponse {
				subscription := svc.currentSubscription()
				if !subscription.active || subscription.remoteTag != "remote-subscription" {
					t.Fatalf("subscription = %+v, want active NOTIFY-established dialog", subscription)
				}
				if got := svc.currentSubscribeExpires(); got != 90*time.Second {
					t.Fatalf("currentSubscribeExpires() = %v, want 90s", got)
				}
				if !slices.Equal(subscription.routeSet, []string{"<sip:pcscf.example.com;lr>"}) {
					t.Fatalf("subscription routeSet = %v", subscription.routeSet)
				}
			}
		})
	}
}

func TestSubscribeAndNotifyUseProtectedServerFlows(t *testing.T) {
	clientUDP := newUDPTransport(5062, 4060)
	serverUDP := newUDPTransport(5063, 4061)
	serverTCP := newTCPTransport(5063, 4061)
	svc := newTestService(t, Config{}, clientUDP, stubCard{})

	serverUDPAttachment, err := svc.sess.AddTransport(serverUDP)
	if err != nil {
		t.Fatalf("AddTransport(serverUDP) error = %v", err)
	}
	serverTCPAttachment, err := svc.sess.AddTransport(serverTCP)
	if err != nil {
		t.Fatalf("AddTransport(serverTCP) error = %v", err)
	}
	svc.replaceSecureServerAttachments([]session.Attachment{serverUDPAttachment, serverTCPAttachment})

	clientUDP.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "SUBSCRIBE" {
			t.Fatalf("client flow method = %q, want SUBSCRIBE", req.Method())
		}
		serverUDP.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	if countWrites(serverUDP) != 0 {
		t.Fatalf("server UDP writes = %d before NOTIFY, want 0", countWrites(serverUDP))
	}

	subscription := svc.currentSubscription()
	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Via", "SIP/2.0/TCP 127.0.0.1:4061;branch=z9hG4bK-protected-notify")
	notify.Headers.Add("From", subscription.remoteHeader)
	notify.Headers.Add("To", subscription.localHeader)
	notify.Headers.Add("Call-ID", subscription.callID)
	notify.Headers.Add("CSeq", "1 NOTIFY")
	notify.Headers.Add("Event", "reg")
	notify.Headers.Add("Subscription-State", "active;expires=90")

	handled, err := svc.HandleRequest(t.Context(), session.Request{
		Message:   notify,
		Transport: serverTCP,
		PeerAddr:  serverTCP.RemoteAddr(),
	})
	if err != nil {
		t.Fatalf("HandleRequest(NOTIFY) error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest(NOTIFY) handled = false, want true")
	}
	if got := lastWrite(t, serverTCP).StatusCode(); got != 200 {
		t.Fatalf("NOTIFY response status = %d, want 200", got)
	}
	if countWrites(clientUDP) != 1 {
		t.Fatalf("client UDP writes = %d, want only SUBSCRIBE", countWrites(clientUDP))
	}
}

func TestSubscribeServiceUnavailableCarriesRetryAfter(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "SUBSCRIBE" {
			t.Fatalf("method = %q, want SUBSCRIBE", req.Method())
		}
		transport.queue(newResponse(req, sipStatusServiceUnavailable, "Service Unavailable", sip.Header{Name: "Retry-After", Value: "75"}))
	}

	err := svc.Subscribe(t.Context())
	if err == nil {
		t.Fatal("Subscribe() error = nil, want retry-after error")
	}
	if retryAfter, ok := RetryAfterDelay(err); !ok || retryAfter != 75*time.Second {
		t.Fatalf("RetryAfterDelay() = %v, %v; want 75s, true", retryAfter, ok)
	}
	if _, ok := InitialRegistrationRetryAfter(err); ok {
		t.Fatal("InitialRegistrationRetryAfter() ok = true, want false")
	}
}

func TestSubscribeRefreshUsesEstablishedDialog(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	var callID, fromTag, toTag string
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			callID = req.Header("Call-ID")
			fromTag = sip.HeaderTag(req.Header("From"))
			resp := newResponse(req, 200, "OK",
				sip.Header{Name: "Expires", Value: "120"},
				sip.Header{Name: "Contact", Value: "<sip:scscf.example.com;transport=tcp>"},
				sip.Header{Name: "Record-Route", Value: "<sip:pcscf-1.example.com;lr>"},
				sip.Header{Name: "Record-Route", Value: "<sip:pcscf-2.example.com;lr>"},
			)
			toTag = sip.HeaderTag(resp.Header("To"))
			transport.queue(resp)
		case 2:
			if got := req.Header("Call-ID"); got != callID {
				t.Fatalf("refresh Call-ID = %q, want %q", got, callID)
			}
			if got := sip.HeaderTag(req.Header("From")); got != fromTag {
				t.Fatalf("refresh From tag = %q, want %q", got, fromTag)
			}
			if got := sip.HeaderTag(req.Header("To")); got != toTag {
				t.Fatalf("refresh To tag = %q, want %q", got, toTag)
			}
			if got := req.Header("CSeq"); got != "2 SUBSCRIBE" {
				t.Fatalf("refresh CSeq = %q, want 2 SUBSCRIBE", got)
			}
			if got := sip.RequestURI(req); got != "sip:scscf.example.com;transport=tcp" {
				t.Fatalf("refresh request URI = %q, want remote target", got)
			}
			routes := req.HeadersByName("Route")
			wantRoutes := []string{"<sip:pcscf-2.example.com;lr>", "<sip:pcscf-1.example.com;lr>"}
			if !slices.Equal(routes, wantRoutes) {
				t.Fatalf("refresh Route = %v, want %v", routes, wantRoutes)
			}
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(initial) error = %v", err)
	}
	atomic.StoreInt64(&svc.cseq, 99)
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(refresh) error = %v", err)
	}
}

func TestSubscribeRefreshReceivesNotifyBeforeResponse(t *testing.T) {
	for _, state := range []string{"active;expires=5", "terminated;reason=timeout"} {
		t.Run(state, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			closeRegistrarAfterTest(t, svc)
			const route = "<sip:notify-proxy.example.com;lr>"
			const target = "sip:notifier.example.com"
			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				if req.Method() != "SUBSCRIBE" {
					return
				}
				if sip.HeaderTag(req.Header("To")) != "" {
					notify := sip.NewRequest("NOTIFY", sip.AddressURI(req.Header("Contact")))
					notify.Headers = sip.Headers{
						{Name: "Via", Value: "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-notify"},
						{Name: "From", Value: req.Header("To")},
						{Name: "To", Value: req.Header("From")},
						{Name: "Call-ID", Value: req.Header("Call-ID")},
						{Name: "CSeq", Value: "1 NOTIFY"},
						{Name: "Contact", Value: "<" + target + ">"},
						{Name: "Record-Route", Value: route},
						{Name: "Event", Value: regEventPackage},
						{Name: "Subscription-State", Value: state},
					}
					transport.queue(notify)
				}
				transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := svc.Subscribe(ctx); err != nil {
				t.Fatal(err)
			}
			if err := svc.Subscribe(ctx); err != nil {
				t.Fatal(err)
			}
			dialog := svc.currentSubscription()
			if state == "terminated;reason=timeout" {
				if dialog.active {
					t.Fatal("refresh response restored terminated subscription")
				}
				return
			}
			if got := svc.currentSubscribeExpires(); got != 5*time.Second {
				t.Fatalf("subscription lifetime = %s, want 5s from NOTIFY", got)
			}
			next := svc.buildSubscribeWithDialog(dialog)
			if sip.RequestURI(next) != target || !slices.Equal(next.HeaderList("Route"), []string{route}) {
				t.Fatalf("next refresh target = %q, route = %v", sip.RequestURI(next), next.HeaderList("Route"))
			}
		})
	}
}

func TestSubscribeRefreshUsesDialogCSeqAndEmptyRouteSet(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.mu.Lock()
	svc.flow.ServiceRoutes = []string{"<sip:service-route.example.com;lr>"}
	svc.mu.Unlock()

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			transport.queue(newResponse(req, 200, "OK",
				sip.Header{Name: "Expires", Value: "120"},
				sip.Header{Name: "Contact", Value: "<sip:scscf.example.com>"},
			))
		case 2:
			if got := req.Header("CSeq"); got != "2 SUBSCRIBE" {
				t.Fatalf("refresh CSeq = %q, want 2 SUBSCRIBE", got)
			}
			if routes := req.HeadersByName("Route"); len(routes) != 0 {
				t.Fatalf("refresh Route = %v, want empty route set", routes)
			}
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(initial) error = %v", err)
	}
	atomic.StoreInt64(&svc.cseq, 99)
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(refresh) error = %v", err)
	}
}

func TestSubscribeRefreshFailureAdvancesDialogCSeq(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			transport.queue(newResponse(req, 200, "OK",
				sip.Header{Name: "Expires", Value: "120"},
				sip.Header{Name: "Contact", Value: "<sip:scscf.example.com>"},
			))
		case 2:
			if got := req.Header("CSeq"); got != "2 SUBSCRIBE" {
				t.Fatalf("failed refresh CSeq = %q, want 2 SUBSCRIBE", got)
			}
			transport.queue(newResponse(req, 500, "Server Internal Error"))
		case 3:
			if got := req.Header("CSeq"); got != "3 SUBSCRIBE" {
				t.Fatalf("retry refresh CSeq = %q, want 3 SUBSCRIBE", got)
			}
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(initial) error = %v", err)
	}
	if err := svc.Subscribe(t.Context()); err == nil {
		t.Fatal("Subscribe(failed refresh) error = nil, want non-nil")
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(retry refresh) error = %v", err)
	}
}

func TestSubscribeRefreshExchangeErrorStartsNewInitialSubscription(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	var firstCallID string
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			firstCallID = req.Header("Call-ID")
			transport.queue(newResponse(req, 200, "OK",
				sip.Header{Name: "Expires", Value: "120"},
				sip.Header{Name: "Contact", Value: "<sip:scscf.example.com>"},
			))
		case 2:
			if got := req.Header("Call-ID"); got != firstCallID {
				t.Fatalf("dialog refresh Call-ID = %q, want %q", got, firstCallID)
			}
			if got := sip.HeaderTag(req.Header("To")); got == "" {
				t.Fatal("dialog refresh To tag is empty")
			}

		case 3:
			if got := req.Header("Call-ID"); got == firstCallID {
				t.Fatalf("new initial Call-ID reused old dialog: %q", got)
			}
			if got := sip.HeaderTag(req.Header("To")); got != "" {
				t.Fatalf("new initial To tag = %q, want empty", got)
			}
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(initial) error = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := svc.Subscribe(ctx); err == nil {
		t.Fatal("Subscribe(timed out refresh) error = nil, want non-nil")
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(new initial) error = %v", err)
	}
}

func TestSubscribeRefresh481StartsNewInitialSubscription(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	var firstCallID string
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		switch countWrites(transport) {
		case 1:
			firstCallID = req.Header("Call-ID")
			transport.queue(newResponse(req, 200, "OK",
				sip.Header{Name: "Expires", Value: "120"},
				sip.Header{Name: "Contact", Value: "<sip:scscf.example.com>"},
			))
		case 2:
			if got := req.Header("Call-ID"); got != firstCallID {
				t.Fatalf("dialog refresh Call-ID = %q, want %q", got, firstCallID)
			}
			if got := sip.HeaderTag(req.Header("To")); got == "" {
				t.Fatal("dialog refresh To tag is empty")
			}
			transport.queue(newResponse(req, 481, "Call/Transaction Does Not Exist"))
		case 3:
			if got := req.Header("Call-ID"); got == firstCallID {
				t.Fatalf("new initial Call-ID reused old dialog: %q", got)
			}
			if got := sip.HeaderTag(req.Header("To")); got != "" {
				t.Fatalf("new initial To tag = %q, want empty", got)
			}
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		default:
			t.Fatalf("unexpected write count %d", countWrites(transport))
		}
	}

	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(initial) error = %v", err)
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(refresh) error = %v", err)
	}
	if got := countWrites(transport); got != 3 {
		t.Fatalf("write count = %d, want 3", got)
	}
}

func TestNotifyStoresSubscriptionStateExpires(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Event", "reg")
	notify.Headers.Add("Subscription-State", "active;expires=90")
	req := session.Request{Message: notify, Transport: transport}

	handled, err := svc.HandleRequest(t.Context(), req)
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	if got := svc.currentSubscribeExpires(); got != 90*time.Second {
		t.Fatalf("currentSubscribeExpires() = %v, want 90s", got)
	}
}

func TestSubscriptionStateHeaderText(t *testing.T) {
	tests := []struct {
		name        string
		value       string
		wantState   subscriptionState
		wantExpires time.Duration
		wantErr     bool
	}{
		{name: "active with expires", value: "active;expires=90", wantState: "active", wantExpires: 90 * time.Second},
		{name: "terminated with reason", value: "terminated;reason=timeout", wantState: "terminated"},
		{name: "empty", value: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got subscriptionStateHeader
			err := got.UnmarshalText([]byte(tt.value))
			if tt.wantErr {
				if err == nil {
					t.Fatal("UnmarshalText() error = nil, want non-nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("UnmarshalText() error = %v", err)
			}
			if got.state != tt.wantState || got.expires != tt.wantExpires {
				t.Fatalf("UnmarshalText() = %+v, want state %q expires %v", got, tt.wantState, tt.wantExpires)
			}
		})
	}
}

func TestNotifyOutsideSubscriptionDialogGets481(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() == "SUBSCRIBE" {
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		}
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}

	transport.onWrite = nil
	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKnotify")
	notify.Headers.Add("From", "<sip:server@example.com>;tag=remote")
	notify.Headers.Add("To", sip.WithTag("", svc.State().PublicIdentity, svc.currentSubscription().localTag))
	notify.Headers.Add("Call-ID", "wrong-call-id")
	notify.Headers.Add("CSeq", "1 NOTIFY")
	notify.Headers.Add("Event", "reg")

	handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	resp := lastWrite(t, transport)
	if got := resp.StatusCode(); got != 481 {
		t.Fatalf("status = %d, want 481", got)
	}
}

func TestNotifyMissingDialogTagGets481(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() == "SUBSCRIBE" {
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		}
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	subscription := svc.currentSubscription()

	transport.onWrite = nil
	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKnotify")
	notify.Headers.Add("From", "<sip:server@example.com>")
	notify.Headers.Add("To", subscription.localHeader)
	notify.Headers.Add("Call-ID", subscription.callID)
	notify.Headers.Add("CSeq", "1 NOTIFY")
	notify.Headers.Add("Event", "reg")

	handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	resp := lastWrite(t, transport)
	if got := resp.StatusCode(); got != 481 {
		t.Fatalf("status = %d, want 481", got)
	}
}

func TestNotifyStaleRemoteCSeqGets500(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() == "SUBSCRIBE" {
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		}
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	subscription := svc.currentSubscription()

	buildNotify := func(cseq string) sip.Message {
		notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
		notify.Headers.Add("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKnotify"+cseq)
		notify.Headers.Add("From", subscription.remoteHeader)
		notify.Headers.Add("To", subscription.localHeader)
		notify.Headers.Add("Call-ID", subscription.callID)
		notify.Headers.Add("CSeq", cseq+" NOTIFY")
		notify.Headers.Add("Event", "reg")
		notify.Headers.Add("Subscription-State", "active;expires=120")
		return notify
	}

	if _, err := svc.HandleRequest(t.Context(), session.Request{Message: buildNotify("2"), Transport: transport}); err != nil {
		t.Fatalf("HandleRequest() first error = %v", err)
	}
	if got := lastWrite(t, transport).StatusCode(); got != 200 {
		t.Fatalf("initial NOTIFY status = %d, want 200", got)
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe(refresh) error = %v", err)
	}
	expiresAt := svc.subscriptionExpiration()
	stale := buildNotify("1")
	stale.Headers.Set("Subscription-State", "active;expires=0")
	if _, err := svc.HandleRequest(t.Context(), session.Request{Message: stale, Transport: transport}); err != nil {
		t.Fatalf("HandleRequest() second error = %v", err)
	}
	resp := lastWrite(t, transport)
	if got := resp.StatusCode(); got != 500 {
		t.Fatalf("status = %d, want 500", got)
	}
	if got := svc.subscriptionExpiration(); got != expiresAt {
		t.Fatalf("stale NOTIFY changed expiry from %v to %v", expiresAt, got)
	}
	if !svc.currentSubscription().active {
		t.Fatal("subscription active = false, want stale NOTIFY ignored")
	}
}

func TestNotifySubscriptionStateTerminatedRequestsNewSubscription(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})

	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() == "SUBSCRIBE" {
			transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
		}
	}
	if err := svc.Subscribe(t.Context()); err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	svc.setRegistered(true)
	subscription := svc.currentSubscription()

	transport.onWrite = nil
	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKnotify")
	notify.Headers.Add("From", subscription.remoteHeader)
	notify.Headers.Add("To", subscription.localHeader)
	notify.Headers.Add("Call-ID", subscription.callID)
	notify.Headers.Add("CSeq", "1 NOTIFY")
	notify.Headers.Add("Event", "reg")
	notify.Headers.Add("Subscription-State", "terminated;reason=timeout")

	handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	if svc.currentSubscription().active {
		t.Fatal("subscription active = true, want false")
	}
	select {
	case <-svc.regEvent.refreshRequests:
	default:
		t.Fatal("subscription refresh request missing")
	}
	resp := lastWrite(t, transport)
	if got := resp.StatusCode(); got != 200 {
		t.Fatalf("status = %d, want 200", got)
	}
}

func TestNotifyTerminatedSubscriptionRefreshesOnlyWhileRegistered(t *testing.T) {
	tests := []struct {
		name         string
		contactState string
		event        string
		wantRefresh  bool
	}{
		{name: "active registration continues subscription", contactState: "active", event: "refreshed", wantRefresh: true},
		{name: "network deregistration cancels subscription", contactState: "terminated", event: "deactivated"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			svc.setRegistered(true)
			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", regEventPackage)
			notify.Headers.Add("Subscription-State", "terminated;reason=timeout")
			notify.Headers.Add("Content-Type", regInfoContentType)
			notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="%s" event="%s"><uri>%s</uri></contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, tt.contactState, tt.event, svc.currentRegisterContactURI())

			if handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport}); err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			} else if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			select {
			case <-svc.regEvent.refreshRequests:
				if !tt.wantRefresh {
					t.Fatal("unexpected subscription refresh after deregistration")
				}
			default:
				if tt.wantRefresh {
					t.Fatal("subscription refresh request missing")
				}
			}
			if tt.wantRefresh {
				expectNoRegistrationEvent(t, svc)
			} else {
				expectRegistrationEvent(t, svc, errNetworkDeregistered)
			}
		})
	}
}

func TestNotifyRegInfoRefreshesRegistrationExpires(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.setRegistered(true)

	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Event", "reg")
	notify.Headers.Add("Content-Type", "application/reginfo+xml")
	notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="refreshed" expires="120">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, svc.currentRegisterContactURI())
	req := session.Request{Message: notify, Transport: transport}

	handled, err := svc.HandleRequest(t.Context(), req)
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	state := svc.State()
	if !state.Registered {
		t.Fatal("Registered = false, want true")
	}
	if state.RegisterExpires != 2*time.Minute {
		t.Fatalf("RegisterExpires = %v, want 2m", state.RegisterExpires)
	}
	if got := countWrites(transport); got != 1 {
		t.Fatalf("write count = %d, want NOTIFY 200 response", got)
	}
}

func TestNotifyRegInfoMatchesTokenizedContactBySIPInstance(t *testing.T) {
	tests := []struct {
		name           string
		contactState   string
		contactEvent   string
		wantRegistered bool
		wantEvent      error
	}{
		{
			name:           "active",
			contactState:   "active",
			contactEvent:   "registered",
			wantRegistered: true,
		},
		{
			name:         "terminated",
			contactState: "terminated",
			contactEvent: "deactivated",
			wantEvent:    errNetworkDeregistered,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{
				IMEI:                   "869710031623444",
				RegistrationGroup:      &Group{},
				RegistrationID:         1,
				RegistrationPreference: 1000,
			}, transport, stubCard{})
			svc.applyRegisterCapability(true)
			svc.setRegistered(true)

			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", "reg")
			notify.Headers.Add("Content-Type", "application/reginfo+xml")
			notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="%s" event="%s" expires="3600">
      <uri>sip:192048834622471@10.160.92.1:5060;transport=udp;EriBindingId=192048834622471;eribind-generated-at=10.160.92.1</uri>
      <unknown-param name="+sip.instance">&quot;&lt;urn:gsma:imei:869710031623444&gt;&quot; </unknown-param>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, tt.contactState, tt.contactEvent)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if got := svc.State().Registered; got != tt.wantRegistered {
				t.Fatalf("Registered = %v, want %v", got, tt.wantRegistered)
			}
			if tt.wantEvent != nil {
				expectRegistrationEvent(t, svc, tt.wantEvent)
			} else {
				expectNoRegistrationEvent(t, svc)
			}
			if got := countWrites(transport); got != 1 {
				t.Fatalf("write count = %d, want NOTIFY 200 response", got)
			}
		})
	}
}

func TestNotifyRegInfoMaintainsTableAcrossPartialUpdates(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.setRegistered(true)
	ownAOR := svc.State().PublicIdentity
	ownContact := svc.currentRegisterContactURI()

	tests := []struct {
		name           string
		body           string
		wantRegistered bool
		wantExpires    time.Duration
		wantEvent      error
	}{
		{
			name: "full seeds own contact",
			body: fmt.Sprintf(`<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="registered" expires="120">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, ownAOR, ownContact),
			wantRegistered: true,
			wantExpires:    2 * time.Minute,
		},
		{
			name: "partial foreign contact keeps own contact",
			body: `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="2" state="partial">
  <registration aor="sip:other@example.com" id="reg-2" state="active">
    <contact id="contact-2" state="active" event="registered" expires="300">
      <uri>sip:other@192.0.2.10:5060</uri>
    </contact>
  </registration>
</reginfo>`,
			wantRegistered: true,
			wantExpires:    2 * time.Minute,
		},
		{
			name: "partial own contact refreshes expires",
			body: fmt.Sprintf(`<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="3" state="partial">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="shortened" expires="60">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, ownAOR, ownContact),
			wantRegistered: true,
			wantExpires:    time.Minute,
		},
		{
			name: "partial own contact expired requires initial registration",
			body: fmt.Sprintf(`<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="4" state="partial">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="terminated" event="expired">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, ownAOR, ownContact),
			wantEvent: errInitialRegistrationNeeded,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", "reg")
			notify.Headers.Add("Content-Type", "application/reginfo+xml")
			notify.Body = []byte(tt.body)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if got := svc.State().Registered; got != tt.wantRegistered {
				t.Fatalf("Registered = %v, want %v", got, tt.wantRegistered)
			}
			if tt.wantExpires > 0 && svc.State().RegisterExpires != tt.wantExpires {
				t.Fatalf("RegisterExpires = %v, want %v", svc.State().RegisterExpires, tt.wantExpires)
			}
			if tt.wantEvent != nil {
				expectRegistrationEvent(t, svc, tt.wantEvent)
			} else {
				expectNoRegistrationEvent(t, svc)
			}
		})
	}
}

func TestRegInfoIDsRemainStableAcrossNotifications(t *testing.T) {
	tests := []struct {
		name         string
		registration regInfoRegistration
	}{
		{
			name: "registration id changes address of record",
			registration: regInfoRegistration{
				ID: "reg-1", AOR: "sip:other@example.com", State: regInfoRegistrationStateActive,
				Contact: []regInfoContact{{ID: "contact-2", State: regInfoContactStateActive, Event: regInfoContactEventRegistered, URI: "sip:other@192.0.2.11"}},
			},
		},
		{
			name: "address of record changes registration id",
			registration: regInfoRegistration{
				ID: "reg-2", State: regInfoRegistrationStateActive,
				Contact: []regInfoContact{{ID: "contact-2", State: regInfoContactStateActive, Event: regInfoContactEventRegistered, URI: "sip:other@192.0.2.11"}},
			},
		},
		{
			name: "contact id changes URI",
			registration: regInfoRegistration{
				ID: "reg-1", State: regInfoRegistrationStateActive,
				Contact: []regInfoContact{{ID: "contact-1", State: regInfoContactStateActive, Event: regInfoContactEventRefreshed, URI: "sip:changed@192.0.2.12"}},
			},
		},
		{
			name: "contact id moves to another registration",
			registration: regInfoRegistration{
				ID: "reg-2", AOR: "sip:other@example.com", State: regInfoRegistrationStateActive,
				Contact: []regInfoContact{{ID: "contact-1", State: regInfoContactStateActive, Event: regInfoContactEventRegistered, URI: "sip:other@192.0.2.11"}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newTCPTransport(5062, 5060), stubCard{})
			state := svc.State()
			contact := svc.currentRegisterContactURI()
			seed := regInfo{
				Version: "1",
				State:   regInfoStateFull,
				Registration: []regInfoRegistration{{
					ID: "reg-1", AOR: state.PublicIdentity, State: regInfoRegistrationStateActive,
					Contact: []regInfoContact{{ID: "contact-1", State: regInfoContactStateActive, Event: regInfoContactEventRegistered, URI: contact}},
				}},
			}
			if _, err := svc.applyRegInfo(seed); err != nil {
				t.Fatalf("applyRegInfo(seed) error = %v", err)
			}

			update := tt.registration
			if update.AOR == "" {
				update.AOR = state.PublicIdentity
			}
			_, err := svc.applyRegInfo(regInfo{Version: "2", State: regInfoStatePartial, Registration: []regInfoRegistration{update}})
			if !errors.Is(err, errInvalidRegInfo) {
				t.Fatalf("applyRegInfo(update) error = %v, want invalid reginfo", err)
			}
			if svc.regEvent.version != 1 {
				t.Fatalf("regInfoVersion = %d, want unchanged 1", svc.regEvent.version)
			}
		})
	}
}

func TestRegInfoSharedContactIDAcrossRegistrations(t *testing.T) {
	tests := []struct {
		name      string
		secondURI func(string) string
		wantErr   bool
	}{
		{
			name:      "same contact for tel and sip addresses of record",
			secondURI: func(uri string) string { return uri },
		},
		{
			name:      "same id identifies a different contact",
			secondURI: func(string) string { return "sip:other@192.0.2.20" },
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newTCPTransport(5062, 5060), stubCard{})
			svc.setRegistered(true)
			contact := svc.currentRegisterContactURI()
			body := fmt.Sprintf(`<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="0" state="full">
  <registration aor="%s" id="reg-sip" state="active">
    <contact id="shared-contact" state="active" event="registered"><uri>%s</uri></contact>
  </registration>
  <registration aor="tel:+19293101226" id="reg-tel" state="active">
    <contact id="shared-contact" state="active" event="registered"><uri>%s</uri></contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, contact, tt.secondURI(contact))

			var info regInfo
			err := info.UnmarshalText([]byte(body))
			if tt.wantErr {
				if !errors.Is(err, errInvalidRegInfo) {
					t.Fatalf("UnmarshalText() error = %v, want invalid reginfo", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("UnmarshalText() error = %v", err)
			}
			if _, err := svc.applyRegInfo(info); err != nil {
				t.Fatalf("applyRegInfo(full) error = %v", err)
			}
			partial := regInfo{
				Version: "1",
				State:   regInfoStatePartial,
				Registration: []regInfoRegistration{{
					ID:    "reg-tel",
					AOR:   "tel:+19293101226",
					State: regInfoRegistrationStateActive,
					Contact: []regInfoContact{{
						ID:    "shared-contact",
						State: regInfoContactStateActive,
						Event: regInfoContactEventRefreshed,
						URI:   contact,
					}},
				}},
			}
			if _, err := svc.applyRegInfo(partial); err != nil {
				t.Fatalf("applyRegInfo(partial) error = %v", err)
			}
			if svc.regEvent.version != 1 {
				t.Fatalf("regInfoVersion = %d, want 1", svc.regEvent.version)
			}
		})
	}
}

func TestNotifyRegInfoAcceptsContentTypeParameters(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.setRegistered(true)

	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Event", "reg")
	notify.Headers.Add("Content-Type", `Application/RegInfo+XML; charset="utf-8"`)
	notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="refreshed">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, svc.currentRegisterContactURI())

	handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	if !svc.regEvent.versionSet {
		t.Fatal("regInfoVersionSet = false, want true")
	}
}

func TestNotifyRegInfoRejectsInvalidProtocolHeaders(t *testing.T) {
	tests := []struct {
		name        string
		event       string
		contentType string
		body        string
		wantStatus  int
		wantAccept  string
	}{
		{name: "missing event", contentType: regInfoContentType, body: `<reginfo/>`, wantStatus: sipStatusBadEvent},
		{name: "wrong event package", event: "presence", contentType: regInfoContentType, body: `<reginfo/>`, wantStatus: sipStatusBadEvent},
		{name: "body missing content type", event: regEventPackage, body: `<reginfo/>`, wantStatus: sipStatusBadRequest},
		{name: "unsupported content type", event: regEventPackage, contentType: "application/xml", body: `<reginfo/>`, wantStatus: sipStatusUnsupportedMediaType, wantAccept: regInfoContentType},
		{name: "malformed content type", event: regEventPackage, contentType: "application/reginfo+xml; charset", body: `<reginfo/>`, wantStatus: sipStatusUnsupportedMediaType, wantAccept: regInfoContentType},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			if tt.event != "" {
				notify.Headers.Add("Event", tt.event)
			}
			if tt.contentType != "" {
				notify.Headers.Add("Content-Type", tt.contentType)
			}
			notify.Body = []byte(tt.body)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			resp := lastWrite(t, transport)
			if got := resp.StatusCode(); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d", got, tt.wantStatus)
			}
			if got := resp.Header("Accept"); got != tt.wantAccept {
				t.Fatalf("Accept = %q, want %q", got, tt.wantAccept)
			}
		})
	}
}

func TestNotifyRegInfoTerminatedContactPublishesRegistrationEvent(t *testing.T) {
	tests := []struct {
		name       string
		event      string
		attributes string
		wantEvent  error
		wantClear  bool
	}{
		{name: "deactivated", event: "deactivated", wantEvent: errNetworkDeregistered, wantClear: true},
		{name: "rejected", event: "rejected", wantEvent: errNetworkDeregistered, wantClear: true},
		{name: "expired", event: "expired", wantEvent: errInitialRegistrationNeeded},
		{name: "unregistered", event: "unregistered", wantEvent: errNetworkDeregistered, wantClear: true},
		{name: "probation", event: "probation", attributes: ` retry-after="30"`, wantEvent: errInitialRegistrationNeeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			svc.setRegistered(true)
			svc.mu.Lock()
			svc.flow.ServiceRoutes = []string{"<sip:scscf.example.com;lr>"}
			svc.mu.Unlock()

			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", "reg")
			notify.Headers.Add("Content-Type", "application/reginfo+xml")
			notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="2" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="terminated" event="%s"%s>
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, tt.event, tt.attributes, svc.currentRegisterContactURI())
			req := session.Request{Message: notify, Transport: transport}

			handled, err := svc.HandleRequest(t.Context(), req)
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			expectRegistrationEvent(t, svc, tt.wantEvent)
			if svc.State().Registered {
				t.Fatal("Registered = true, want false")
			}
			if got := len(svc.State().ServiceRoutes); (got == 0) != tt.wantClear {
				t.Fatalf("ServiceRoutes count = %d, want cleared=%t", got, tt.wantClear)
			}
			if got := countWrites(transport); got != 1 {
				t.Fatalf("write count = %d, want NOTIFY 200 response", got)
			}
		})
	}
}

func TestNetworkDeregistrationStopsRegistrationMaintenance(t *testing.T) {
	tests := []struct {
		name         string
		newTransport func() *stubTransport
		timerJ       time.Duration
	}{
		{
			name:         "UDP waits for Timer J without refreshing",
			newTransport: func() *stubTransport { return newUDPTransport(5062, 5060) },
			timerJ:       20 * time.Millisecond,
		},
		{
			name:         "TCP stops refreshing before immediate cleanup",
			newTransport: func() *stubTransport { return newTCPTransport(5062, 5060) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := tt.newTransport()
			svc := newConfiguredTestService(t, testServiceConfig{
				registrar: Config{},
				session: session.Config{
					TransactionTimers: session.TransactionTimers{TJ: tt.timerJ},
				},
				transport: transport,
				card:      stubCard{},
			})
			t.Cleanup(func() {
				if err := svc.Close(); err != nil {
					t.Errorf("Registrar.Close() error = %v", err)
				}
				if err := svc.sess.Close(); err != nil {
					t.Errorf("Session.Close() error = %v", err)
				}
			})
			svc.setRegistered(true)

			notify := networkDeregistrationNotify(t, svc, regInfoContactEventUnregistered)
			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}

			operations := []struct {
				name string
				run  func(context.Context) error
			}{
				{name: "REGISTER refresh", run: svc.Refresh},
				{name: "SUBSCRIBE refresh", run: svc.Subscribe},
			}
			for _, operation := range operations {
				t.Run(operation.name, func(t *testing.T) {
					operationCtx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
					defer cancel()
					err := operation.run(operationCtx)
					if !errors.Is(err, errRegistrationStopped) {
						t.Fatalf("maintenance operation error = %v, want %v", err, errRegistrationStopped)
					}
				})
			}
			if got := countWrites(transport); got != 1 {
				t.Fatalf("write count = %d, want only the NOTIFY 200 response", got)
			}
			waitForRegistrationEvent(t, svc, errNetworkDeregistered)
		})
	}
}

func TestStoppingRegistrationMaintenanceCancelsInFlightOperation(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		prepare   func(*testing.T, *Registrar, *stubTransport)
		operation func(*Registrar, context.Context) error
	}{
		{
			name:    "REGISTER refresh",
			method:  "REGISTER",
			prepare: registerService,
			operation: func(svc *Registrar, ctx context.Context) error {
				return svc.Refresh(ctx)
			},
		},
		{
			name:   "SUBSCRIBE refresh",
			method: "SUBSCRIBE",
			prepare: func(t *testing.T, svc *Registrar, transport *stubTransport) {
				svc.setRegistered(true)
			},
			operation: func(svc *Registrar, ctx context.Context) error {
				return svc.Subscribe(ctx)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			t.Cleanup(func() {
				if err := svc.Close(); err != nil {
					t.Errorf("Registrar.Close() error = %v", err)
				}
				if err := svc.sess.Close(); err != nil {
					t.Errorf("Session.Close() error = %v", err)
				}
			})
			tt.prepare(t, svc, transport)

			transport.mu.Lock()
			transport.writes = nil
			transport.mu.Unlock()
			requestWritten := make(chan struct{}, 1)
			requestParseErr := make(chan error, 1)
			transport.onWrite = func(data []byte) {
				msg, err := sip.ParseMessage(data)
				if err != nil {
					requestParseErr <- err
					return
				}
				if strings.EqualFold(msg.Method(), tt.method) {
					requestWritten <- struct{}{}
				}
			}

			errCh := make(chan error, 1)
			go func() {
				errCh <- tt.operation(svc, t.Context())
			}()

			select {
			case <-requestWritten:
			case err := <-requestParseErr:
				t.Fatalf("parsing %s request: %v", tt.method, err)
			case <-time.After(time.Second):
				t.Fatalf("waiting for %s request", tt.method)
			}
			svc.stopRegistrationMaintenance()

			select {
			case err := <-errCh:
				if !errors.Is(err, errRegistrationStopped) {
					t.Fatalf("maintenance operation error = %v, want %v", err, errRegistrationStopped)
				}
			case <-time.After(time.Second):
				t.Fatal("maintenance operation was not canceled")
			}
			if got := countWrites(transport); got != 1 {
				t.Fatalf("write count = %d, want one in-flight %s request", got, tt.method)
			}
		})
	}
}

func TestStoppedRegistrationRejectsLateMaintenanceSuccess(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		prepare   func(*testing.T, *Registrar, *stubTransport)
		operation func(*Registrar, context.Context) error
	}{
		{
			name:    "late REGISTER 200 cannot restore cleared registration",
			method:  "REGISTER",
			prepare: registerService,
			operation: func(svc *Registrar, ctx context.Context) error {
				return svc.Refresh(ctx)
			},
		},
		{
			name:   "late SUBSCRIBE 200 cannot restore cleared dialog",
			method: "SUBSCRIBE",
			prepare: func(t *testing.T, svc *Registrar, transport *stubTransport) {
				svc.setRegistered(true)
			},
			operation: func(svc *Registrar, ctx context.Context) error {
				return svc.Subscribe(ctx)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			t.Cleanup(func() {
				if err := svc.Close(); err != nil {
					t.Errorf("Registrar.Close() error = %v", err)
				}
				if err := svc.sess.Close(); err != nil {
					t.Errorf("Session.Close() error = %v", err)
				}
			})
			tt.prepare(t, svc, transport)

			transport.mu.Lock()
			transport.writes = nil
			transport.mu.Unlock()
			requestWritten := make(chan struct{}, 1)
			requestParseErr := make(chan error, 1)
			transport.onWrite = func(data []byte) {
				req, err := sip.ParseMessage(data)
				if err != nil {
					requestParseErr <- err
					return
				}
				if !strings.EqualFold(req.Method(), tt.method) {
					return
				}
				transport.queue(newResponse(req, sipStatusOK, "OK"))
				requestWritten <- struct{}{}
			}

			svc.registrationCommitMu.Lock()
			commitLocked := true
			defer func() {
				if commitLocked {
					svc.registrationCommitMu.Unlock()
				}
			}()
			errCh := make(chan error, 1)
			go func() {
				errCh <- tt.operation(svc, t.Context())
			}()

			select {
			case <-requestWritten:
			case err := <-requestParseErr:
				t.Fatalf("parsing %s request: %v", tt.method, err)
			case <-time.After(time.Second):
				t.Fatalf("waiting for %s request", tt.method)
			}
			svc.stopRegistrationMaintenance()
			svc.resetRegistrationState()
			svc.registrationCommitMu.Unlock()
			commitLocked = false

			select {
			case err := <-errCh:
				if !errors.Is(err, errRegistrationStopped) {
					t.Fatalf("maintenance operation error = %v, want %v", err, errRegistrationStopped)
				}
			case <-time.After(time.Second):
				t.Fatal("late maintenance response was not rejected")
			}
			if svc.State().Registered {
				t.Fatal("Registered = true after late maintenance success")
			}
			if svc.currentSubscription().active {
				t.Fatal("subscription remains active after late maintenance success")
			}
		})
	}
}

func TestNetworkDeregistrationWriteFailurePreservesReplacementError(t *testing.T) {
	tests := []struct {
		name              string
		replacement       bool
		finishReplacement bool
		wantReplacement   bool
	}{
		{
			name:            "replacement NOTIFY keeps sentinel in direct error",
			replacement:     true,
			wantReplacement: true,
		},
		{
			name:              "completed replacement race keeps sentinel",
			replacement:       true,
			finishReplacement: true,
			wantReplacement:   true,
		},
		{
			name: "ordinary network deregistration does not report replacement",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			t.Cleanup(func() {
				if err := svc.Close(); err != nil {
					t.Errorf("Registrar.Close() error = %v", err)
				}
				if err := svc.sess.Close(); err != nil {
					t.Errorf("Session.Close() error = %v", err)
				}
			})
			svc.setRegistered(true)
			if tt.replacement {
				svc.retireSingleRegistration()
			}
			if tt.finishReplacement && !svc.finishRegistrationReplacement() {
				t.Fatal("finishRegistrationReplacement() = false, want true")
			}

			writeErr := errors.New("NOTIFY response connection reset")
			transport.mu.Lock()
			transport.writeErr = writeErr
			transport.mu.Unlock()

			notify := networkDeregistrationNotify(t, svc, regInfoContactEventUnregistered)
			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if !errors.Is(err, writeErr) {
				t.Fatalf("HandleRequest() error = %v, want wrapped %v", err, writeErr)
			}
			if got := errors.Is(err, ErrRegistrationReplaced); got != tt.wantReplacement {
				t.Fatalf("errors.Is(error, ErrRegistrationReplaced) = %t, want %t", got, tt.wantReplacement)
			}
			if tt.wantReplacement {
				expectRegistrationEvent(t, svc, ErrRegistrationReplaced)
			} else {
				expectNoRegistrationEvent(t, svc)
			}
		})
	}
}

func TestNetworkDeregistrationCleanupFailurePreservesReplacementError(t *testing.T) {
	tests := []struct {
		name            string
		replacement     bool
		wantReplacement bool
		wantEvent       error
	}{
		{
			name:            "replacement cleanup keeps sentinel",
			replacement:     true,
			wantReplacement: true,
			wantEvent:       ErrRegistrationReplaced,
		},
		{
			name:      "ordinary cleanup remains network deregistration",
			wantEvent: errNetworkDeregistered,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plain := newTCPTransport(5062, 5060)
			secure := newTCPTransport(45000, 4060)
			sess, err := session.Open(session.Config{}, plain)
			if err != nil {
				t.Fatalf("session.Open() error = %v", err)
			}
			secureAttachment, err := sess.AddTransport(secure)
			if err != nil {
				t.Fatalf("AddTransport() error = %v", err)
			}
			svc, err := New(withTestIPSecAlgorithms(Config{Logger: testLogger()}), sess, stubCard{})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			t.Cleanup(func() {
				if err := svc.Close(); err != nil {
					t.Errorf("Registrar.Close() error = %v", err)
				}
				if err := sess.Close(); err != nil {
					t.Errorf("Session.Close() error = %v", err)
				}
			})

			if err := svc.commitRegisterSecurity(&registerSecurity{
				outbound:           secure,
				outboundAttachment: secureAttachment,
			}); err != nil {
				t.Fatalf("commitRegisterSecurity() error = %v", err)
			}
			if _, err := sess.PromotePrimary(plain); err != nil {
				t.Fatalf("PromotePrimary(plain) error = %v", err)
			}
			plainAttachment, err := sess.PromotePrimary(secure)
			if err != nil {
				t.Fatalf("PromotePrimary(secure) error = %v", err)
			}
			if err := plainAttachment.Close(); err != nil {
				t.Fatalf("closing plain transport attachment: %v", err)
			}

			svc.setRegistered(true)
			if tt.replacement {
				svc.retireSingleRegistration()
			}
			notify := networkDeregistrationNotify(t, svc, regInfoContactEventUnregistered)
			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: secure})
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if err == nil {
				t.Fatal("HandleRequest() error = nil, want cleanup error")
			}
			if got := errors.Is(err, ErrRegistrationReplaced); got != tt.wantReplacement {
				t.Fatalf("errors.Is(error, ErrRegistrationReplaced) = %t, want %t", got, tt.wantReplacement)
			}
			expectRegistrationEvent(t, svc, tt.wantEvent)
		})
	}
}

func TestRegInfoNetworkTerminationKeepsActiveSiblingBinding(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "active sibling flow prevents global deregistration"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newTCPTransport(5062, 5060), stubCard{})
			svc.setRegistered(true)
			state := svc.State()
			contact := svc.currentRegisterContactURI()
			info := regInfo{
				Version: "1",
				State:   regInfoStateFull,
				Registration: []regInfoRegistration{{
					ID: "reg-1", AOR: state.PublicIdentity, State: regInfoRegistrationStateActive,
					Contact: []regInfoContact{
						{ID: "contact-terminated", State: regInfoContactStateTerminated, Event: regInfoContactEventDeactivated, URI: contact},
						{ID: "contact-active", State: regInfoContactStateActive, Event: regInfoContactEventRegistered, URI: contact},
					},
				}},
			}

			if _, err := svc.applyRegInfo(info); err != nil {
				t.Fatalf("applyRegInfo() error = %v, want active sibling to keep registration", err)
			}
			if !svc.State().Registered {
				t.Fatal("Registered = false, want true")
			}
		})
	}
}

func TestSecureCleanupCanWaitForServerTransaction(t *testing.T) {
	tests := []struct {
		name           string
		delay          time.Duration
		closeRegistrar bool
	}{
		{name: "UDP Timer J delay", delay: 20 * time.Millisecond},
		{name: "Registrar.Close waits for deferred cleanup", delay: time.Hour, closeRegistrar: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary := newUDPTransport(5062, 5060)
			secureInbound := newUDPTransport(5063, 4060)
			var securePrimary *stubTransport
			svc := newTestService(t, Config{}, primary, stubCard{})
			if tt.closeRegistrar {
				securePrimary = newUDPTransport(5064, 4060)
				secureAttachment, err := svc.sess.AddTransport(securePrimary)
				if err != nil {
					t.Fatalf("adding secure primary: %v", err)
				}
				if err := svc.commitRegisterSecurity(&registerSecurity{
					outbound:           securePrimary,
					outboundAttachment: secureAttachment,
				}); err != nil {
					t.Fatalf("committing secure primary: %v", err)
				}
			}
			attachment, err := svc.sess.AddTransport(secureInbound)
			if err != nil {
				t.Fatalf("AddTransport() error = %v", err)
			}
			svc.replaceSecureServerAttachments([]session.Attachment{attachment})

			svc.clearSecureResourcesAfter(tt.delay, nil)
			if got := closeCount(secureInbound); got != 0 {
				t.Fatalf("secure closeCount before delay = %d, want 0", got)
			}
			if tt.closeRegistrar {
				if err := svc.Close(); err != nil {
					t.Fatalf("Registrar.Close() error = %v", err)
				}
				if svc.sess.LocalAddr() != primary.LocalAddr() {
					t.Fatalf("LocalAddr() = %v, want restored transport %v", svc.sess.LocalAddr(), primary.LocalAddr())
				}
				if got := closeCount(securePrimary); got != 1 {
					t.Fatalf("secure primary closeCount = %d, want 1", got)
				}
			}
			waitForCloseCount(t, secureInbound, 1)
		})
	}
}

func TestNotifyRegInfoTerminatedRegistrationPublishesRegistrationEvent(t *testing.T) {
	tests := []struct {
		name           string
		contactEvent   string
		includeContact bool
		wantEvent      error
	}{
		{name: "deactivated contact", contactEvent: "deactivated", includeContact: true, wantEvent: errNetworkDeregistered},
		{name: "rejected contact", contactEvent: "rejected", includeContact: true, wantEvent: errNetworkDeregistered},
		{name: "unregistered contact", contactEvent: "unregistered", includeContact: true, wantEvent: errNetworkDeregistered},
		{name: "expired contact", contactEvent: "expired", includeContact: true, wantEvent: errInitialRegistrationNeeded},
		{name: "registration without contacts", wantEvent: errInitialRegistrationNeeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			svc.setRegistered(true)

			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", "reg")
			notify.Headers.Add("Content-Type", "application/reginfo+xml")
			contact := ""
			if tt.includeContact {
				contact = fmt.Sprintf(`<contact id="contact-1" state="terminated" event="%s"><uri>%s</uri></contact>`, tt.contactEvent, svc.currentRegisterContactURI())
			}
			notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="2" state="full">
  <registration aor="%s" id="reg-1" state="terminated">%s</registration>
</reginfo>`, svc.State().PublicIdentity, contact)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			expectRegistrationEvent(t, svc, tt.wantEvent)
			if svc.State().Registered {
				t.Fatal("Registered = true, want false")
			}
		})
	}
}

func TestNotifyRegInfoFullStateWithoutOwnContactRequiresInitialRegistration(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.setRegistered(true)

	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Event", "reg")
	notify.Headers.Add("Content-Type", "application/reginfo+xml")
	notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="3" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-2" state="active" event="registered" expires="300">
      <uri>sip:192.0.2.10:5060</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity)
	req := session.Request{Message: notify, Transport: transport}

	handled, err := svc.HandleRequest(t.Context(), req)
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	expectRegistrationEvent(t, svc, errInitialRegistrationNeeded)
	if svc.State().Registered {
		t.Fatal("Registered = true, want false")
	}
}

func TestNotifyRegInfoFullStateMatchesRegisterTransaction(t *testing.T) {
	tests := []struct {
		name           string
		callID         string
		cseq           string
		wantRegistered bool
	}{
		{name: "matching transaction", callID: "register-call", cseq: "2", wantRegistered: true},
		{name: "different call id", callID: "other-call", cseq: "2"},
		{name: "call id is case sensitive", callID: "REGISTER-call", cseq: "2"},
		{name: "different cseq", callID: "register-call", cseq: "1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			svc.setRegistered(true)

			register := sip.NewResponse(sipStatusOK, "OK")
			register.Headers.Add("Call-ID", "register-call")
			register.Headers.Add("CSeq", "2 REGISTER")
			svc.rememberRegisterTransaction(register)

			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", "reg")
			notify.Headers.Add("Content-Type", "application/reginfo+xml")
			notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="3" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="created" callid="%s" cseq="%s" expires="300">
      <uri>sip:tokenized@proxy.example.com</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, tt.callID, tt.cseq)
			req := session.Request{Message: notify, Transport: transport}

			handled, err := svc.HandleRequest(t.Context(), req)
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if tt.wantRegistered {
				expectNoRegistrationEvent(t, svc)
			} else {
				expectRegistrationEvent(t, svc, errInitialRegistrationNeeded)
			}
			if got := svc.State().Registered; got != tt.wantRegistered {
				t.Fatalf("Registered = %t, want %t", got, tt.wantRegistered)
			}
		})
	}
}

func TestNotifyRegInfoFullStateWithoutOwnRegistrationRequiresInitialRegistration(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.setRegistered(true)

	notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
	notify.Headers.Add("Event", "reg")
	notify.Headers.Add("Content-Type", "application/reginfo+xml")
	notify.Body = []byte(`<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="4" state="full">
  <registration aor="sip:other@example.com" id="reg-2" state="active">
    <contact id="contact-2" state="active" event="registered">
      <uri>sip:192.0.2.10:5060</uri>
    </contact>
  </registration>
</reginfo>`)
	req := session.Request{Message: notify, Transport: transport}

	handled, err := svc.HandleRequest(t.Context(), req)
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	expectRegistrationEvent(t, svc, errInitialRegistrationNeeded)
	if svc.State().Registered {
		t.Fatal("Registered = true, want false")
	}
}

func TestNotifyRegInfoEmptyFullStateRequiresInitialRegistration(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "empty reginfo",
			body: `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="5" state="full">
</reginfo>`,
		},
		{
			name: "foreign namespace registration ignored",
			body: `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" xmlns:x="urn:example:extension" version="5" state="full">
  <x:registration aor="sip:other@example.com" id="reg-1" state="active">
    <x:contact id="contact-1" state="active" event="registered"><x:uri>sip:other@192.0.2.10</x:uri></x:contact>
  </x:registration>
</reginfo>`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			svc.setRegistered(true)

			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", "reg")
			notify.Headers.Add("Content-Type", "application/reginfo+xml")
			notify.Body = []byte(tt.body)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			expectRegistrationEvent(t, svc, errInitialRegistrationNeeded)
			if svc.State().Registered {
				t.Fatal("Registered = true, want false")
			}
		})
	}
}

func TestNotifyRegInfoIgnoresStaleVersion(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.setRegistered(true)

	active := sip.NewRequest("NOTIFY", "sip:user@example.com")
	active.Headers.Add("Event", "reg")
	active.Headers.Add("Content-Type", "application/reginfo+xml")
	active.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="2" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="refreshed">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, svc.currentRegisterContactURI())
	if _, err := svc.HandleRequest(t.Context(), session.Request{Message: active, Transport: transport}); err != nil {
		t.Fatalf("HandleRequest(active) error = %v", err)
	}

	stale := sip.NewRequest("NOTIFY", "sip:user@example.com")
	stale.Headers.Add("Event", "reg")
	stale.Headers.Add("Content-Type", "application/reginfo+xml")
	stale.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="%s" id="reg-1" state="terminated">
    <contact id="contact-1" state="terminated" event="expired">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, svc.currentRegisterContactURI())

	handled, err := svc.HandleRequest(t.Context(), session.Request{Message: stale, Transport: transport})
	if err != nil {
		t.Fatalf("HandleRequest(stale) error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest(stale) handled = false, want true")
	}
	if !svc.State().Registered {
		t.Fatal("Registered = false, want stale NOTIFY ignored")
	}
}

func TestApplyRegInfoDiscardsOldVersionBeforeConsistencyChecks(t *testing.T) {
	tests := []struct {
		name    string
		version string
	}{
		{name: "stale", version: "1"},
		{name: "duplicate", version: "2"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, newTCPTransport(5062, 5060), stubCard{})
			state := svc.State()
			contact := svc.currentRegisterContactURI()
			seed := regInfo{
				Version: "2",
				State:   regInfoStateFull,
				Registration: []regInfoRegistration{{
					ID: "reg-1", AOR: state.PublicIdentity, State: regInfoRegistrationStateActive,
					Contact: []regInfoContact{{ID: "contact-1", State: regInfoContactStateActive, Event: regInfoContactEventRegistered, URI: contact}},
				}},
			}
			if _, err := svc.applyRegInfo(seed); err != nil {
				t.Fatalf("applyRegInfo(seed) error = %v", err)
			}

			old := regInfo{
				Version: tt.version,
				State:   regInfoStateFull,
				Registration: []regInfoRegistration{{
					ID: "reg-1", AOR: "sip:changed@example.com", State: regInfoRegistrationStateTerminated,
					Contact: []regInfoContact{{ID: "contact-1", State: regInfoContactStateTerminated, Event: regInfoContactEventDeactivated, URI: "sip:changed@192.0.2.20"}},
				}},
			}
			if refresh, err := svc.applyRegInfo(old); err != nil || refresh {
				t.Fatalf("applyRegInfo(old) = refresh %t, error %v; want discarded", refresh, err)
			}
			if svc.regEvent.version != 2 {
				t.Fatalf("regInfoVersion = %d, want unchanged 2", svc.regEvent.version)
			}
			entry := svc.regEvent.registrations["reg-1"]
			if entry.AOR != state.PublicIdentity || entry.Contacts["contact-1"].State != regInfoContactStateActive {
				t.Fatalf("reginfo table = %+v, want original active binding", entry)
			}
		})
	}
}

func TestNotifyRegInfoRejectsInvalidEnvelope(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "missing namespace",
			body: `<reginfo version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "wrong namespace",
			body: `<reginfo xmlns="urn:example:wrong" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "missing version",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "negative version",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="-1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "overflow version",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="4294967296" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "missing state",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1">
  <registration aor="sip:other@example.com" id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "invalid state",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="delta">
  <registration aor="sip:other@example.com" id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "missing registration id",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" state="active"/>
</reginfo>`,
		},
		{
			name: "missing registration aor",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration id="reg-1" state="active"/>
</reginfo>`,
		},
		{
			name: "invalid registration state",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="bad"/>
</reginfo>`,
		},
		{
			name: "missing contact id",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact state="active" event="registered"><uri>sip:other@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "invalid contact state",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="bad" event="registered"><uri>sip:other@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "invalid contact event",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="bad"><uri>sip:other@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "missing contact uri",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="registered"/>
  </registration>
</reginfo>`,
		},
		{
			name: "shortened contact missing expires",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="shortened"><uri>sip:other@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "probation contact missing retry after",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="terminated" event="probation"><uri>sip:other@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "negative expires",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="shortened" expires="-1"><uri>sip:other@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "negative cseq",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="registered" cseq="-1"><uri>sip:other@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "unknown parameter missing name",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:other@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="registered"><uri>sip:other@192.0.2.10</uri><unknown-param>value</unknown-param></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "duplicate contact id within registration",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:one@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="registered"><uri>sip:one@192.0.2.10</uri></contact>
    <contact id="contact-1" state="active" event="refreshed"><uri>sip:one@192.0.2.10</uri></contact>
  </registration>
</reginfo>`,
		},
		{
			name: "duplicate contact id across registrations",
			body: `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">
  <registration aor="sip:one@example.com" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="registered"><uri>sip:one@192.0.2.10</uri></contact>
  </registration>
  <registration aor="sip:two@example.com" id="reg-2" state="active">
    <contact id="contact-1" state="active" event="registered"><uri>sip:two@192.0.2.11</uri></contact>
  </registration>
</reginfo>`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			svc.setRegistered(true)

			notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
			notify.Headers.Add("Event", "reg")
			notify.Headers.Add("Content-Type", "application/reginfo+xml")
			notify.Body = []byte(tt.body)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if !svc.State().Registered {
				t.Fatal("Registered = false, want invalid reginfo ignored")
			}
			if svc.regEvent.versionSet {
				t.Fatal("regInfoVersionSet = true, want false")
			}
		})
	}
}

func TestRegInfoTextAndIO(t *testing.T) {
	tests := []struct {
		name string
		info regInfo
	}{
		{
			name: "full state document",
			info: regInfo{
				Version: "7",
				State:   regInfoStateFull,
				Registration: []regInfoRegistration{{
					ID:    "reg-1",
					AOR:   "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
					State: regInfoRegistrationStateActive,
					Contact: []regInfoContact{{
						ID:          "contact-1",
						State:       regInfoContactStateActive,
						Event:       regInfoContactEventRegistered,
						ExpiresAttr: "600",
						URI:         "sip:001010123456789@192.0.2.10:5060",
					}},
				}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			text, err := tt.info.MarshalText()
			if err != nil {
				t.Fatalf("MarshalText() error = %v", err)
			}
			if !bytes.Contains(text, []byte(`xmlns="urn:ietf:params:xml:ns:reginfo"`)) {
				t.Fatalf("MarshalText() = %s, want reginfo namespace", text)
			}

			var parsed regInfo
			n, err := parsed.ReadFrom(bytes.NewReader(text))
			if err != nil {
				t.Fatalf("ReadFrom() error = %v", err)
			}
			if n != int64(len(text)) {
				t.Fatalf("ReadFrom() bytes = %d, want %d", n, len(text))
			}
			if parsed.Version != tt.info.Version || parsed.State != tt.info.State || len(parsed.Registration) != 1 {
				t.Fatalf("ReadFrom() parsed = %+v, want %+v", parsed, tt.info)
			}

			var out bytes.Buffer
			n, err = parsed.WriteTo(&out)
			if err != nil {
				t.Fatalf("WriteTo() error = %v", err)
			}
			if n != int64(out.Len()) || !bytes.Equal(out.Bytes(), text) {
				t.Fatalf("WriteTo() bytes = %d body=%s, want %d %s", n, out.Bytes(), len(text), text)
			}
		})
	}
}

func TestNotifyRegInfoVersionGapRequestsSubscriptionRefresh(t *testing.T) {
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, Config{}, transport, stubCard{})
	svc.setRegistered(true)

	for _, version := range []string{"1", "3"} {
		notify := sip.NewRequest("NOTIFY", "sip:user@example.com")
		notify.Headers.Add("Event", "reg")
		notify.Headers.Add("Content-Type", "application/reginfo+xml")
		notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="%s" state="partial">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="active" event="refreshed">
      <uri>%s</uri>
    </contact>
  </registration>
</reginfo>`, version, svc.State().PublicIdentity, svc.currentRegisterContactURI())
		if handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport}); err != nil {
			t.Fatalf("HandleRequest(version %s) error = %v", version, err)
		} else if !handled {
			t.Fatalf("HandleRequest(version %s) handled = false, want true", version)
		}
	}

	select {
	case <-svc.regEvent.refreshRequests:
	default:
		t.Fatal("subscription refresh request missing after reginfo version gap")
	}
}
func TestRegisterSuccessStartsRFC6223KeepAlive(t *testing.T) {
	tests := []struct {
		name       string
		transport  *stubTransport
		assertData func(*testing.T, []byte)
	}{
		{
			name:      "tcp crlf",
			transport: newTCPTransport(5062, 5060),
			assertData: func(t *testing.T, data []byte) {
				t.Helper()
				if string(data) != "\r\n\r\n" {
					t.Fatalf("keepalive packet = %q, want CRLF keepalive", string(data))
				}
			},
		},
		{
			name:      "udp stun binding request",
			transport: newUDPTransport(5062, 5060),
			assertData: func(t *testing.T, data []byte) {
				t.Helper()
				if len(data) != 20 {
					t.Fatalf("STUN packet length = %d, want 20", len(data))
				}
				if got := binary.BigEndian.Uint16(data[0:2]); got != 0x0001 {
					t.Fatalf("STUN message type = %#x, want Binding Request", got)
				}
				if got := binary.BigEndian.Uint16(data[2:4]); got != 0 {
					t.Fatalf("STUN message length = %d, want 0", got)
				}
				if got := binary.BigEndian.Uint32(data[4:8]); got != 0x2112a442 {
					t.Fatalf("STUN magic cookie = %#x, want 0x2112a442", got)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, Config{}, tt.transport, stubCard{})
			useRegistrationKeepAliveInterval(t, svc, 10*time.Millisecond)
			closeRegistrarAfterTest(t, svc)

			applyTestRegisterSuccess(t, svc, registerResponseWithViaKeep(svc, "30"))
			waitForWriteCount(t, tt.transport, 1)
			tt.assertData(t, transportWriteAt(t, tt.transport, 0))
		})
	}
}

func TestRegisterSuccessSkipsKeepAliveWhenTransportDisablesIt(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "UDP encapsulated IPsec capability"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := &keepAliveDisabledTransport{newUDPTransport(5062, 5060)}
			svc := newTestService(t, Config{}, transport, stubCard{})
			useRegistrationKeepAliveInterval(t, svc, time.Millisecond)
			closeRegistrarAfterTest(t, svc)

			applyTestRegisterSuccess(t, svc, registerResponseWithViaKeep(svc, "30"))
			time.Sleep(10 * time.Millisecond)
			if got := countWrites(transport.stubTransport); got != 0 {
				t.Fatalf("keepalive write count = %d, want 0", got)
			}
			svc.mu.Lock()
			keepalive := svc.registrationKeepAlive
			svc.mu.Unlock()
			if keepalive != nil {
				t.Fatal("registration keepalive started for disabled transport")
			}
		})
	}
}

func TestRegisterSuccessStopsRFC6223KeepAliveWhenNotRenegotiated(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "refresh response omits keep"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			closeRegistrarAfterTest(t, svc)

			applyTestRegisterSuccess(t, svc, registerResponseWithViaKeep(svc, "30"))
			keepalive := currentRegistrationKeepAlive(t, svc)
			if keepalive == nil {
				t.Fatal("registrationKeepAlive = nil, want active keepalive")
			}

			applyTestRegisterSuccess(t, svc, registerResponseWithoutViaKeep(svc))
			if got := currentRegistrationKeepAlive(t, svc); got != nil {
				t.Fatal("registrationKeepAlive is still active after response without keep")
			}
			select {
			case <-keepalive.done():
			default:
				t.Fatal("previous keepalive was not stopped")
			}
		})
	}
}

func TestMaintainReturnsRFC6223KeepAliveFailure(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "tcp write failure"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			useRegistrationKeepAliveInterval(t, svc, 10*time.Millisecond)
			closeRegistrarAfterTest(t, svc)

			want := errors.New("tcp connection reset")
			transport.mu.Lock()
			transport.writeErr = want
			transport.mu.Unlock()

			errCh := make(chan error, 1)
			go func() {
				errCh <- svc.Maintain(t.Context())
			}()

			applyTestRegisterSuccess(t, svc, registerResponseWithViaKeep(svc, "30"))

			select {
			case err := <-errCh:
				if !errors.Is(err, want) {
					t.Fatalf("Maintain() error = %v, want wrapped %v", err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("waiting for Maintain() keepalive failure")
			}
		})
	}
}

func TestDeregisterStopsRFC6223KeepAlive(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "successful deregistration"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			registerService(t, svc, transport)

			applyTestRegisterSuccess(t, svc, registerResponseWithViaKeep(svc, "30"))
			keepalive := currentRegistrationKeepAlive(t, svc)
			if keepalive == nil {
				t.Fatal("registrationKeepAlive = nil, want active keepalive")
			}

			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				switch countWrites(transport) {
				case 3:
					transport.queue(newResponse(req, 200, "OK"))
				default:
					t.Fatalf("unexpected write count %d", countWrites(transport))
				}
			}

			if err := svc.Deregister(t.Context()); err != nil {
				t.Fatalf("Deregister() error = %v", err)
			}
			if got := currentRegistrationKeepAlive(t, svc); got != nil {
				t.Fatal("registrationKeepAlive is still active after deregistration")
			}
			select {
			case <-keepalive.done():
			default:
				t.Fatal("previous keepalive was not stopped")
			}
		})
	}
}

func TestCloseStopsRFC6223KeepAlive(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "service close"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})

			applyTestRegisterSuccess(t, svc, registerResponseWithViaKeep(svc, "30"))
			keepalive := currentRegistrationKeepAlive(t, svc)
			if keepalive == nil {
				t.Fatal("registrationKeepAlive = nil, want active keepalive")
			}

			if err := svc.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if got := currentRegistrationKeepAlive(t, svc); got != nil {
				t.Fatal("registrationKeepAlive is still active after close")
			}
			select {
			case <-keepalive.done():
			default:
				t.Fatal("previous keepalive was not stopped")
			}
		})
	}
}

func TestRegisterKeepAliveIntervalFromResponse(t *testing.T) {
	tests := []struct {
		name string
		via  string
		want time.Duration
		ok   bool
	}{
		{
			name: "positive keep",
			via:  "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-1;keep=30",
			want: 24 * time.Second,
			ok:   true,
		},
		{
			name: "bare keep",
			via:  "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-1;keep",
		},
		{
			name: "zero keep",
			via:  "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-1;keep=0",
		},
		{
			name: "missing keep",
			via:  "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := sip.NewResponse(200, "OK")
			resp.Headers.Set("Via", tt.via)
			_, got, ok := registerKeepAliveTimingFromResponse(resp, func(time.Duration) time.Duration {
				return 24 * time.Second
			})
			if ok != tt.ok {
				t.Fatalf("registerKeepAliveIntervalFromResponse() ok = %t, want %t", ok, tt.ok)
			}
			if got != tt.want {
				t.Fatalf("registerKeepAliveIntervalFromResponse() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRandomizedRegistrationKeepAliveIntervalUsesRFC6223Window(t *testing.T) {
	tests := []struct {
		name        string
		recommended time.Duration
		min         time.Duration
		max         time.Duration
	}{
		{
			name:        "thirty seconds",
			recommended: 30 * time.Second,
			min:         24 * time.Second,
			max:         30 * time.Second,
		},
		{
			name:        "one second",
			recommended: time.Second,
			min:         800 * time.Millisecond,
			max:         time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 20 {
				got := randomizedRegistrationKeepAliveInterval(tt.recommended)
				if got < tt.min || got > tt.max {
					t.Fatalf("randomizedRegistrationKeepAliveInterval(%v) = %v, want [%v, %v]", tt.recommended, got, tt.min, tt.max)
				}
			}
		})
	}
}

func useRegistrationKeepAliveInterval(t *testing.T, registrar *Registrar, interval time.Duration) {
	t.Helper()
	registrar.keepAliveInterval = func(time.Duration) time.Duration {
		return interval
	}
}

func registerResponseWithViaKeep(svc *Registrar, keep string) sip.Message {
	req := svc.buildRegister(nil, nil)
	resp := newResponse(req, 200, "OK")
	resp.Headers.Set("Via", strings.Replace(req.Header("Via"), ";keep", ";keep="+keep, 1))
	return resp
}

func registerResponseWithoutViaKeep(svc *Registrar) sip.Message {
	req := svc.buildRegister(nil, nil)
	resp := newResponse(req, 200, "OK")
	resp.Headers.Set("Via", strings.Replace(req.Header("Via"), ";keep", "", 1))
	return resp
}

func currentRegistrationKeepAlive(t *testing.T, svc *Registrar) *registrationKeepAlive {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	return svc.registrationKeepAlive
}

func transportWriteAt(t *testing.T, transport *stubTransport, index int) []byte {
	t.Helper()
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if index < 0 || index >= len(transport.writes) {
		t.Fatalf("write index %d out of range, len=%d", index, len(transport.writes))
	}
	return append([]byte(nil), transport.writes[index]...)
}

func TestCloseSecureResourcesWithRetiredUnprotectedTransport(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(fmt.Sprintf("terminal=%t", terminal), func(t *testing.T) {
			secure := newTCPTransport(45000, 5060)
			retired := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, secure, stubCard{})
			defer func() {
				if err := svc.Close(); err != nil {
					t.Error(err)
				}
				if err := svc.sess.Close(); err != nil {
					t.Error(err)
				}
			}()
			resources := secureResources{unprotectedPrimary: retired}
			mode := secureCleanupReset
			if terminal {
				mode = secureCleanupShutdown
			}
			err := resources.close(svc.sess, mode)
			if terminal && err != nil {
				t.Fatalf("terminal cleanup: %v", err)
			}
			if !terminal && !errors.Is(err, session.ErrTransportInactive) {
				t.Fatalf("live reset error = %v", err)
			}
			secure.mu.Lock()
			closed := secure.closeCount
			secure.mu.Unlock()
			if terminal && closed != 1 {
				t.Fatalf("secure transport closed %d times, want 1", closed)
			}
			if !terminal && closed != 0 {
				t.Fatalf("live reset closed secure transport")
			}
		})
	}
}

func TestRegisterFollowsCurrentCell(t *testing.T) {
	const fdd = "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112341234567"
	const tdd = "3GPP-E-UTRAN-TDD;utran-cell-id-3gpp=0010112341234568"
	cell := fdd
	svc := newTestService(t, Config{
		AccessNetworkInfo:        fdd,
		CurrentAccessNetworkInfo: func() string { return cell },
		CellularAccess:           true, GeolocationCountry: "GB",
		GeolocationPIDFRegister: []int{pidf.GeolocationPIDFNonEmergencyWiFi},
	}, newUDPTransport(5062, 5060), stubCard{})
	for _, next := range []string{fdd, tdd, ""} {
		cell = next
		msg := svc.buildRegister(nil, nil)
		if got := msg.Header("P-Access-Network-Info"); got != next {
			t.Fatalf("PANI = %q, want %q", got, next)
		}
		if msg.Header("Geolocation") != "" || len(msg.Body) != 0 {
			t.Fatal("cellular REGISTER sent WiFi PIDF")
		}
	}
}
