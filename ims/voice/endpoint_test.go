package voice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/damonto/ims-go/ims/pidf"
	"github.com/damonto/ims-go/ims/registration"
	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	usim "github.com/damonto/wwan-go/sim"
)

type voiceStubCard struct{}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func closeEndpointAfterTest(t *testing.T, endpoint *Endpoint) {
	t.Helper()
	if err := endpoint.Close(); err != nil {
		t.Errorf("Endpoint.Close() error = %v", err)
	}
}

func closeStackAfterTest(t *testing.T, stack *session.Stack) {
	t.Helper()
	if err := stack.Close(); err != nil {
		t.Errorf("Stack.Close() error = %v", err)
	}
}

func closeEndpointAndStackAfterTest(t *testing.T, endpoint *Endpoint, stack *session.Stack) {
	t.Helper()
	closeEndpointAfterTest(t, endpoint)
	closeStackAfterTest(t, stack)
}

type voiceStubTransport struct {
	local  net.Addr
	remote net.Addr

	mu      sync.Mutex
	writes  [][]byte
	readCh  chan []byte
	closed  chan struct{}
	onWrite func(sip.Message)
}

type voiceMediaTransport struct {
	local       *net.UDPAddr
	onConfigure func(MediaConfig)

	mu       sync.Mutex
	remote   net.Addr
	onPacket func(MediaPacket)
	closed   bool
	rtcpCh   chan []byte
}

type voiceRTPOnlyMediaTransport struct {
	local *net.UDPAddr

	mu       sync.Mutex
	remote   net.Addr
	onPacket func(MediaPacket)
	closed   bool
	writeCh  chan []byte
}

type voiceFixedMediaTransport struct {
	closed bool
}

func newVoiceStubTransport() *voiceStubTransport {
	return &voiceStubTransport{
		local:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5062},
		remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060},
		readCh: make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func secureRegistrationConfig(transport *voiceStubTransport, cfg registration.Config) registration.Config {
	cfg.DialSecureUDP = func(ctx context.Context, secure session.SecureUDPConfig) (session.Transport, error) {
		return transport, nil
	}
	cfg.DialSecureTCP = func(ctx context.Context, secure session.SecureTCPConfig) (session.Transport, error) {
		return transport, nil
	}
	return cfg
}

func newTestRegistrar(cfg registration.Config, sess *session.Stack, card registration.Card) (*registration.Registrar, error) {
	if len(cfg.IPSecIntegrityAlgorithms) == 0 {
		cfg.IPSecIntegrityAlgorithms = []string{"hmac-sha-1-96"}
	}
	if len(cfg.IPSecEncryptionAlgorithms) == 0 {
		cfg.IPSecEncryptionAlgorithms = []string{"null", "aes-cbc"}
	}
	if len(cfg.IPSecModes) == 0 {
		cfg.IPSecModes = []string{"trans", "UDP-enc-tun"}
	}
	return registration.New(cfg, sess, card)
}

func (voiceStubCard) IMSI() string { return "001010123456789" }

func (voiceStubCard) MCC() string { return "001" }

func (voiceStubCard) MNC() string { return "001" }

func (voiceStubCard) AKA(context.Context, []byte, []byte) (usim.AKAResult, error) {
	return usim.AKAResult{
		RES: []byte("password"),
		CK:  []byte("call-test-ck"),
		IK:  []byte("call-test-ik"),
	}, nil
}

func (t *voiceStubTransport) LocalAddr() net.Addr { return t.local }

func (t *voiceStubTransport) RemoteAddr() net.Addr { return t.remote }

func (t *voiceStubTransport) ReadPacket(ctx context.Context) ([]byte, net.Addr, error) {
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-t.closed:
		return nil, nil, errors.New("transport is closed")
	case pkt := <-t.readCh:
		return pkt, t.remote, nil
	}
}

func (t *voiceStubTransport) WritePacket(ctx context.Context, data []byte) error {
	t.mu.Lock()
	t.writes = append(t.writes, append([]byte(nil), data...))
	onWrite := t.onWrite
	t.mu.Unlock()
	if onWrite != nil {
		var msg sip.Message
		if _, err := msg.ReadMessage(bytes.NewReader(data)); err == nil {
			onWrite(msg)
		}
	}
	return nil
}

func (t *voiceStubTransport) Close() error {
	select {
	case <-t.closed:
	default:
		close(t.closed)
	}
	return nil
}

func (t *voiceStubTransport) queue(msg sip.Message) {
	t.readCh <- marshalSIPMessageForTest(msg)
}

func marshalSIPMessageForTest(msg sip.Message) []byte {
	data, err := msg.MarshalBinary()
	if err != nil {
		panic(err)
	}
	return data
}

func (t *voiceStubTransport) countMethod(method string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	count := 0
	for _, data := range t.writes {
		var msg sip.Message
		if _, err := msg.ReadMessage(bytes.NewReader(data)); err != nil {
			continue
		}
		if msg.Method() == method {
			count++
		}
	}
	return count
}

func (t *voiceStubTransport) messagesByMethod(method string) []sip.Message {
	t.mu.Lock()
	defer t.mu.Unlock()
	var messages []sip.Message
	for _, data := range t.writes {
		var msg sip.Message
		if _, err := msg.ReadMessage(bytes.NewReader(data)); err != nil {
			continue
		}
		if msg.Method() == method {
			messages = append(messages, msg)
		}
	}
	return messages
}

func (t *voiceStubTransport) messagesByStatus(code int, cseqMethod string) []sip.Message {
	t.mu.Lock()
	defer t.mu.Unlock()
	var messages []sip.Message
	for _, data := range t.writes {
		var msg sip.Message
		if _, err := msg.ReadMessage(bytes.NewReader(data)); err != nil {
			continue
		}
		if msg.StatusCode() == code && (cseqMethod == "" || sip.CSeqMethod(msg.Header("CSeq")) == cseqMethod) {
			messages = append(messages, msg)
		}
	}
	return messages
}

func (t *voiceMediaTransport) LocalAddr() net.Addr { return t.local }

func (t *voiceMediaTransport) RemoteAddr() net.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.remote
}

func (t *voiceMediaTransport) ConfigureRemote(ctx context.Context, cfg MediaConfig) error {
	if t.onConfigure != nil {
		t.onConfigure(cfg)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.remote = &net.UDPAddr{IP: append(net.IP(nil), cfg.RemoteIP...), Port: cfg.RemotePort}
	t.onPacket = cfg.OnPacket
	return nil
}

func (t *voiceMediaTransport) ReadPacket(ctx context.Context) ([]byte, net.Addr, error) {
	<-ctx.Done()
	return nil, nil, ctx.Err()
}

func (t *voiceMediaTransport) WritePacket(ctx context.Context, data []byte) error { return nil }

func (t *voiceMediaTransport) WriteRTCP(ctx context.Context, data []byte) error {
	t.mu.Lock()
	ch := t.rtcpCh
	t.mu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case ch <- append([]byte(nil), data...):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *voiceMediaTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	return nil
}

func (t *voiceMediaTransport) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

func (t *voiceFixedMediaTransport) LocalAddr() net.Addr  { return nil }
func (t *voiceFixedMediaTransport) RemoteAddr() net.Addr { return nil }

func (t *voiceFixedMediaTransport) ReadPacket(ctx context.Context) ([]byte, net.Addr, error) {
	<-ctx.Done()
	return nil, nil, ctx.Err()
}

func (t *voiceFixedMediaTransport) WritePacket(context.Context, []byte) error { return nil }

func (t *voiceFixedMediaTransport) Close() error {
	t.closed = true
	return nil
}

func (t *voiceMediaTransport) notify(packet MediaPacket) {
	t.mu.Lock()
	onPacket := t.onPacket
	t.mu.Unlock()
	if onPacket != nil {
		onPacket(packet)
	}
}

func (t *voiceRTPOnlyMediaTransport) LocalAddr() net.Addr { return t.local }

func (t *voiceRTPOnlyMediaTransport) RemoteAddr() net.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.remote
}

func (t *voiceRTPOnlyMediaTransport) ConfigureRemote(ctx context.Context, cfg MediaConfig) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.remote = &net.UDPAddr{IP: append(net.IP(nil), cfg.RemoteIP...), Port: cfg.RemotePort}
	t.onPacket = cfg.OnPacket
	return nil
}

func (t *voiceRTPOnlyMediaTransport) ReadPacket(ctx context.Context) ([]byte, net.Addr, error) {
	<-ctx.Done()
	return nil, nil, ctx.Err()
}

func (t *voiceRTPOnlyMediaTransport) WritePacket(ctx context.Context, data []byte) error {
	t.mu.Lock()
	ch := t.writeCh
	t.mu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case ch <- append([]byte(nil), data...):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *voiceRTPOnlyMediaTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	return nil
}

func callOK(req sip.Message) sip.Message {
	resp := sip.NewResponse(200, "OK")
	resp.Headers = sip.ResponseHeaders(req, 200)
	resp.Headers = sip.UpsertHeader(resp.Headers, "To", sip.WithTag(req.Header("To"), "", "remote-tag"))
	resp.Headers.Add("Contact", "<sip:remote@192.0.2.10:5060>")
	resp.Headers.Add("Content-Type", "application/sdp")
	resp.Body = []byte("v=0\r\n" +
		"o=- 1 1 IN IP4 192.0.2.10\r\n" +
		"s=-\r\n" +
		"c=IN IP4 192.0.2.10\r\n" +
		"t=0 0\r\n" +
		"m=audio 50000 RTP/AVP 104 110\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\n" +
		"a=rtpmap:110 telephone-event/16000\r\n" +
		"a=ptime:20\r\n")
	return resp
}

func callOKWithoutSDP(req sip.Message, tag string) sip.Message {
	resp := sip.NewResponse(200, "OK")
	resp.Headers = sip.ResponseHeaders(req, 200)
	resp.Headers = sip.UpsertHeader(resp.Headers, "To", sip.WithTag(req.Header("To"), "", tag))
	resp.Headers.Add("Contact", "<sip:remote@192.0.2.10:5060>")
	return resp
}

func trying(req sip.Message) sip.Message {
	return callStatus(req, 100, "Trying")
}

func cancelOK(req sip.Message) sip.Message {
	return callStatus(req, 200, "OK")
}

func okForRequest(req sip.Message) sip.Message {
	return callStatus(req, 200, "OK")
}

func inviteTerminated(req sip.Message) sip.Message {
	resp := callStatus(req, 487, "Request Terminated")
	resp.Headers = sip.UpsertHeader(resp.Headers, "To", sip.WithTag(req.Header("To"), "", "remote-tag"))
	return resp
}

func reliableCallProgress(req sip.Message) sip.Message {
	resp := sip.NewResponse(183, "Session Progress")
	resp.Headers = sip.ResponseHeaders(req, 183)
	resp.Headers = sip.UpsertHeader(resp.Headers, "To", sip.WithTag(req.Header("To"), "", "early-tag"))
	resp.Headers.Add("Require", "100rel")
	resp.Headers.Add("RSeq", "7")
	resp.Headers.Add("Contact", "<sip:early@192.0.2.10:5060>")
	resp.Headers.Add("Record-Route", "<sip:pcscf.example.com;lr>")
	resp.Headers.Add("Content-Type", "application/sdp")
	resp.Body = []byte("v=0\r\n" +
		"o=- 1 1 IN IP4 192.0.2.10\r\n" +
		"s=-\r\n" +
		"c=IN IP4 192.0.2.10\r\n" +
		"t=0 0\r\n" +
		"m=audio 50000 RTP/AVP 104 110\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\n" +
		"a=rtpmap:110 telephone-event/16000\r\n" +
		"a=ptime:20\r\n")
	return resp
}

func earlyDialogTerminated(req sip.Message, tag string) sip.Message {
	resp := sip.NewResponse(199, "Early Dialog Terminated")
	resp.Headers = sip.ResponseHeaders(req, 199)
	resp.Headers = sip.UpsertHeader(resp.Headers, "To", sip.WithTag(req.Header("To"), "", tag))
	return resp
}

func byeForConfirmedDialog(ok sip.Message) sip.Message {
	msg := sip.NewRequest("BYE", sip.AddressURI(ok.Header("Contact")))
	msg.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKbye")
	msg.Headers.Add("From", ok.Header("To"))
	msg.Headers.Add("To", ok.Header("From"))
	msg.Headers.Add("Call-ID", ok.Header("Call-ID"))
	msg.Headers.Add("CSeq", "2 BYE")
	return msg
}

func callStatus(req sip.Message, code int, reason string) sip.Message {
	resp := sip.NewResponse(code, reason)
	resp.Headers = sip.ResponseHeaders(req, code)
	return resp
}

func delayedInvite() sip.Message {
	msg := sip.NewRequest("INVITE", "sip:001010123456789@192.0.2.20:5062")
	msg.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKdelayed")
	msg.Headers.Add("From", "<sip:caller@example.com>;tag=remote-tag")
	msg.Headers.Add("To", "<sip:001010123456789@example.com>")
	msg.Headers.Add("Call-ID", "delayed-offer-call")
	msg.Headers.Add("CSeq", "1 INVITE")
	msg.Headers.Add("Contact", "<sip:caller@192.0.2.10:5060>")
	return msg
}

func reliableDelayedInvite() sip.Message {
	msg := delayedInvite()
	msg.Headers.Add("Supported", "100rel")
	msg.Headers.Add("Allow", sip.DefaultClientAllow)
	return msg
}

func inviteWithSDP() sip.Message {
	msg := delayedInvite()
	msg.Headers.Set("Call-ID", "offer-call")
	msg.Headers.Add("Content-Type", "application/sdp")
	msg.Body = []byte("v=0\r\n" +
		"o=- 1 1 IN IP4 192.0.2.10\r\n" +
		"s=-\r\n" +
		"c=IN IP4 192.0.2.10\r\n" +
		"t=0 0\r\n" +
		"m=audio 50000 RTP/AVP 104 110\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\n" +
		"a=rtpmap:110 telephone-event/16000\r\n" +
		"a=ptime:20\r\n")
	return msg
}

func prackForReliableProvisional(invite, provisional sip.Message) sip.Message {
	msg := sip.NewRequest("PRACK", sip.AddressURI(provisional.Header("Contact")))
	msg.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKprack")
	msg.Headers.Add("From", invite.Header("From"))
	msg.Headers.Add("To", provisional.Header("To"))
	msg.Headers.Add("Call-ID", invite.Header("Call-ID"))
	msg.Headers.Add("CSeq", "2 PRACK")
	msg.Headers.Add("RAck", provisional.Header("RSeq")+" 1 INVITE")
	msg.Headers.Add("Content-Type", "application/sdp")
	msg.Body = []byte("v=0\r\n" +
		"o=- 2 1 IN IP4 192.0.2.10\r\n" +
		"s=-\r\n" +
		"c=IN IP4 192.0.2.10\r\n" +
		"t=0 0\r\n" +
		"m=audio 50000 RTP/AVP 104 110\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\n" +
		"a=rtpmap:110 telephone-event/16000\r\n" +
		"a=ptime:20\r\n")
	return msg
}

func prackWithoutSDPForReliableProvisional(invite, provisional sip.Message) sip.Message {
	msg := prackForReliableProvisional(invite, provisional)
	msg.Headers.Del("Content-Type")
	msg.Body = nil
	return msg
}

func cancelForInvite(invite sip.Message) sip.Message {
	msg := sip.NewRequest("CANCEL", sip.RequestURI(invite))
	msg.Headers.Add("Via", invite.Header("Via"))
	msg.Headers.Add("From", invite.Header("From"))
	msg.Headers.Add("To", invite.Header("To"))
	msg.Headers.Add("Call-ID", invite.Header("Call-ID"))
	msg.Headers.Add("CSeq", "1 CANCEL")
	return msg
}

func ackWithoutSDP(invite, ok sip.Message) sip.Message {
	msg := sip.NewRequest("ACK", sip.AddressURI(ok.Header("Contact")))
	msg.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKack")
	msg.Headers.Add("From", invite.Header("From"))
	msg.Headers.Add("To", ok.Header("To"))
	msg.Headers.Add("Call-ID", invite.Header("Call-ID"))
	msg.Headers.Add("CSeq", "1 ACK")
	return msg
}

func delayedOfferACK(invite, ok sip.Message) sip.Message {
	msg := sip.NewRequest("ACK", sip.AddressURI(ok.Header("Contact")))
	msg.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKdelayedack")
	msg.Headers.Add("From", invite.Header("From"))
	msg.Headers.Add("To", ok.Header("To"))
	msg.Headers.Add("Call-ID", invite.Header("Call-ID"))
	msg.Headers.Add("CSeq", "1 ACK")
	msg.Headers.Add("Content-Type", "application/sdp")
	msg.Body = []byte("v=0\r\n" +
		"o=- 2 1 IN IP4 192.0.2.10\r\n" +
		"s=-\r\n" +
		"c=IN IP4 192.0.2.10\r\n" +
		"t=0 0\r\n" +
		"m=audio 50000 RTP/AVP 104 110\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\n" +
		"a=rtpmap:110 telephone-event/16000\r\n" +
		"a=ptime:20\r\n")
	return msg
}

func waitForCallEvent(events <-chan CallEvent, state CallState, cause string, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case event := <-events:
			if event.State == state && event.Cause == cause {
				return true
			}
		case <-timer.C:
			return false
		}
	}
}

func nextCallEvent(t *testing.T, events <-chan CallEvent, state CallState, cause string, timeout time.Duration) CallEvent {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case event := <-events:
			if event.State == state && event.Cause == cause {
				return event
			}
		case <-timer.C:
			t.Fatalf("call event not observed: state=%s cause=%q", state, cause)
		}
	}
}

func waitForCallTest(fn func() bool) bool {
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fn()
}
func TestCallStateTransitions(t *testing.T) {
	tests := []struct {
		name string
		from CallState
		to   CallState
		want bool
	}{
		{name: "new call may enter dialing", to: CallStateDialing, want: true},
		{name: "dialing can ring", from: CallStateDialing, to: CallStateRinging, want: true},
		{name: "dialing can enter early media", from: CallStateDialing, to: CallStateEarlyMedia, want: true},
		{name: "ringing can answer", from: CallStateRinging, to: CallStateAnswering, want: true},
		{name: "ringing can be confirmed after reliable provisional", from: CallStateRinging, to: CallStateConfirmed, want: true},
		{name: "answering becomes active", from: CallStateAnswering, to: CallStateActive, want: true},
		{name: "confirmed can become active", from: CallStateConfirmed, to: CallStateActive, want: true},
		{name: "active can end", from: CallStateActive, to: CallStateEnding, want: true},
		{name: "any non terminal can fail", from: CallStateRinging, to: CallStateFailed, want: true},
		{name: "ended cannot become active", from: CallStateEnded, to: CallStateActive},
		{name: "failed cannot become ringing", from: CallStateFailed, to: CallStateRinging},
		{name: "ending cannot go active", from: CallStateEnding, to: CallStateActive},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := callCanTransition(tt.from, tt.to); got != tt.want {
				t.Fatalf("callCanTransition(%q, %q) = %t, want %t", tt.from, tt.to, got, tt.want)
			}
		})
	}
}
func TestTargetURI(t *testing.T) {
	transport := newVoiceStubTransport()
	sess, err := session.Open(session.Config{}, transport)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer func() {
		closeStackAfterTest(t, sess)
	}()
	reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
		PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
		PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
		HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
		IMEI:            "123456789012345",
	}, sess, voiceStubCard{})
	if err != nil {
		t.Fatalf("registration.New() error = %v", err)
	}
	svc := &Endpoint{reg: reg}

	tests := []struct {
		name         string
		to           string
		format       RequestURIFormat
		phoneContext string
		want         string
	}{
		{
			name: "global number",
			to:   "+12242255559",
			want: "sip:+12242255559@ims.mnc001.mcc001.3gppnetwork.org;user=phone",
		},
		{
			name: "local number",
			to:   "55559",
			want: "sip:55559;phone-context=ims.mnc001.mcc001.3gppnetwork.org@ims.mnc001.mcc001.3gppnetwork.org;user=phone",
		},
		{
			name:   "local number as tel uri",
			to:     "55559",
			format: RequestURIFormatTEL,
			want:   "tel:55559;phone-context=ims.mnc001.mcc001.3gppnetwork.org",
		},
		{
			name:         "local number uses configured phone context",
			to:           "55559",
			format:       RequestURIFormatTEL,
			phoneContext: "phone-context.example.net",
			want:         "tel:55559;phone-context=phone-context.example.net",
		},
		{
			name:   "global number as tel uri",
			to:     "+15551234567",
			format: RequestURIFormatTEL,
			want:   "tel:+15551234567",
		},
		{
			name: "sip uri",
			to:   "sip:remote@example.com",
			want: "sip:remote@example.com",
		},
		{
			name: "tel uri",
			to:   "tel:+12242255559",
			want: "tel:+12242255559",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc.cfg.RequestURIFormat = tt.format
			svc.cfg.PhoneContextDomain = tt.phoneContext
			if got := svc.targetURI(tt.to); got != tt.want {
				t.Fatalf("targetURI() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIncomingCallerNumber(t *testing.T) {
	tests := []struct {
		name    string
		headers sip.Headers
		want    string
	}{
		{
			name: "att sip uri",
			headers: sip.Headers{
				{Name: "From", Value: "<sip:+12242255559@one.att.net;user=phone;isup-oli=00>;tag=remote"},
			},
			want: "+12242255559",
		},
		{
			name: "tel uri",
			headers: sip.Headers{
				{Name: "From", Value: "<tel:+12242255559>;tag=remote"},
			},
			want: "+12242255559",
		},
		{
			name: "local sip user with phone context",
			headers: sip.Headers{
				{Name: "From", Value: "<sip:55559;phone-context=one.att.net@one.att.net;user=phone>;tag=remote"},
			},
			want: "55559",
		},
		{
			name: "asserted identity wins",
			headers: sip.Headers{
				{Name: "P-Asserted-Identity", Value: "<sip:+12242255558@one.att.net;user=phone>"},
				{Name: "From", Value: "<sip:+12242255559@one.att.net;user=phone>;tag=remote"},
			},
			want: "+12242255558",
		},
		{
			name:    "sip user without phone params",
			headers: sip.Headers{{Name: "From", Value: "<sip:anonymous@anonymous.invalid>;tag=remote"}},
			want:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := sip.NewRequest("INVITE", "sip:callee@example.com")
			msg.Headers = tt.headers
			if got := incomingCallerNumber(msg); got != tt.want {
				t.Fatalf("incomingCallerNumber() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDialUsesSIPAssociatedURIForOriginatingIdentity(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "tel default public identity has sip alias"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(secureRegistrationConfig(transport, registration.Config{Logger: testLogger(),
				PrivateIdentity:   "001010123456789@one.att.net",
				PublicIdentity:    "sip:001010123456789@one.att.net",
				HomeDomain:        "one.att.net",
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbcc",
				IMEI:              "123456789012345",
			}), sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "REGISTER" {
					return
				}
				if transport.countMethod("REGISTER") == 1 {
					resp := callStatus(msg, 401, "Unauthorized")
					resp.Headers.Add("WWW-Authenticate", `Digest realm="one.att.net",nonce="AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI=",algorithm=AKAv1-MD5,qop="auth"`)
					resp.Headers.Add("Security-Server", `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=4062;port-s=4060;prot=esp;spi-c=0000001111;spi-s=0000002222`)
					transport.queue(resp)
					return
				}
				resp := callStatus(msg, 200, "OK")
				resp.Headers.Add("P-Associated-URI", "<tel:+15551234567>,<sip:+15551234567@one.att.net;user=phone>")
				resp.Headers.Add("Service-Route", "<sip:pcscf.example.com;lr>")
				transport.queue(resp)
			}
			if err := reg.Register(t.Context()); err != nil {
				t.Fatalf("Register() error = %v", err)
			}

			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				const want = "sip:+15551234567@one.att.net;user=phone"
				if got := msg.Header("From"); !strings.Contains(got, "<"+want+">;") {
					t.Fatalf("INVITE From = %q, want SIP associated URI", got)
				}
				if got := msg.Header("P-Preferred-Identity"); got != "<"+want+">" {
					t.Fatalf("INVITE P-Preferred-Identity = %q, want <%s>", got, want)
				}
				transport.queue(callOK(msg))
			}
			if _, err := svc.Dial(t.Context(), DialRequest{To: "+12242255559"}); err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
		})
	}
}

func TestDialIncludesGeolocationPIDFWhenConfigured(t *testing.T) {
	tests := []struct {
		name                string
		cfg                 Config
		req                 DialRequest
		wantPIDF            bool
		wantCurrentLocation bool
		wantRequestURI      string
	}{
		{
			name: "cellular call ignores WiFi policy",
			cfg:  Config{CellularAccess: true, GeolocationPIDFInvite: []int{GeolocationPIDFNonEmergencyWiFi}, GeolocationCountry: "US"},
			req:  DialRequest{To: "+12025550120"},
		},
		{
			name:     "cellular emergency uses cellular policy",
			cfg:      Config{CellularAccess: true, GeolocationPIDFInvite: []int{GeolocationPIDFEmergencyCell}, GeolocationCountry: "US"},
			req:      DialRequest{To: "911", Emergency: true},
			wantPIDF: true, wantCurrentLocation: true, wantRequestURI: emergencyServiceURNSOS,
		},
		{
			name: "unknown country omits PIDF",
			cfg:  Config{GeolocationPIDFInvite: []int{GeolocationPIDFNonEmergencyWiFi}},
			req:  DialRequest{To: "+12025550120"},
		},
		{
			name: "non emergency wifi setting adds pidf",
			cfg: Config{
				GeolocationPIDFInvite: []int{GeolocationPIDFNonEmergencyWiFi},
				GeolocationCountry:    "US",
			},
			req:      DialRequest{To: "+12242255559"},
			wantPIDF: true,
		},
		{
			name: "pixel emergency-only setting omits pidf for normal calls",
			cfg: Config{
				GeolocationPIDFInvite: []int{GeolocationPIDFEmergencyCell, GeolocationPIDFEmergencyWiFi},
				GeolocationCountry:    "US",
			},
			req: DialRequest{To: "+12242255559"},
		},
		{
			name: "emergency wifi setting adds pidf for emergency calls",
			cfg: Config{
				GeolocationPIDFInvite: []int{GeolocationPIDFEmergencyWiFi},
				GeolocationCountry:    "US",
			},
			req:                 DialRequest{To: "911", Emergency: true},
			wantPIDF:            true,
			wantCurrentLocation: true,
			wantRequestURI:      emergencyServiceURNSOS,
		},
		{
			name: "emergency urn setting selects sub service urn",
			cfg: Config{
				GeolocationPIDFInvite: []int{GeolocationPIDFEmergencyWiFi},
				GeolocationCountry:    "US",
			},
			req: DialRequest{
				To:           "911",
				Emergency:    true,
				EmergencyURN: "urn:endpoint:sos.police",
			},
			wantPIDF:            true,
			wantCurrentLocation: true,
			wantRequestURI:      "urn:endpoint:sos.police",
		},
		{
			name: "short code adds pidf for carrier service numbers",
			cfg: Config{
				GeolocationPIDFInvite: []int{GeolocationPIDFEmergencyCell, GeolocationPIDFEmergencyWiFi},
				PIDFShortCodes:        []string{"211"},
				GeolocationCountry:    "US",
			},
			req:      DialRequest{To: "tel:211"},
			wantPIDF: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity:   "001010123456789@one.att.net",
				PublicIdentity:    "sip:001010123456789@one.att.net",
				HomeDomain:        "one.att.net",
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbcc",
				IMEI:              "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			cfg := tt.cfg
			cfg.Logger = testLogger()
			svc, err := New(cfg, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				if tt.wantRequestURI != "" {
					if got := sip.RequestURI(msg); got != tt.wantRequestURI {
						t.Fatalf("INVITE Request-URI = %q, want %q", got, tt.wantRequestURI)
					}
					if got := msg.Header("To"); got != "<"+tt.wantRequestURI+">" {
						t.Fatalf("INVITE To = %q, want <%s>", got, tt.wantRequestURI)
					}
				}
				body, ok := sdpBody(msg)
				if !ok {
					t.Fatal("sdpBody() ok = false, want SDP part")
				}
				if !strings.Contains(string(body), "m=audio ") {
					t.Fatalf("SDP body = %q, want audio media", string(body))
				}
				if tt.wantPIDF {
					if got := msg.Header("Accept"); !strings.Contains(got, "application/pidf+xml") {
						t.Fatalf("INVITE Accept = %q, want PIDF support", got)
					}
					if got := msg.Header("Geolocation"); !strings.HasPrefix(got, "<cid:pidf-") {
						t.Fatalf("INVITE Geolocation = %q, want cid PIDF reference", got)
					}
					if got := msg.Header("Geolocation-Routing"); got != "yes" {
						t.Fatalf("INVITE Geolocation-Routing = %q, want yes", got)
					}
					if !strings.Contains(string(msg.Body), "application/pidf+xml") || !strings.Contains(string(msg.Body), "<country>US</country>") {
						t.Fatalf("INVITE body missing PIDF country:\n%s", string(msg.Body))
					}
				} else {
					if got := msg.Header("Accept"); got != "application/sdp" {
						t.Fatalf("INVITE Accept = %q, want application/sdp", got)
					}
					if got := msg.Header("Geolocation"); got != "" {
						t.Fatalf("INVITE Geolocation = %q, want empty", got)
					}
					if strings.Contains(string(msg.Body), "application/pidf+xml") {
						t.Fatalf("INVITE body contains PIDF, want SDP only:\n%s", string(msg.Body))
					}
				}
				if tt.wantCurrentLocation {
					if got := msg.Header("Recv-Info"); !sip.TokenListContains(got, currentLocationDiscoveryInfoPackage) {
						t.Fatalf("INVITE Recv-Info = %q, want %q", got, currentLocationDiscoveryInfoPackage)
					}
					if got := msg.Header("Accept"); !strings.Contains(got, currentLocationDiscoveryContentType) {
						t.Fatalf("INVITE Accept = %q, want current location discovery MIME", got)
					}
				} else if got := msg.Header("Recv-Info"); got != "" {
					t.Fatalf("INVITE Recv-Info = %q, want empty", got)
				}
				transport.queue(callOK(msg))
			}
			if _, err := svc.Dial(t.Context(), tt.req); err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
		})
	}
}

func TestVoiceContactValuesUseRegisteredURI(t *testing.T) {
	tests := []struct {
		name        string
		state       registration.State
		wantRequest string
	}{
		{
			name: "single registration",
			state: registration.State{
				ContactURI: "sip:opaque@127.0.0.1:5062;transport=tcp",
				IMEI:       "123456789012345",
			},
			wantRequest: "sip:opaque@127.0.0.1:5062;transport=tcp",
		},
		{
			name: "outbound registration",
			state: registration.State{
				ContactURI: "sip:opaque@[2001:db8::20]:5062;transport=tcp",
				Flow:       registration.Flow{Outbound: true},
			},
			wantRequest: "sip:opaque@[2001:db8::20]:5062;transport=tcp;ob",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := contactValue(tt.state)
			if got := sip.AddressURI(response); got != tt.state.ContactURI {
				t.Fatalf("contactValue() URI = %q, want %q", got, tt.state.ContactURI)
			}
			request := requestContactValue(tt.state)
			if got := sip.AddressURI(request); got != tt.wantRequest {
				t.Fatalf("requestContactValue() URI = %q, want %q", got, tt.wantRequest)
			}
			if strings.Contains(response, "+sip.instance") || strings.Contains(request, "+sip.instance") {
				t.Fatalf("Contact values = %q / %q, want no +sip.instance", response, request)
			}
		})
	}
}

func TestEmergencyCurrentLocationDiscoveryOneShotPublishesPIDF(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "oneShot request",
			body: `<?xml version="1.0" encoding="UTF-8"?><requestForLocationInformation><oneShot/></requestForLocationInformation>`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity:   "001010123456789@one.att.net",
				PublicIdentity:    "sip:001010123456789@one.att.net",
				HomeDomain:        "one.att.net",
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbcc",
				IMEI:              "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{
				GeolocationPIDFInvite: []int{GeolocationPIDFEmergencyWiFi},
				GeolocationCountry:    "US",
				Logger:                testLogger(),
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "PUBLISH":
					if got := msg.Header("Event"); got != presenceEventPackage {
						t.Errorf("PUBLISH Event = %q, want %q", got, presenceEventPackage)
					}
					if got := msg.Header("Content-Type"); got != "application/pidf+xml" {
						t.Errorf("PUBLISH Content-Type = %q, want application/pidf+xml", got)
					}
					if !strings.Contains(string(msg.Body), "<country>US</country>") {
						t.Errorf("PUBLISH body = %q, want PIDF country", string(msg.Body))
					}
					transport.queue(okForRequest(msg))
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "911", Emergency: true})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			call.mu.Lock()
			info := sip.NewRequest("INFO", call.targetURI)
			info.Headers.Add("Via", "SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKcurrentlocation")
			info.Headers.Add("From", call.remoteTo)
			info.Headers.Add("To", fmt.Sprintf("<%s>;tag=%s", call.localURI, call.localTag))
			info.Headers.Add("Call-ID", call.id)
			call.mu.Unlock()
			info.Headers.Add("CSeq", "2 INFO")
			info.Headers.Add("Info-Package", currentLocationDiscoveryInfoPackage)
			info.Headers.Add("Content-Type", currentLocationDiscoveryContentType)
			info.Headers.Add("Content-Disposition", currentLocationDiscoveryDisposition)
			info.Body = []byte(tt.body)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: info, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest(INFO) error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest(INFO) handled = false, want true")
			}
			if got := transport.messagesByStatus(sipStatusOK, "INFO"); len(got) != 1 {
				t.Fatalf("200 INFO response count = %d, want 1", len(got))
			}
			if got := transport.messagesByMethod("PUBLISH"); len(got) != 1 {
				t.Fatalf("PUBLISH count = %d, want 1", len(got))
			}
		})
	}
}

func TestDialAcceptsMultipartAnswerSDP(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "final answer carries SDP inside multipart body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity:   "001010123456789@one.att.net",
				PublicIdentity:    "sip:001010123456789@one.att.net",
				HomeDomain:        "one.att.net",
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbcc",
				IMEI:              "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				resp := callOK(msg)
				boundary := "answer-boundary"
				body, err := buildMultipartInviteBody(boundary, "pidf-answer", resp.Body, pidf.Build("sip:remote@one.att.net", "US"))
				if err != nil {
					t.Fatalf("buildMultipartInviteBody() error = %v", err)
				}
				resp.Headers = sip.UpsertHeader(resp.Headers, "Content-Type", `multipart/mixed; boundary=`+boundary)
				resp.Body = body
				transport.queue(resp)
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "+12242255559"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if call.State() != CallStateConfirmed {
				t.Fatalf("call.State() = %q, want %q", call.State(), CallStateConfirmed)
			}
		})
	}
}

func TestSDPBodyMultipartSessionPart(t *testing.T) {
	const boundary = "session-boundary"
	const wantSDP = "v=0\r\nm=audio 49170 RTP/AVP 0\r\n"

	multipartBody := func(t *testing.T, parts ...textproto.MIMEHeader) []byte {
		t.Helper()
		var buf bytes.Buffer
		writer := multipart.NewWriter(&buf)
		if err := writer.SetBoundary(boundary); err != nil {
			t.Fatalf("SetBoundary() error = %v", err)
		}
		for _, header := range parts {
			body := header.Get("X-Test-Body")
			header.Del("X-Test-Body")
			part, err := writer.CreatePart(header)
			if err != nil {
				t.Fatalf("CreatePart() error = %v", err)
			}
			if _, err := part.Write([]byte(body)); err != nil {
				t.Fatalf("part.Write() error = %v", err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		return buf.Bytes()
	}
	part := func(mediaType, body string) textproto.MIMEHeader {
		header := textproto.MIMEHeader{}
		header.Set("Content-Type", mediaType)
		header.Set("X-Test-Body", body)
		return header
	}

	tests := []struct {
		name string
		body []byte
		ok   bool
		want string
	}{
		{
			name: "one SDP session part",
			body: multipartBody(t,
				part("application/sdp", wantSDP),
				part("application/pidf+xml", "<presence/>"),
			),
			ok:   true,
			want: wantSDP,
		},
		{
			name: "duplicate SDP session parts",
			body: multipartBody(t,
				part("application/sdp", wantSDP),
				part("application/sdp", "v=0\r\nm=audio 50000 RTP/AVP 8\r\n"),
			),
		},
		{
			name: "no SDP session part",
			body: multipartBody(t,
				part("application/pidf+xml", "<presence/>"),
			),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := sdpBody(sip.Message{
				Headers: sip.Headers{{Name: "Content-Type", Value: `multipart/mixed; boundary=` + boundary}},
				Body:    tt.body,
			})
			if ok != tt.ok {
				t.Fatalf("sdpBody() ok = %v, want %v", ok, tt.ok)
			}
			if string(got) != tt.want {
				t.Fatalf("sdpBody() body = %q, want %q", string(got), tt.want)
			}
		})
	}
}

func TestAddInviteFeatureTags(t *testing.T) {
	tests := []struct {
		name          string
		cfg           Config
		wantSupported string
	}{
		{
			name:          "disabled",
			cfg:           Config{},
			wantSupported: sip.DefaultClientSupported,
		},
		{
			name: "reliable provisional enabled",
			cfg: Config{
				ReliableProvisional: true,
			},
			wantSupported: sip.DefaultClientSupported + ",100rel",
		},
		{
			name: "preconditions enabled",
			cfg: Config{
				Preconditions: true,
			},
			wantSupported: sip.DefaultClientSupported + ",100rel,precondition",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := sip.NewRequest("INVITE", "sip:remote@example.com")
			msg.Headers.Add("Supported", sip.DefaultClientSupported)

			addInviteFeatureTags(&msg, tt.cfg)

			if got := msg.Header("Supported"); got != tt.wantSupported {
				t.Fatalf("Supported = %q, want %q", got, tt.wantSupported)
			}
		})
	}
}

func TestDialogSnapshotAddsSessionTimerSupportToNonACKRequests(t *testing.T) {
	snap := dialogSnapshot{
		id:           "call-1",
		localURI:     "sip:user@example.com",
		localTag:     "local-1",
		remoteTo:     "<sip:remote@example.com>;tag=remote-1",
		targetURI:    "sip:remote@example.com",
		routeSet:     []string{"<sip:pcscf.example.com;lr>"},
		inviteSeq:    1,
		sessionTimer: true,
		transport:    "TCP",
		contactHost:  "192.0.2.20",
		messagePort:  5062,
		contact:      "<sip:user@192.0.2.20:5062>",
	}
	tests := []struct {
		name      string
		msg       sip.Message
		wantTimer bool
	}{
		{
			name:      "BYE advertises timer",
			msg:       snap.buildDialogRequest("BYE", 2),
			wantTimer: true,
		},
		{
			name: "ACK keeps timer out",
			msg:  snap.buildACK(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sip.TokenListContains(tt.msg.Header("Supported"), sessionTimerOption)
			if got != tt.wantTimer {
				t.Fatalf("Supported = %q, timer present %t, want %t", tt.msg.Header("Supported"), got, tt.wantTimer)
			}
		})
	}
	ack := sip.NewRequest("ACK", snap.targetURI)
	ack.Headers.Add("Require", "sec-agree")
	ack.Headers.Add("Proxy-Require", "sec-agree")
	snap.applyACKRequestPolicy(&ack, nil)
	if ack.Headers.Has("Require") || ack.Headers.Has("Proxy-Require") {
		t.Fatalf("ACK contains forbidden extension requirements: %#v", ack.Headers)
	}
}

func TestVoiceCancelKeepsInviteSupportedOptions(t *testing.T) {
	tests := []struct {
		name      string
		supported []string
	}{
		{name: "outbound", supported: []string{"199,path,sec-agree,outbound"}},
		{name: "repeated headers", supported: []string{"199,path", "outbound,100rel"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			invite := sip.NewRequest("INVITE", "sip:remote@example.com")
			invite.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bK-test")
			invite.Headers.Add("From", "<sip:user@example.com>;tag=local")
			invite.Headers.Add("To", "<sip:remote@example.com>")
			invite.Headers.Add("Call-ID", "call-1")
			invite.Headers.Add("CSeq", "1 INVITE")
			for _, value := range tt.supported {
				invite.Headers.Add("Supported", value)
			}
			cancel := (dialogSnapshot{inviteSeq: 1, inviteRequest: invite}).buildCANCEL("")
			if got := cancel.HeadersByName("Supported"); !slices.Equal(got, tt.supported) {
				t.Fatalf("CANCEL Supported = %q, want %q", got, tt.supported)
			}
		})
	}
}

func TestACKMatchesRetransmittedInviteOKCSeq(t *testing.T) {
	tests := []struct {
		name        string
		inviteSeq   int64
		okCSeq      int64
		ackCSeq     string
		retransmit  bool
		wantMatches bool
	}{
		{
			name:        "initial invite without retransmit state",
			inviteSeq:   1,
			ackCSeq:     "1 ACK",
			wantMatches: true,
		},
		{
			name:        "reinvite ack matches current 2xx retransmit",
			inviteSeq:   1,
			okCSeq:      7,
			ackCSeq:     "7 ACK",
			retransmit:  true,
			wantMatches: true,
		},
		{
			name:       "initial ack does not stop reinvite retransmit",
			inviteSeq:  1,
			okCSeq:     7,
			ackCSeq:    "1 ACK",
			retransmit: true,
		},
		{
			name:      "method must be ack",
			inviteSeq: 1,
			ackCSeq:   "1 INVITE",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{inviteSeq: tt.inviteSeq}
			if tt.retransmit {
				call.pendingACK = &inviteACKWait{cseq: tt.okCSeq, stop: make(chan struct{})}
			}
			msg := sip.NewRequest("ACK", "sip:remote@example.com")
			msg.Headers.Add("CSeq", tt.ackCSeq)

			if got := call.acknowledgeInvite(msg); got != tt.wantMatches {
				t.Fatalf("acknowledgeInvite() = %v, want %v", got, tt.wantMatches)
			}
		})
	}
}

func TestAcknowledgedInviteTimeoutDoesNotEndNextInvite(t *testing.T) {
	call := &Call{state: CallStateActive, endpoint: &Endpoint{logger: testLogger()}}
	req := session.Request{Message: sip.MethodInvite.NewRequest("sip:bob@example.com")}
	req.Message.Headers.Set("CSeq", "2 INVITE")
	previous := call.awaitInviteACKLocked(req, sip.NewResponse(200, "OK"))
	ack := sip.MethodACK.NewRequest("sip:bob@example.com")
	ack.Headers.Set("CSeq", "2 ACK")
	if !call.acknowledgeInvite(ack) {
		t.Fatal("ACK for the first re-INVITE was ignored")
	}
	req.Message.Headers.Set("CSeq", "3 INVITE")
	current := call.awaitInviteACKLocked(req, sip.NewResponse(200, "OK"))
	if err := call.finishWhileAwaitingACK(CallStateEnded, "ack timeout", previous); err != nil {
		t.Fatal(err)
	}
	if current == nil || call.pendingACK != current || call.State() != CallStateActive {
		t.Fatal("expired ACK deadline affected the new INVITE")
	}
}

func TestDialHandlesRetransmittedInvite2xx(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "repeated 200 OK sends another ACK and preserves DTMF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{
				TransactionTimers: session.TransactionTimers{T1: 10 * time.Millisecond, T2: 20 * time.Millisecond},
			}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity:   "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:    "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:        "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:              "123456789012345",
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbcc",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var ok200 sip.Message
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" || ok200.StartLine != "" {
					return
				}
				ok200 = callOK(msg)
				transport.queue(ok200)
			}

			dialCtx, dialCancel := context.WithTimeout(t.Context(), time.Second)
			defer dialCancel()
			call, err := svc.Dial(dialCtx, DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			media := call.Media()
			if media.DTMF == nil || media.DTMF.PayloadType != 110 || media.DTMF.ClockRate != 16000 {
				t.Fatalf("Media() DTMF = %+v, want 110/16000", media.DTMF)
			}
			if !waitForCallTest(func() bool { return transport.countMethod("ACK") == 1 }) {
				t.Fatalf("ACK count = %d, want 1", transport.countMethod("ACK"))
			}

			transport.queue(ok200)
			if !waitForCallTest(func() bool { return transport.countMethod("ACK") == 2 }) {
				t.Fatalf("ACK count after retransmitted 2xx = %d, want 2", transport.countMethod("ACK"))
			}
			call.finish(CallStateEnded, "")
			if handled, err := svc.HandleResponse(t.Context(), ok200); !handled || err != nil {
				t.Fatalf("after call removal: handled %t, error %v", handled, err)
			}
			if acks := transport.messagesByMethod("ACK"); len(acks) != 3 || acks[2].Header("Via") != acks[0].Header("Via") {
				t.Fatal("expected original ACK after call removal")
			}
		})
	}
}

func TestDialPreparesMediaBeforeInvite(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "prepare media sees local port before invite is written"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			prepared := false
			svc, err := New(Config{Logger: testLogger(),
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.LocalPort != 40000 {
						t.Fatalf("PrepareMedia LocalPort = %d, want 40000", cfg.LocalPort)
					}
					if len(cfg.RemoteIP) != 0 || cfg.RemotePort != 0 {
						t.Fatalf("PrepareMedia remote = %v:%d, want empty", cfg.RemoteIP, cfg.RemotePort)
					}
					prepared = true
					return nil, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				if !prepared {
					t.Fatal("INVITE was written before PrepareMedia")
				}
				if got := msg.Header("P-Early-Media"); got != "supported" {
					t.Fatalf("INVITE P-Early-Media = %q, want supported", got)
				}
				if got := msg.Header("Supported"); strings.Contains(got, "100rel") {
					t.Fatalf("INVITE Supported = %q, want no 100rel option tag by default", got)
				}
				if got := msg.Header("Supported"); !strings.Contains(got, "199") {
					t.Fatalf("INVITE Supported = %q, want 199 option tag", got)
				}
				if got := msg.Header("Session-Expires"); got != "" {
					t.Fatalf("INVITE Session-Expires = %q, want empty initial session interval", got)
				}
				if got := msg.Header("Allow"); !strings.Contains(got, "PRACK") {
					t.Fatalf("INVITE Allow = %q, want PRACK", got)
				}
				if got := msg.Header("P-Preferred-Service"); got != mmtelICSI {
					t.Fatalf("INVITE P-Preferred-Service = %q, want %q", got, mmtelICSI)
				}
				if got := msg.Header("Accept-Contact"); !strings.Contains(got, `+g.3gpp.icsi-ref="`+mmtelICSIEncoded+`"`) {
					t.Fatalf("INVITE Accept-Contact = %q, want MMTEL ICSI", got)
				}
				if got := msg.Header("Contact"); !strings.Contains(got, ";audio;") {
					t.Fatalf("INVITE Contact = %q, want audio media feature tag", got)
				}
				transport.queue(callOK(msg))
			}
			if _, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"}); err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
		})
	}
}

func TestHangupCancelsOutgoingDialBeforeFinalResponse(t *testing.T) {
	tests := []struct {
		name        string
		finalInvite func(sip.Message) sip.Message
		wantBYE     bool
	}{
		{
			name: "487 after cancel",
			finalInvite: func(invite sip.Message) sip.Message {
				return inviteTerminated(invite)
			},
		},
		{
			name: "2xx races with cancel",
			finalInvite: func(invite sip.Message) sip.Message {
				return callOK(invite)
			},
			wantBYE: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{
				TransactionTimers: session.TransactionTimers{T1: 10 * time.Millisecond, T2: 20 * time.Millisecond},
			}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 8)
			svc, err := New(Config{Logger: testLogger(), OnCallEvent: func(event CallEvent) { events <- event }}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					transport.queue(trying(msg))
				case "CANCEL":
					transport.queue(cancelOK(msg))
					transport.queue(tt.finalInvite(invite))
				case "BYE":
					transport.queue(okForRequest(msg))
				}
			}

			dialErr := make(chan error, 1)
			go func() {
				_, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
				dialErr <- err
			}()

			event := nextCallEvent(t, events, CallStateDialing, "", time.Second)
			call := svc.lookupCall(event.CallID)
			if call == nil {
				t.Fatalf("lookupCall(%q) = nil", event.CallID)
			}
			if err := call.Hangup(t.Context()); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}

			if !waitForCallEvent(events, CallStateEnded, "cancelled", time.Second) {
				t.Fatalf("call state = %s, want ended after cancel", call.State())
			}
			select {
			case err := <-dialErr:
				if err == nil || !strings.Contains(err.Error(), "cancelled") {
					t.Fatalf("Dial() error = %v, want cancelled", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Dial() did not return after cancel")
			}

			cancels := transport.messagesByMethod("CANCEL")
			if len(cancels) != 1 {
				t.Fatalf("CANCEL count = %d, want 1", len(cancels))
			}
			if got := cancels[0].Header("P-Access-Network-Info"); got != "" {
				t.Fatalf("CANCEL P-Access-Network-Info = %q, want empty", got)
			}
			if got := cancels[0].Header("Reason"); got != reasonUserTriggered {
				t.Fatalf("CANCEL Reason = %q, want %q", got, reasonUserTriggered)
			}
			if got, want := sip.CSeqNumber(cancels[0].Header("CSeq")), sip.CSeqNumber(invite.Header("CSeq")); got != want {
				t.Fatalf("CANCEL CSeq number = %d, want %d", got, want)
			}
			if tt.wantBYE {
				if !waitForCallTest(func() bool { return transport.countMethod("BYE") == 1 }) {
					t.Fatalf("BYE count = %d, want 1", transport.countMethod("BYE"))
				}
			}
		})
	}
}

func TestDialRetriesInviteAfterSessionIntervalTooSmall(t *testing.T) {
	tests := []struct {
		name       string
		cfg        Config
		wantFirst  string
		wantSecond string
	}{
		{
			name:       "422 with Min-SE",
			cfg:        Config{Logger: testLogger(), SessionTimer: true},
			wantFirst:  "3600",
			wantSecond: "4000",
		},
		{
			name:       "422 omits configured UAS refresher",
			cfg:        Config{Logger: testLogger(), SessionTimer: true, SessionRefresher: string(sessionRefresherUAS)},
			wantFirst:  "3600",
			wantSecond: "4000",
		},
		{
			name:       "422 preserves configured UAC refresher",
			cfg:        Config{Logger: testLogger(), SessionTimer: true, SessionRefresher: string(sessionRefresherUAC)},
			wantFirst:  "3600;refresher=uac",
			wantSecond: "4000;refresher=uac",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(tt.cfg, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				switch invites {
				case 1:
					if got := msg.Header("Session-Expires"); got != "" {
						t.Fatalf("initial Session-Expires = %q, want omitted", got)
					}
					resp := callStatus(msg, 422, "Session Interval Too Small")
					resp.Headers.Add("Min-SE", "3600")
					transport.queue(resp)
				case 2:
					if got := msg.Header("Session-Expires"); got != tt.wantFirst {
						t.Fatalf("retry Session-Expires = %q, want %q", got, tt.wantFirst)
					}
					if got := msg.Header("Min-SE"); got != "3600" {
						t.Fatalf("retry Min-SE = %q, want 3600", got)
					}
					resp := callStatus(msg, 422, "Session Interval Too Small")
					resp.Headers.Add("Min-SE", "4000")
					transport.queue(resp)
				case 3:
					if got := msg.Header("Session-Expires"); got != tt.wantSecond {
						t.Fatalf("second retry Session-Expires = %q, want %q", got, tt.wantSecond)
					}
					if got := msg.Header("Min-SE"); got != "4000" {
						t.Fatalf("second retry Min-SE = %q, want 4000", got)
					}
					transport.queue(callOK(msg))
				default:
					t.Fatalf("INVITE count = %d, want 3", invites)
				}
			}

			if _, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"}); err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if invites != 3 {
				t.Fatalf("INVITE count = %d, want 3", invites)
			}
		})
	}
}

func TestDialRejectsInvalidMinSEOnSessionIntervalRetry(t *testing.T) {
	tests := []struct {
		name  string
		minSE string
	}{
		{name: "missing Min-SE"},
		{name: "below RFC minimum", minSE: "60"},
		{name: "not seconds", minSE: "invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				if invites != 1 {
					t.Fatalf("INVITE count = %d, want 1", invites)
				}
				resp := callStatus(msg, 422, "Session Interval Too Small")
				if tt.minSE != "" {
					resp.Headers.Add("Min-SE", tt.minSE)
				}
				transport.queue(resp)
			}

			_, err = svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err == nil {
				t.Fatal("Dial() error = nil, want invalid Min-SE")
			}
			if want := fmt.Sprintf("INVITE 422 response: invalid Min-SE %q", tt.minSE); err.Error() != want {
				t.Fatalf("Dial() error = %q, want %q", err, want)
			}
			if invites != 1 {
				t.Fatalf("INVITE count = %d, want 1", invites)
			}
		})
	}
}

func TestDialRejectsTimerRequiredResponseWithoutSessionExpires(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "Require timer missing Session-Expires"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				resp := callOK(msg)
				resp.Headers.Add("Require", "timer")
				transport.queue(resp)
			}

			_, err = svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err == nil {
				t.Fatal("Dial() error = nil, want missing Session-Expires")
			}
			if !strings.Contains(err.Error(), "Require timer without Session-Expires") {
				t.Fatalf("Dial() error = %v, want missing Session-Expires", err)
			}
		})
	}
}

func TestDialSkipsSessionTimerRetryAfterCancel(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "cancelled call does not retry after 422"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				if invites != 1 {
					t.Fatalf("INVITE count = %d, want no retry after cancel", invites)
				}
				call := svc.lookupCall(msg.Header("Call-ID"))
				if call == nil {
					t.Fatalf("lookupCall(%q) = nil", msg.Header("Call-ID"))
				}
				if err := call.Hangup(t.Context()); err != nil {
					t.Fatalf("Hangup() error = %v", err)
				}
				resp := callStatus(msg, 422, "Session Interval Too Small")
				resp.Headers.Add("Min-SE", "3600")
				transport.queue(resp)
			}

			if _, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"}); err == nil || !strings.Contains(err.Error(), "cancelled") {
				t.Fatalf("Dial() error = %v, want cancelled", err)
			}
			if invites != 1 {
				t.Fatalf("INVITE count = %d, want 1", invites)
			}
		})
	}
}

func TestDialMOCallRequestTimeoutStopsAfterFirstProvisional(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "100 Trying stops first provisional timer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				UserAgent:       "test-agent",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(),
				MOCallRequestTimeout: 50 * time.Millisecond,
				OpenMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				transport.queue(trying(msg))
				go func() {
					time.Sleep(100 * time.Millisecond)
					transport.queue(callOK(msg))
				}()
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if call.State() != CallStateConfirmed {
				t.Fatalf("call.State() = %q, want %q", call.State(), CallStateConfirmed)
			}
		})
	}
}

func TestDialMOCallRequestTimeoutBeforeFirstProvisional(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "no 1xx aborts invite wait"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				UserAgent:       "test-agent",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), MOCallRequestTimeout: 40 * time.Millisecond}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			_, err = svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err == nil || !strings.Contains(err.Error(), "first provisional") {
				t.Fatalf("Dial() error = %v, want first provisional timeout", err)
			}
		})
	}
}

func TestDialRingbackTimeoutCancelsInvite(t *testing.T) {
	tests := []struct {
		name             string
		onCancel         func(*voiceStubTransport, sip.Message, sip.Message)
		dialTimeout      time.Duration
		wantACK          int
		wantBYE          int
		cleanupContinues bool
		minCleanupWait   time.Duration
	}{
		{
			name: "matched cancel receives 487",
			onCancel: func(transport *voiceStubTransport, invite, cancel sip.Message) {
				transport.queue(cancelOK(cancel))
				transport.queue(inviteTerminated(invite))
			},
			wantACK: 1,
		},
		{
			name:        "481 without invite final response expires after 64 T1",
			dialTimeout: 50 * time.Millisecond,
			onCancel: func(transport *voiceStubTransport, _, cancel sip.Message) {
				transport.queue(callStatus(cancel, sipStatusCallTransactionDoesNotExist, "Call/Transaction Does Not Exist"))
			},
			cleanupContinues: true,
			minCleanupWait:   100 * time.Millisecond,
		},
		{
			name: "481 followed by late 487",
			onCancel: func(transport *voiceStubTransport, invite, cancel sip.Message) {
				transport.queue(callStatus(cancel, sipStatusCallTransactionDoesNotExist, "Call/Transaction Does Not Exist"))
				time.AfterFunc(20*time.Millisecond, func() {
					transport.queue(inviteTerminated(invite))
				})
			},
			wantACK: 1,
		},
		{
			name:        "481 followed by late 2xx is acknowledged and released after caller timeout",
			dialTimeout: 50 * time.Millisecond,
			onCancel: func(transport *voiceStubTransport, invite, cancel sip.Message) {
				transport.queue(callStatus(cancel, sipStatusCallTransactionDoesNotExist, "Call/Transaction Does Not Exist"))
				time.AfterFunc(60*time.Millisecond, func() {
					transport.queue(callOK(invite))
				})
			},
			wantACK:          1,
			wantBYE:          1,
			cleanupContinues: true,
			minCleanupWait:   70 * time.Millisecond,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{TransactionTimers: session.TransactionTimers{
				T1: 2 * time.Millisecond,
			}}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				UserAgent:       "test-agent",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 8)
			svc, err := New(Config{Logger: testLogger(),
				RingbackTimeout: 20 * time.Millisecond,
				OnCallEvent:     func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					resp := callStatus(msg, 180, "Ringing")
					resp.Headers = sip.UpsertHeader(resp.Headers, "To", sip.WithTag(msg.Header("To"), "", "remote-tag"))
					transport.queue(resp)
				case "CANCEL":
					tt.onCancel(transport, invite, msg)
				case "BYE":
					transport.queue(okForRequest(msg))
				}
			}

			dialTimeout := tt.dialTimeout
			if dialTimeout == 0 {
				dialTimeout = 750 * time.Millisecond
			}
			dialCtx, cancelDial := context.WithTimeout(t.Context(), dialTimeout)
			defer cancelDial()
			started := time.Now()
			_, err = svc.Dial(dialCtx, DialRequest{To: "sip:remote@example.com"})
			if err == nil || !strings.Contains(err.Error(), "cancelled") {
				t.Fatalf("Dial() error = %v, want cancelled", err)
			}
			if elapsed := time.Since(started); elapsed >= 500*time.Millisecond {
				t.Fatalf("Dial() elapsed = %v, want RFC cancellation cleanup before caller deadline", elapsed)
			}
			if got := transport.countMethod("CANCEL"); got < 1 {
				t.Fatalf("CANCEL count = %d, want at least 1", got)
			}
			if tt.cleanupContinues && svc.lookupCall(invite.Header("Call-ID")) == nil {
				t.Fatal("cancelled INVITE cleanup stopped with the caller context")
			}
			matchesCount := func(got, want int) bool {
				if want == 0 {
					return got == 0
				}
				return got >= want
			}
			if !waitForCallTest(func() bool {
				return matchesCount(transport.countMethod("ACK"), tt.wantACK) && matchesCount(transport.countMethod("BYE"), tt.wantBYE)
			}) {
				t.Fatalf("ACK/BYE count = %d/%d, want %d/%d (positive counts allow transaction retransmission)", transport.countMethod("ACK"), transport.countMethod("BYE"), tt.wantACK, tt.wantBYE)
			}
			if !waitForCallEvent(events, CallStateEnded, "cancelled", time.Second) {
				t.Fatal("cancelled event was not observed")
			}
			if elapsed := time.Since(started); elapsed < tt.minCleanupWait {
				t.Fatalf("cancellation cleanup elapsed = %v, want at least %v", elapsed, tt.minCleanupWait)
			}
		})
	}
}

func TestDialPreconditionSendsUPDATEAfterReliableAnswer(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "183 requires precondition"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			readyStarted := make(chan MediaConfig, 1)
			releaseReady := make(chan struct{})
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{
				Logger:        testLogger(),
				Preconditions: true,
				OpenMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
				WaitMediaReady: func(ctx context.Context, cfg MediaConfig) error {
					readyStarted <- cfg
					select {
					case <-releaseReady:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					if got := msg.Header("Supported"); !sip.TokenListContains(got, preconditionOption) {
						t.Fatalf("INVITE Supported = %q, want precondition", got)
					}
					if got := msg.Header("Supported"); !sip.TokenListContains(got, reliableProvisionalOption) {
						t.Fatalf("INVITE Supported = %q, want 100rel", got)
					}
					progress := reliableCallProgress(msg)
					progress.Headers.Add("Require", preconditionOption)
					progress.Body = append(progress.Body,
						[]byte("a=curr:qos local none\r\n"+
							"a=curr:qos remote none\r\n"+
							"a=des:qos mandatory local sendrecv\r\n"+
							"a=des:qos optional remote sendrecv\r\n")...)
					transport.queue(progress)
				case "PRACK":
					transport.queue(callStatus(msg, sipStatusOK, "OK"))
				case "UPDATE":
					if got := sip.RequestURI(msg); got != "sip:early@192.0.2.10:5060" {
						t.Fatalf("UPDATE Request-URI = %q, want early dialog target", got)
					}
					if got := sip.HeaderTag(msg.Header("To")); got != "early-tag" {
						t.Fatalf("UPDATE To tag = %q, want early-tag", got)
					}
					if got := msg.Header("Require"); got != preconditionOption {
						t.Fatalf("UPDATE Require = %q, want %q", got, preconditionOption)
					}
					body := string(msg.Body)
					for _, want := range []string{
						"m=audio 40000 RTP/AVP 104 110",
						"a=curr:qos local sendrecv",
						"a=des:qos mandatory local sendrecv",
						"a=des:qos mandatory remote sendrecv",
					} {
						if !strings.Contains(body, want+"\r\n") {
							t.Fatalf("UPDATE body missing %q:\n%s", want, body)
						}
					}
					if strings.Contains(body, "a=rtpmap:102") {
						t.Fatalf("UPDATE body included unselected codec:\n%s", body)
					}
					transport.queue(callStatus(msg, sipStatusOK, "OK"))
					transport.queue(callOK(invite))
				}
			}

			dialCtx, dialCancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer dialCancel()
			dialErr := make(chan error, 1)
			go func() {
				_, err := svc.Dial(dialCtx, DialRequest{To: "sip:remote@example.com"})
				dialErr <- err
			}()
			select {
			case cfg := <-readyStarted:
				if cfg.RemotePort != 50000 || !cfg.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) {
					t.Fatalf("media readiness remote = %v:%d, want 192.0.2.10:50000", cfg.RemoteIP, cfg.RemotePort)
				}
			case <-time.After(time.Second):
				t.Fatal("media readiness wait did not start after PRACK")
			}
			if got := len(transport.messagesByMethod("PRACK")); got != 1 {
				t.Fatalf("PRACK count before media readiness = %d, want 1", got)
			}
			if got := len(transport.messagesByMethod("UPDATE")); got != 0 {
				t.Fatalf("UPDATE count before media readiness = %d, want 0", got)
			}
			close(releaseReady)
			if err := <-dialErr; err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if got := len(transport.messagesByMethod("PRACK")); got != 1 {
				t.Fatalf("PRACK count = %d, want 1", got)
			}
			if got := len(transport.messagesByMethod("UPDATE")); got != 1 {
				t.Fatalf("UPDATE count = %d, want 1", got)
			}
		})
	}
}

func TestDialDoesNotUseTerminatedEarlyDialogAnswer(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "199 removes provisional SDP answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 8)
			svc, err := New(Config{Logger: testLogger(),
				OnCallEvent: func(event CallEvent) {
					events <- event
				},
				OpenMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					transport.queue(reliableCallProgress(msg))
				case "PRACK":
					transport.queue(callStatus(msg, 200, "OK"))
					transport.queue(earlyDialogTerminated(invite, "early-tag"))
					transport.queue(callOKWithoutSDP(invite, "voicemail-tag"))
				case "BYE":
					if transport.countMethod("ACK") != 1 {
						t.Error("expected ACK before BYE")
					}
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}

			_, err = svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err == nil || !strings.Contains(err.Error(), "missing answer sdp") {
				t.Fatalf("Dial() error = %v, want missing answer sdp", err)
			}
			if transport.countMethod("ACK") != 1 || transport.countMethod("BYE") != 1 {
				t.Fatal("expected one ACK and one BYE for unusable 2xx")
			}
			if handled, err := svc.HandleResponse(t.Context(), callOKWithoutSDP(invite, "voicemail-tag")); err != nil || !handled {
				t.Fatalf("retransmission handled %t, error %v", handled, err)
			}
			if transport.countMethod("ACK") != 2 || transport.countMethod("BYE") != 1 {
				t.Fatal("must ACK retransmitted 2xx without another BYE")
			}
			if !waitForCallEvent(events, CallStateDialing, "early dialog terminated", time.Second) {
				t.Fatal("early dialog terminated event was not observed")
			}
		})
	}
}

func TestOutgoingRemoteBYEEndsCall(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "confirmed dialog bye"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 8)
			svc, err := New(Config{Logger: testLogger(),
				OnCallEvent: func(event CallEvent) {
					events <- event
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var ok200 sip.Message
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" || ok200.StartLine != "" {
					return
				}
				ok200 = callOK(msg)
				transport.queue(ok200)
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			transport.queue(byeForConfirmedDialog(ok200))

			if !waitForCallEvent(events, CallStateEnded, "remote bye", time.Second) {
				t.Fatal("remote bye event was not observed")
			}
			if got := call.State(); got != CallStateEnded {
				t.Fatalf("call.State() = %q, want %q", got, CallStateEnded)
			}
		})
	}
}

func TestOutgoingRemoteBYEBeforeFinalResponseGets481(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "early dialog bye"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				ringing := callStatus(msg, sipStatusRinging, "Ringing")
				ringing.Headers = sip.UpsertHeader(ringing.Headers, "To", sip.WithTag(msg.Header("To"), "", "early-tag"))
				ringing.Headers.Add("Contact", "<sip:remote@192.0.2.10:5060>")
				transport.queue(ringing)
				transport.queue(byeForConfirmedDialog(ringing))
			}

			dialCtx, cancelDial := context.WithCancel(t.Context())
			dialErr := make(chan error, 1)
			go func() {
				_, err := svc.Dial(dialCtx, DialRequest{To: "sip:remote@example.com"})
				dialErr <- err
			}()
			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusCallTransactionDoesNotExist, "BYE")) == 1
			}) {
				t.Fatal("early BYE did not receive 481")
			}
			select {
			case err := <-dialErr:
				t.Fatalf("Dial() returned after rejected early BYE: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			cancelDial()
			if err := <-dialErr; !errors.Is(err, context.Canceled) {
				t.Fatalf("Dial() error = %v, want context canceled", err)
			}
		})
	}
}

func TestHangupAcceptsBYETerminationResponses(t *testing.T) {
	tests := []struct {
		name       string
		byeStatus  int
		byeReason  string
		noResponse bool
	}{
		{name: "ok", byeStatus: 200, byeReason: "OK"},
		{name: "accepted", byeStatus: 202, byeReason: "Accepted"},
		{name: "missing dialog", byeStatus: 481, byeReason: "Call/Transaction Does Not Exist"},
		{name: "request timeout", byeStatus: 408, byeReason: "Request Timeout"},
		{name: "no response", noResponse: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					if !tt.noResponse {
						transport.queue(callStatus(msg, tt.byeStatus, tt.byeReason))
					}
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			hangupCtx := t.Context()
			hangupCancel := func() {}
			if tt.noResponse {
				hangupCtx, hangupCancel = context.WithTimeout(t.Context(), 20*time.Millisecond)
			}
			defer hangupCancel()
			if err := call.Hangup(hangupCtx); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}
			if got := call.State(); got != CallStateEnded {
				t.Fatalf("call.State() = %s, want %s", got, CallStateEnded)
			}
		})
	}
}

func TestDialogSamplesCellOutsideCallLock(t *testing.T) {
	sess, err := session.Open(session.Config{}, newVoiceStubTransport())
	if err != nil {
		t.Fatal(err)
	}
	defer closeStackAfterTest(t, sess)
	var call *Call
	cell := "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112341234567"
	reg, err := newTestRegistrar(registration.Config{
		Logger:          testLogger(),
		PrivateIdentity: "001010123456789@ims.example",
		PublicIdentity:  "sip:001010123456789@ims.example",
		HomeDomain:      "ims.example",
		CurrentAccessNetworkInfo: func() string {
			if call != nil {
				if !call.mu.TryLock() {
					t.Fatal("serving-cell callback invoked under call lock")
				}
				call.mu.Unlock()
			}
			return cell
		},
	}, sess, voiceStubCard{})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{Logger: testLogger()}, sess, reg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeEndpointAfterTest(t, svc)
	req := DialRequest{To: "sip:remote@example.com"}
	start, err := svc.newOutgoingInvite(req)
	if err != nil {
		t.Fatal(err)
	}
	call = svc.newOutgoingCall(req, start)
	if got := start.invite.Header("P-Access-Network-Info"); got != cell {
		t.Fatalf("INVITE cell = %q", got)
	}
	cell = "3GPP-E-UTRAN-TDD;utran-cell-id-3gpp=0010112341234568"
	call.acceptInviteDialog(callOK(start.invite))
	if got := call.inviteACK.Header("P-Access-Network-Info"); got != cell {
		t.Fatalf("ACK cell = %q", got)
	}
	cell = ""
	if got := call.buildBYE(reasonUserTriggered).Header("P-Access-Network-Info"); got != "" {
		t.Fatalf("BYE retained stale cell %q", got)
	}
}

func TestDialReleasesForkedInvite2xx(t *testing.T) {
	tests := []struct {
		name      string
		immediate bool
	}{
		{name: "different final dialog is acked then released"},
		{name: "back-to-back success responses", immediate: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var firstOK, forkedOK sip.Message
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					if firstOK.StartLine != "" {
						return
					}
					firstOK = callOK(msg)
					forkedOK = callOK(msg)
					forkedOK.Headers = sip.UpsertHeader(forkedOK.Headers, "To", sip.WithTag(msg.Header("To"), "", "forked-tag"))
					forkedOK.Headers = sip.UpsertHeader(forkedOK.Headers, "Contact", "<sip:forked@192.0.2.11:5060>")
					transport.queue(firstOK)
					if tt.immediate {
						transport.queue(forkedOK)
					}
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}

			if _, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"}); err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if !tt.immediate {
				transport.queue(forkedOK)
			}

			if !waitForCallTest(func() bool { return transport.countMethod("ACK") == 2 && transport.countMethod("BYE") == 1 }) {
				t.Fatalf("ACK/BYE count = %d/%d, want 2/1", transport.countMethod("ACK"), transport.countMethod("BYE"))
			}
			byes := transport.messagesByMethod("BYE")
			if len(byes) != 1 {
				t.Fatalf("BYE count = %d, want 1", len(byes))
			}
			if got := byes[0].Header("To"); !strings.Contains(got, "forked-tag") {
				t.Fatalf("forked BYE To = %q, want forked tag", got)
			}
			if got := byes[0].Header("Reason"); got != reasonUserTriggered {
				t.Fatalf("forked BYE Reason = %q, want %q", got, reasonUserTriggered)
			}
			if handled, err := svc.HandleResponse(t.Context(), forkedOK); !handled || err != nil {
				t.Fatalf("fork retransmission: handled %t, error %v", handled, err)
			}
			if acks := transport.messagesByMethod("ACK"); len(acks) != 3 || sip.HeaderTag(acks[2].Header("To")) != "forked-tag" || transport.countMethod("BYE") != 1 {
				t.Fatal("expected another ACK and no second BYE for the fork")
			}
		})
	}
}

func TestHangupIsIdempotentForTerminalStates(t *testing.T) {
	tests := []struct {
		name  string
		state CallState
	}{
		{name: "ending", state: CallStateEnding},
		{name: "ended", state: CallStateEnded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{state: tt.state}
			if err := call.Hangup(t.Context()); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}
		})
	}
}
func TestIncomingInviteRingingResponseIncludesContact(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "ringing response carries voice contact"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			defer func() {
				closeStackAfterTest(t, sess)
			}()
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity:   "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:    "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:        "ims.mnc001.mcc001.3gppnetwork.org",
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbcc",
				IMEI:              "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAfterTest(t, svc)
			}()

			var ringing sip.Message
			transport.onWrite = func(msg sip.Message) {
				if msg.StatusCode() == 180 {
					ringing = msg
				}
			}
			if err := svc.handleIncomingInvite(t.Context(), session.Request{Message: delayedInvite(), Transport: transport}); err != nil {
				t.Fatalf("handleIncomingInvite() error = %v", err)
			}

			if ringing.StartLine == "" {
				t.Fatal("180 Ringing was not sent")
			}
			if got := ringing.Header("Contact"); !strings.Contains(got, `+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`) {
				t.Fatalf("180 Contact = %q, want MMTEL feature tag", got)
			}
			if got := ringing.Header("Accept"); got != "application/sdp" {
				t.Fatalf("180 Accept = %q, want application/sdp", got)
			}
			if got := ringing.Header("P-Access-Network-Info"); got != "IEEE-802.11;i-wlan-node-id=aabbcc" {
				t.Fatalf("180 P-Access-Network-Info = %q, want access network", got)
			}
		})
	}
}

func TestIncomingInviteRejectsTooSmallSessionInterval(t *testing.T) {
	tests := []struct {
		name    string
		minSE   string
		wantMin string
		callID  string
		cfg     Config
	}{
		{
			name:    "below absolute minimum",
			wantMin: "90",
			callID:  "too-small-se-absolute",
			cfg:     Config{SessionTimer: true},
		},
		{
			name:    "below requested minimum",
			minSE:   "600",
			wantMin: "600",
			callID:  "too-small-se-requested",
			cfg:     Config{SessionTimer: true},
		},
		{
			name:    "below configured minimum",
			wantMin: "300",
			callID:  "too-small-se-configured",
			cfg:     Config{SessionTimer: true, MinSessionExpires: 300 * time.Second},
		},
		{
			name:    "configured minimum below absolute minimum",
			wantMin: "90",
			callID:  "too-small-se-configured-below-absolute",
			cfg:     Config{SessionTimer: true, MinSessionExpires: 30 * time.Second},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			cfg := tt.cfg
			cfg.Logger = testLogger()
			svc, err := New(cfg, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			invite := delayedInvite()
			invite.Headers.Set("Call-ID", tt.callID)
			invite.Headers.Add("Supported", "timer")
			invite.Headers.Add("Session-Expires", "60;refresher=uac")
			if tt.minSE != "" {
				invite.Headers.Add("Min-SE", tt.minSE)
			}

			if err := svc.handleIncomingInvite(t.Context(), session.Request{Message: invite, Transport: transport}); err != nil {
				t.Fatalf("handleIncomingInvite() error = %v", err)
			}

			responses := transport.messagesByStatus(sipStatusSessionIntervalTooSmall, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("422 count = %d, want 1", len(responses))
			}
			if got := responses[0].Header("Min-SE"); got != tt.wantMin {
				t.Fatalf("422 Min-SE = %q, want %q", got, tt.wantMin)
			}
			if call := svc.lookupCall(tt.callID); call != nil {
				t.Fatalf("lookupCall() = %v, want no call stored after 422", call)
			}
		})
	}
}

func TestIncomingInviteRejectsRefresherWithoutTimerSupport(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "refresher without Supported timer is malformed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			invite := delayedInvite()
			invite.Headers.Set("Call-ID", "bad-session-refresher")
			invite.Headers.Del("Supported")
			invite.Headers.Add("Session-Expires", "180;refresher=uas")

			if err := svc.handleIncomingInvite(t.Context(), session.Request{Message: invite, Transport: transport}); err != nil {
				t.Fatalf("handleIncomingInvite() error = %v", err)
			}

			responses := transport.messagesByStatus(sipStatusBadRequest, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("400 INVITE count = %d, want 1", len(responses))
			}
			if call := svc.lookupCall("bad-session-refresher"); call != nil {
				t.Fatalf("lookupCall() = %v, want no call stored after 400", call)
			}
		})
	}
}

func TestIncomingInviteRejectsRequiredTimerWhenUnsupported(t *testing.T) {
	transport := newVoiceStubTransport()
	sess, err := session.Open(session.Config{}, transport)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
		PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
		PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
		HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
	}, sess, voiceStubCard{})
	if err != nil {
		t.Fatalf("registration.New() error = %v", err)
	}
	svc, err := New(Config{Logger: testLogger()}, sess, reg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() {
		closeEndpointAndStackAfterTest(t, svc, sess)
	}()

	invite := delayedInvite()
	invite.Headers.Set("Call-ID", "required-timer-unsupported")
	invite.Headers.Add("Require", sessionTimerOption)

	handled, err := svc.HandleRequest(t.Context(), session.Request{Message: invite, Transport: transport})
	if err != nil {
		t.Fatalf("HandleRequest() error = %v", err)
	}
	if !handled {
		t.Fatal("HandleRequest() handled = false, want true")
	}
	responses := transport.messagesByStatus(sipStatusBadExtension, "INVITE")
	if len(responses) != 1 {
		t.Fatalf("420 count = %d, want 1", len(responses))
	}
	if got := responses[0].Header("Unsupported"); got != sessionTimerOption {
		t.Fatalf("Unsupported = %q, want %q", got, sessionTimerOption)
	}
	if got := transport.countMethod("INVITE"); got != 0 {
		t.Fatalf("outbound INVITE count = %d, want 0", got)
	}
	if call := svc.lookupCall("required-timer-unsupported"); call != nil {
		t.Fatalf("lookupCall() = %v, want no call stored after 420", call)
	}
}

func TestIncomingInviteRequiredReliableProvisional(t *testing.T) {
	tests := []struct {
		name            string
		reliableEnabled bool
		wantStatus      int
		wantRequire     string
		wantUnsupported string
		wantStoredCall  bool
	}{
		{
			name:            "unsupported required 100rel rejected",
			wantStatus:      sipStatusBadExtension,
			wantUnsupported: reliableProvisionalOption,
		},
		{
			name:            "required 100rel sends reliable provisional",
			reliableEnabled: true,
			wantStatus:      sipStatusSessionProgress,
			wantRequire:     reliableProvisionalOption,
			wantStoredCall:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), ReliableProvisional: tt.reliableEnabled}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			invite := delayedInvite()
			invite.Headers.Set("Call-ID", "required-100rel-"+tt.name)
			invite.Headers.Del("Supported")
			invite.Headers.Add("Require", reliableProvisionalOption)
			invite.Headers.Add("Record-Route", "<sip:first.example.com;lr>, <sip:second.example.com;lr>")
			invite.Headers.Add("Record-Route", "<sip:third.example.com;lr;uri-param=value>;header-param=value")

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: invite, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			responses := transport.messagesByStatus(tt.wantStatus, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("%d count = %d, want 1", tt.wantStatus, len(responses))
			}
			var wantRoutes []string
			if tt.wantStatus == sipStatusSessionProgress {
				wantRoutes = invite.HeadersByName("Record-Route")
			}
			if got := responses[0].HeadersByName("Record-Route"); !slices.Equal(got, wantRoutes) {
				t.Errorf("%d Record-Route = %q, want %q", tt.wantStatus, got, wantRoutes)
			}
			if got := responses[0].Header("Require"); got != tt.wantRequire {
				t.Fatalf("Require = %q, want %q", got, tt.wantRequire)
			}
			if got := responses[0].Header("Unsupported"); got != tt.wantUnsupported {
				t.Fatalf("Unsupported = %q, want %q", got, tt.wantUnsupported)
			}
			if tt.wantRequire != "" && responses[0].Header("RSeq") == "" {
				t.Fatal("RSeq = empty, want reliable provisional sequence")
			}
			call := svc.lookupCall(invite.Header("Call-ID"))
			if (call != nil) != tt.wantStoredCall {
				t.Fatalf("lookupCall() = %v, stored = %t", call, tt.wantStoredCall)
			}
		})
	}
}

func TestIncomingInvitePreconditionResponseRequiresPrecondition(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "183 answer uses precondition"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{
				Logger:        testLogger(),
				Preconditions: true,
				PrepareMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()
			invite := inviteWithSDP()
			invite.Headers.Set("Call-ID", "incoming-precondition")
			invite.Headers.Add("Supported", reliableProvisionalOption+","+preconditionOption)
			invite.Body = append(invite.Body,
				[]byte("a=curr:qos local none\r\n"+
					"a=curr:qos remote none\r\n"+
					"a=des:qos mandatory local sendrecv\r\n"+
					"a=des:qos optional remote sendrecv\r\n")...)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: invite, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			progress := transport.messagesByStatus(sipStatusSessionProgress, "INVITE")
			if len(progress) != 1 {
				t.Fatalf("183 count = %d, want 1", len(progress))
			}
			if got := progress[0].Header("Require"); !sip.TokenListContains(got, reliableProvisionalOption) || !sip.TokenListContains(got, preconditionOption) {
				t.Fatalf("183 Require = %q, want 100rel and precondition", got)
			}
			body := string(progress[0].Body)
			if !strings.Contains(body, "a=conf:qos remote sendrecv\r\n") {
				t.Fatalf("183 SDP body missing resource confirmation request:\n%s", body)
			}
		})
	}
}

func TestIncomingInviteRejectsUnsupportedMandatoryPrecondition(t *testing.T) {
	tests := []struct {
		name      string
		attribute string
		want      string
	}{
		{
			name:      "unsupported end to end QoS",
			attribute: "a=des:qos mandatory e2e sendrecv\r\n",
			want:      "a=des:qos failure e2e sendrecv\r\n",
		},
		{
			name:      "unknown mandatory type",
			attribute: "a=des:foo mandatory remote sendrecv\r\n",
			want:      "a=des:foo unknown remote sendrecv\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), Preconditions: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			invite := inviteWithSDP()
			invite.Headers.Set("Call-ID", "unsupported-precondition-"+strings.ReplaceAll(tt.name, " ", "-"))
			invite.Headers.Add("Supported", preconditionOption)
			invite.Body = append(invite.Body, tt.attribute...)
			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: invite, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			failures := transport.messagesByStatus(sipStatusPreconditionFailure, "INVITE")
			if len(failures) != 1 {
				t.Fatalf("580 count = %d, want 1", len(failures))
			}
			if got := failures[0].Header("Content-Type"); got != "application/sdp" {
				t.Fatalf("580 Content-Type = %q, want application/sdp", got)
			}
			body := string(failures[0].Body)
			if !strings.Contains(body, "m=audio 0 ") || !strings.Contains(body, tt.want) {
				t.Fatalf("580 failure SDP missing rejected media or %q:\n%s", tt.want, body)
			}
			if call := svc.lookupCall(invite.Header("Call-ID")); call != nil {
				t.Fatalf("lookupCall() = %v, want no stored call", call)
			}
		})
	}
}

func TestIncomingInvitePreconditionFinalOKRequiresPrecondition(t *testing.T) {
	tests := []struct {
		name        string
		invite      func() sip.Message
		wantSDPLine string
	}{
		{
			name: "offer answer in final 200",
			invite: func() sip.Message {
				msg := inviteWithSDP()
				msg.Headers.Set("Call-ID", "incoming-precondition-final-answer")
				msg.Headers.Add("Supported", preconditionOption)
				msg.Body = append(msg.Body,
					[]byte("a=curr:qos local sendrecv\r\n"+
						"a=curr:qos remote none\r\n"+
						"a=des:qos mandatory local sendrecv\r\n"+
						"a=des:qos optional remote sendrecv\r\n")...)
				return msg
			},
			wantSDPLine: "a=curr:qos local none\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			svc, err := New(Config{
				Logger:        testLogger(),
				Preconditions: true,
				WaitMediaReady: func(context.Context, MediaConfig) error {
					return nil
				},
				OnIncomingCall: func(event IncomingCall) {
					incoming <- event
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: tt.invite(), Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			var got IncomingCall
			select {
			case got = <-incoming:
			case <-time.After(time.Second):
				t.Fatal("incoming call was not reported after resources were ready")
			}
			if err := got.Call.Answer(t.Context(), MediaOffer{}); err != nil {
				t.Fatalf("Answer() error = %v", err)
			}
			responses := transport.messagesByStatus(sipStatusOK, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("200 INVITE count = %d, want 1", len(responses))
			}
			if got := responses[0].Header("Require"); !sip.TokenListContains(got, preconditionOption) {
				t.Fatalf("200 INVITE Require = %q, want %q", got, preconditionOption)
			}
			body := string(responses[0].Body)
			if !strings.Contains(body, tt.wantSDPLine) {
				t.Fatalf("200 INVITE SDP body missing %q:\n%s", tt.wantSDPLine, body)
			}
		})
	}
}

func TestIncomingUPDATESessionRefresh(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "remote refresher updates dialog timer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			call := &Call{
				endpoint:  svc,
				id:        "update-refresh-call",
				sessionID: "update-refresh-session",
				direction: CallDirectionIncoming,
				state:     CallStateActive,
				localURI:  "sip:001010123456789@example.com",
				localTag:  "local-tag",
				remoteURI: "sip:caller@example.com",
				remoteTag: "remote-tag",
				remoteTo:  "<sip:caller@example.com>;tag=remote-tag",
				targetURI: "sip:caller@192.0.2.10:5060",
				inviteSeq: 1,
				localPort: 40000,
				rtcpSSRC:  randomRTCPSSRC(),
			}
			if err := svc.storeCall(call); err != nil {
				t.Fatalf("storeCall() error = %v", err)
			}

			update := sip.NewRequest("UPDATE", "sip:001010123456789@192.0.2.20:5062")
			update.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKrefresh")
			update.Headers.Add("From", "<sip:caller@example.com>;tag=remote-tag")
			update.Headers.Add("To", "<sip:001010123456789@example.com>;tag=local-tag")
			update.Headers.Add("Call-ID", "update-refresh-call")
			update.Headers.Add("CSeq", "2 UPDATE")
			update.Headers.Add("Contact", "<sip:caller-refresh@192.0.2.11:5070>")
			update.Headers.Add("Supported", "timer")
			update.Headers.Add("Session-Expires", "600;refresher=uac")
			update.Headers.Add("Min-SE", "600")

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: update, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			responses := transport.messagesByStatus(sipStatusOK, "UPDATE")
			if len(responses) != 1 {
				t.Fatalf("200 UPDATE count = %d, want 1", len(responses))
			}
			if got := responses[0].Header("Session-Expires"); got != "600;refresher=uac" {
				t.Fatalf("200 UPDATE Session-Expires = %q, want 600;refresher=uac", got)
			}
			if got := responses[0].Header("Require"); got != "timer" {
				t.Fatalf("200 UPDATE Require = %q, want timer", got)
			}
			call.mu.Lock()
			timer := call.sessionTimer
			targetURI := call.targetURI
			call.mu.Unlock()
			if !timer.active || timer.localRefresher || timer.minSE != 600 {
				t.Fatalf("session timer = %+v, want active remote refresher", timer)
			}
			if targetURI != "sip:caller-refresh@192.0.2.11:5070" {
				t.Fatalf("targetURI = %q, want UPDATE Contact remote target", targetURI)
			}
		})
	}
}

func TestIncomingSessionRefreshWithOffer(t *testing.T) {
	tests := []struct {
		name, method string
		reject       bool
	}{
		{name: "normal UPDATE refresh can carry offer", method: "UPDATE"},
		{name: "rejected UPDATE retains old flow", method: "UPDATE", reject: true},
		{name: "rejected re-INVITE retains old flow", method: "INVITE", reject: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{
				Logger:       testLogger(),
				SessionTimer: true,
				WaitMediaBearer: func(_ context.Context, cfg MediaConfig) (<-chan struct{}, error) {
					if tt.reject && cfg.RemotePort == 50000 {
						return nil, errMediaBearerUnavailable
					}
					return make(chan struct{}), nil
				},
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					if err := media.ConfigureRemote(ctx, cfg); err != nil {
						return nil, err
					}
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			call := &Call{
				endpoint:  svc,
				id:        "update-offer-call",
				sessionID: "update-offer-session",
				direction: CallDirectionIncoming,
				state:     CallStateActive,
				localURI:  "sip:001010123456789@example.com",
				localTag:  "local-tag",
				remoteURI: "sip:caller@example.com",
				remoteTag: "remote-tag",
				remoteTo:  "<sip:caller@example.com>;tag=remote-tag",
				targetURI: "sip:caller@192.0.2.10:5060",
				inviteSeq: 1,
				localPort: 40000,
				rtcpSSRC:  randomRTCPSSRC(),
			}
			if err := svc.storeCall(call); err != nil {
				t.Fatalf("storeCall() error = %v", err)
			}

			if tt.reject {
				call.media = NegotiatedMedia{RemoteIP: net.IPv4(192, 0, 2, 1), RemotePort: 49000}
				if err := call.openMedia(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			update := sip.NewRequest(tt.method, "sip:001010123456789@192.0.2.20:5062")
			update.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKupdateoffer")
			update.Headers.Add("From", "<sip:caller@example.com>;tag=remote-tag")
			update.Headers.Add("To", "<sip:001010123456789@example.com>;tag=local-tag")
			update.Headers.Add("Call-ID", "update-offer-call")
			update.Headers.Add("CSeq", "2 "+tt.method)
			update.Headers.Add("Supported", "timer")
			update.Headers.Add("Session-Expires", "600;refresher=uac")
			update.Headers.Add("Content-Type", "application/sdp")
			update.Body = inviteWithSDP().Body

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: update, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if tt.reject {
				if len(transport.messagesByStatus(sipStatusNotAcceptableHere, tt.method)) != 1 {
					t.Fatalf("missing 488 for %s", tt.method)
				}
				if got := call.Media().RemotePort; got != 49000 {
					t.Errorf("changed call port to %d after rejection", got)
				}
				if got := media.RemoteAddr().(*net.UDPAddr).Port; got != 49000 {
					t.Errorf("changed transport port to %d after rejection", got)
				}
				if len(call.remotePayloads) != 0 {
					t.Error("recorded payloads from a rejected offer")
				}
				if err := call.WriteRTCP(t.Context(), nil); err != nil {
					t.Errorf("old flow unavailable: %v", err)
				}
				return
			}
			responses := transport.messagesByStatus(sipStatusOK, "UPDATE")
			if len(responses) != 1 {
				t.Fatalf("200 UPDATE count = %d, want 1", len(responses))
			}
			if _, ok := sdpBody(responses[0]); !ok {
				t.Fatalf("200 UPDATE SDP present = false, want true")
			}
			if got := responses[0].Header("Session-Expires"); got != "600;refresher=uac" {
				t.Fatalf("200 UPDATE Session-Expires = %q, want 600;refresher=uac", got)
			}
			remote, ok := media.RemoteAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("media remote = %T, want *net.UDPAddr", media.RemoteAddr())
			}
			if remote.Port != 50000 {
				t.Fatalf("media remote port = %d, want offered port 50000", remote.Port)
			}
		})
	}
}

func TestIncomingUPDATEPreconditionAnswerRequiresPrecondition(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "confirmed local resources are reported in UPDATE answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			confirmation := make(chan sip.Message, 2)
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			ready := make(chan MediaConfig, 1)
			svc, err := New(Config{
				Logger:        testLogger(),
				Preconditions: true,
				PrepareMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
				WaitMediaReady: func(ctx context.Context, cfg MediaConfig) error {
					ready <- cfg
					return nil
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "UPDATE" {
					return
				}
				confirmation <- msg
			}

			invite := inviteWithSDP()
			invite.Headers.Add("Supported", reliableProvisionalOption+","+preconditionOption)
			invite.Headers.Add("Allow", sip.DefaultClientAllow)
			invite.Body = append(invite.Body,
				[]byte("a=curr:qos local none\r\n"+
					"a=curr:qos remote none\r\n"+
					"a=des:qos mandatory local sendrecv\r\n"+
					"a=des:qos optional remote sendrecv\r\n"+
					"a=conf:qos remote send\r\n")...)
			transport.queue(invite)
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before preconditions: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			var progress sip.Message
			if !waitForCallTest(func() bool {
				messages := transport.messagesByStatus(sipStatusSessionProgress, "INVITE")
				if len(messages) == 0 {
					return false
				}
				progress = messages[0]
				return true
			}) {
				t.Fatal("183 Session Progress was not sent")
			}
			if !strings.Contains(string(progress.Body), "a=curr:qos local none\r\n") {
				t.Fatalf("183 SDP marked local resources ready before confirmation:\n%s", progress.Body)
			}
			transport.queue(prackWithoutSDPForReliableProvisional(invite, progress))
			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusOK, "PRACK")) == 1
			}) {
				t.Fatal("200 OK for PRACK was not sent")
			}
			select {
			case cfg := <-ready:
				if cfg.RemotePort != 50000 || !cfg.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) {
					t.Fatalf("media readiness remote = %v:%d, want 192.0.2.10:50000", cfg.RemoteIP, cfg.RemotePort)
				}
			case <-time.After(time.Second):
				t.Fatal("media resources were not confirmed after PRACK")
			}
			select {
			case update := <-confirmation:
				if body := string(update.Body); !strings.Contains(body, "a=curr:qos local sendrecv\r\n") {
					t.Fatalf("confirmation UPDATE did not report local resources:\n%s", body)
				}
				transport.queue(callStatus(update, sipStatusOK, "OK"))
			case <-time.After(time.Second):
				t.Fatal("confirmation UPDATE was not sent for the initial INVITE offer")
			}
			if got := len(transport.messagesByStatus(sipStatusRinging, "INVITE")); got != 0 {
				t.Fatalf("180 Ringing count = %d before remote resources, want 0", got)
			}
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before remote resources: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}

			update := sip.NewRequest("UPDATE", sip.AddressURI(invite.Header("To")))
			update.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKupdateprecondition")
			update.Headers.Add("From", invite.Header("From"))
			update.Headers.Add("To", progress.Header("To"))
			update.Headers.Add("Call-ID", invite.Header("Call-ID"))
			update.Headers.Add("CSeq", "3 UPDATE")
			update.Headers.Add("Supported", preconditionOption)
			update.Headers.Add("Content-Type", "application/sdp")
			update.Body = append(inviteWithSDP().Body,
				[]byte("a=curr:qos local sendrecv\r\n"+
					"a=curr:qos remote none\r\n"+
					"a=des:qos mandatory local sendrecv\r\n"+
					"a=des:qos optional remote sendrecv\r\n"+
					"a=conf:qos remote sendrecv\r\n")...)

			transport.queue(update)
			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusOK, "UPDATE")) == 1
			}) {
				t.Fatalf("200 UPDATE count = %d, want 1", len(transport.messagesByStatus(sipStatusOK, "UPDATE")))
			}
			responses := transport.messagesByStatus(sipStatusOK, "UPDATE")
			if got := responses[0].Header("Require"); got != preconditionOption {
				t.Fatalf("200 UPDATE Require = %q, want %q", got, preconditionOption)
			}
			body := string(responses[0].Body)
			for _, want := range []string{
				"a=curr:qos local sendrecv\r\n",
				"a=curr:qos remote sendrecv\r\n",
			} {
				if !strings.Contains(body, want) {
					t.Fatalf("200 UPDATE body missing %q:\n%s", want, body)
				}
			}
			if strings.Contains(body, "a=conf:qos remote sendrecv\r\n") {
				t.Fatalf("200 UPDATE requested confirmation for ready peer resources:\n%s", body)
			}
			var followup sip.Message
			select {
			case followup = <-confirmation:
			case <-time.After(time.Second):
				t.Fatal("confirmation UPDATE was not sent for the peer UPDATE")
			}
			if got := len(transport.messagesByStatus(sipStatusRinging, "INVITE")); got != 0 {
				t.Fatalf("180 Ringing count = %d before confirmation UPDATE response, want 0", got)
			}
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before confirmation UPDATE response: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			transport.queue(callStatus(followup, sipStatusOK, "OK"))
			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusRinging, "INVITE")) == 1
			}) {
				t.Fatal("180 Ringing was not sent after local and remote resources were ready")
			}
			select {
			case event := <-incoming:
				if event.Call == nil {
					t.Fatal("incoming call is nil")
				}
			case <-time.After(time.Second):
				t.Fatal("incoming call was not reported after preconditions were met")
			}
		})
	}
}

func TestIncomingPreconditionConfirmationWaitsForSuccessfulUPDATE(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "491 is retried before ringing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			updates := make(chan sip.Message, 2)
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			svc, err := New(Config{
				Logger:        testLogger(),
				Preconditions: true,
				PrepareMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
				WaitMediaReady: func(context.Context, MediaConfig) error { return nil },
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			svc.preconditionRetryDelay = func(CallDirection) time.Duration { return 0 }

			ctx, cancel := context.WithCancel(t.Context())
			runErr := make(chan error, 1)
			go func() { runErr <- sess.Run(ctx) }()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() == "UPDATE" {
					updates <- msg
				}
			}

			invite := inviteWithSDP()
			invite.Headers.Set("Call-ID", "precondition-confirmation-retry")
			invite.Headers.Add("Supported", reliableProvisionalOption+","+preconditionOption)
			invite.Headers.Add("Allow", sip.DefaultClientAllow)
			invite.Body = append(invite.Body,
				[]byte("a=curr:qos local sendrecv\r\n"+
					"a=curr:qos remote none\r\n"+
					"a=des:qos mandatory local sendrecv\r\n"+
					"a=des:qos optional remote sendrecv\r\n"+
					"a=conf:qos remote sendrecv\r\n")...)
			transport.queue(invite)

			var progress sip.Message
			if !waitForCallTest(func() bool {
				messages := transport.messagesByStatus(sipStatusSessionProgress, "INVITE")
				if len(messages) == 0 {
					return false
				}
				progress = messages[0]
				return true
			}) {
				t.Fatal("183 Session Progress was not sent")
			}
			transport.queue(prackWithoutSDPForReliableProvisional(invite, progress))
			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusOK, "PRACK")) == 1
			}) {
				t.Fatal("200 OK for PRACK was not sent")
			}

			var first sip.Message
			select {
			case first = <-updates:
			case <-time.After(time.Second):
				t.Fatal("first confirmation UPDATE was not sent")
			}
			if got := len(transport.messagesByStatus(sipStatusRinging, "INVITE")); got != 0 {
				t.Fatalf("180 Ringing count = %d before confirmation response, want 0", got)
			}
			transport.queue(callStatus(first, sipStatusRequestPending, "Request Pending"))

			var retry sip.Message
			select {
			case retry = <-updates:
			case <-time.After(time.Second):
				t.Fatal("confirmation UPDATE was not retried after 491")
			}
			if firstCSeq, retryCSeq := sip.CSeqNumber(first.Header("CSeq")), sip.CSeqNumber(retry.Header("CSeq")); retryCSeq <= firstCSeq {
				t.Fatalf("confirmation UPDATE retry CSeq = %d, want greater than %d", retryCSeq, firstCSeq)
			}
			if got := len(transport.messagesByStatus(sipStatusRinging, "INVITE")); got != 0 {
				t.Fatalf("180 Ringing count = %d before retry response, want 0", got)
			}
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before confirmation succeeded: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			transport.queue(callStatus(retry, sipStatusOK, "OK"))

			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusRinging, "INVITE")) == 1
			}) {
				t.Fatal("180 Ringing was not sent after confirmation succeeded")
			}
			select {
			case event := <-incoming:
				if event.Call == nil {
					t.Fatal("incoming call is nil")
				}
			case <-time.After(time.Second):
				t.Fatal("incoming call was not reported after confirmation succeeded")
			}
		})
	}
}

func TestIncomingPreconditionTimeout(t *testing.T) {
	const timeout = 40 * time.Millisecond
	tests := []struct {
		name   string
		cancel bool
	}{
		{name: "unmet remote resources return 580"},
		{name: "cancel stops timeout", cancel: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			events := make(chan CallEvent, 4)
			svc, err := New(Config{
				Logger:                      testLogger(),
				Preconditions:               true,
				IncomingPreconditionTimeout: timeout,
				PrepareMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
				WaitMediaReady: func(context.Context, MediaConfig) error { return nil },
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
				OnCallEvent:    func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			runErr := make(chan error, 1)
			go func() { runErr <- sess.Run(ctx) }()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invite := inviteWithSDP()
			invite.Headers.Set("Call-ID", "precondition-timeout-"+strings.ReplaceAll(tt.name, " ", "-"))
			invite.Headers.Add("Supported", reliableProvisionalOption+","+preconditionOption)
			invite.Headers.Add("Allow", sip.DefaultClientAllow)
			invite.Body = append(invite.Body,
				[]byte("a=curr:qos local none\r\n"+
					"a=curr:qos remote none\r\n"+
					"a=des:qos mandatory local sendrecv\r\n"+
					"a=des:qos optional remote sendrecv\r\n")...)
			transport.queue(invite)

			var progress sip.Message
			if !waitForCallTest(func() bool {
				messages := transport.messagesByStatus(sipStatusSessionProgress, "INVITE")
				if len(messages) == 0 {
					return false
				}
				progress = messages[0]
				return true
			}) {
				t.Fatal("183 Session Progress was not sent")
			}
			transport.queue(prackWithoutSDPForReliableProvisional(invite, progress))
			call := svc.lookupCall(invite.Header("Call-ID"))
			if call == nil {
				t.Fatal("incoming call was not stored")
			}
			if !waitForCallTest(func() bool {
				call.mu.Lock()
				defer call.mu.Unlock()
				return call.preconditionStop != nil
			}) {
				t.Fatal("incoming precondition timer was not started")
			}

			if tt.cancel {
				transport.queue(cancelForInvite(invite))
				if !waitForCallTest(func() bool {
					return len(transport.messagesByStatus(sipStatusOK, "CANCEL")) == 1 &&
						len(transport.messagesByStatus(sipStatusRequestTerminated, "INVITE")) == 1
				}) {
					t.Fatal("CANCEL did not terminate the pending call")
				}
				time.Sleep(2 * timeout)
				if got := len(transport.messagesByStatus(sipStatusPreconditionFailure, "INVITE")); got != 0 {
					t.Fatalf("580 count after CANCEL = %d, want 0", got)
				}
			} else {
				if !waitForCallTest(func() bool {
					return len(transport.messagesByStatus(sipStatusPreconditionFailure, "INVITE")) == 1
				}) {
					t.Fatal("580 Precondition Failure was not sent after timeout")
				}
				if !waitForCallEvent(events, CallStateFailed, "incoming preconditions timed out", time.Second) {
					t.Fatal("precondition timeout failure event was not observed")
				}
			}
			if got := len(transport.messagesByStatus(sipStatusRinging, "INVITE")); got != 0 {
				t.Fatalf("180 Ringing count = %d, want 0", got)
			}
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported with unmet preconditions: %v", event.Call)
			default:
			}
		})
	}
}

func TestIncomingPreconditionReadinessDoesNotBlockSIPDispatch(t *testing.T) {
	tests := []struct {
		name          string
		cancel        bool
		wantStatus    int
		wantWaitError error
	}{
		{name: "resource failure uses 580", wantStatus: sipStatusPreconditionFailure},
		{name: "cancel interrupts resource wait", cancel: true, wantStatus: sipStatusRequestTerminated, wantWaitError: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			readyStarted := make(chan struct{}, 1)
			readyRelease := make(chan struct{})
			readyResult := make(chan error, 1)
			svc, err := New(Config{
				Logger:        testLogger(),
				Preconditions: true,
				PrepareMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
				WaitMediaReady: func(ctx context.Context, _ MediaConfig) error {
					readyStarted <- struct{}{}
					var err error
					select {
					case <-readyRelease:
						err = errors.New("dedicated voice bearer rejected")
					case <-ctx.Done():
						err = ctx.Err()
					}
					readyResult <- err
					return err
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			runErr := make(chan error, 1)
			go func() { runErr <- sess.Run(ctx) }()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invite := inviteWithSDP()
			invite.Headers.Set("Call-ID", "precondition-dispatch-"+strings.ReplaceAll(tt.name, " ", "-"))
			invite.Headers.Add("Supported", reliableProvisionalOption+","+preconditionOption)
			invite.Body = append(invite.Body,
				[]byte("a=curr:qos local none\r\n"+
					"a=curr:qos remote none\r\n"+
					"a=des:qos mandatory local sendrecv\r\n"+
					"a=des:qos optional remote sendrecv\r\n")...)
			transport.queue(invite)
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before media readiness: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			var progress sip.Message
			if !waitForCallTest(func() bool {
				messages := transport.messagesByStatus(sipStatusSessionProgress, "INVITE")
				if len(messages) == 0 {
					return false
				}
				progress = messages[0]
				return true
			}) {
				t.Fatal("183 Session Progress was not sent")
			}
			transport.queue(prackWithoutSDPForReliableProvisional(invite, progress))
			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusOK, "PRACK")) == 1
			}) {
				t.Fatal("200 OK for PRACK was not sent")
			}
			select {
			case <-readyStarted:
			case <-time.After(time.Second):
				t.Fatal("media readiness wait did not start")
			}

			if tt.cancel {
				transport.queue(cancelForInvite(invite))
				if !waitForCallTest(func() bool {
					return len(transport.messagesByStatus(sipStatusOK, "CANCEL")) == 1 &&
						len(transport.messagesByStatus(sipStatusRequestTerminated, "INVITE")) == 1
				}) {
					t.Fatal("CANCEL was not handled while media readiness was pending")
				}
			} else {
				close(readyRelease)
				if !waitForCallTest(func() bool {
					return len(transport.messagesByStatus(tt.wantStatus, "INVITE")) == 1
				}) {
					t.Fatalf("%d INVITE response was not sent", tt.wantStatus)
				}
			}

			select {
			case err := <-readyResult:
				if tt.wantWaitError != nil && !errors.Is(err, tt.wantWaitError) {
					t.Fatalf("WaitMediaReady() error = %v, want %v", err, tt.wantWaitError)
				}
				if tt.wantWaitError == nil && (err == nil || !strings.Contains(err.Error(), "dedicated voice bearer rejected")) {
					t.Fatalf("WaitMediaReady() error = %v, want dedicated bearer rejection", err)
				}
			case <-time.After(time.Second):
				t.Fatal("media readiness wait did not finish")
			}
			if tt.cancel && len(transport.messagesByStatus(sipStatusPreconditionFailure, "INVITE")) != 0 {
				t.Fatal("580 was sent after CANCEL had already terminated the INVITE")
			}
			if !tt.cancel {
				failures := transport.messagesByStatus(sipStatusPreconditionFailure, "INVITE")
				if len(failures) != 1 {
					t.Fatalf("580 count = %d, want 1", len(failures))
				}
				if got := failures[0].Header("Content-Type"); got != "application/sdp" {
					t.Fatalf("580 Content-Type = %q, want application/sdp", got)
				}
				body := string(failures[0].Body)
				if !strings.Contains(body, "m=audio 0 ") || !strings.Contains(body, "a=des:qos failure remote sendrecv\r\n") {
					t.Fatalf("580 failure SDP does not identify the failed media precondition:\n%s", body)
				}
			}
		})
	}
}

func TestIncomingReINVITESessionRefresh(t *testing.T) {
	tests := []struct {
		name         string
		updateBody   func([]byte) []byte
		wantStatus   int
		immediateACK bool
	}{
		{name: "unchanged payload mapping with ACK during 200 write", wantStatus: sipStatusOK, immediateACK: true},
		{
			name: "new payload for existing codec",
			updateBody: func(body []byte) []byte {
				body = bytes.Replace(body, []byte("m=audio 50000 RTP/AVP 104 110"), []byte("m=audio 50000 RTP/AVP 104 111 110"), 1)
				return bytes.Replace(body, []byte("a=rtpmap:104 AMR-WB/16000\r\n"), []byte("a=rtpmap:104 AMR-WB/16000\r\na=rtpmap:111 AMR-WB/16000\r\n"), 1)
			},
			wantStatus: sipStatusOK,
		},
		{
			name: "dynamic payload remapped to another codec",
			updateBody: func(body []byte) []byte {
				return bytes.Replace(body, []byte("a=rtpmap:104 AMR-WB/16000"), []byte("a=rtpmap:104 AMR/8000"), 1)
			},
			wantStatus: sipStatusNotAcceptableHere,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			initial, err := unmarshalSDP(inviteWithSDP().Body)
			if err != nil {
				t.Fatalf("unmarshalSDP() error = %v", err)
			}
			call := &Call{
				endpoint:       svc,
				id:             "reinvite-refresh-call",
				sessionID:      "reinvite-refresh-session",
				direction:      CallDirectionIncoming,
				state:          CallStateActive,
				localURI:       "sip:001010123456789@example.com",
				localTag:       "local-tag",
				remoteURI:      "sip:caller@example.com",
				remoteTag:      "remote-tag",
				remoteTo:       "<sip:caller@example.com>;tag=remote-tag",
				targetURI:      "sip:caller@192.0.2.10:5060",
				inviteSeq:      1,
				localPort:      40000,
				remotePayloads: remotePayloadMappings(initial),
				rtcpSSRC:       randomRTCPSSRC(),
			}
			if err := svc.storeCall(call); err != nil {
				t.Fatalf("storeCall() error = %v", err)
			}

			reinvite := inviteWithSDP()
			reinvite.Headers.Set("Call-ID", "reinvite-refresh-call")
			reinvite.Headers.Set("From", "<sip:caller@example.com>;tag=remote-tag")
			reinvite.Headers.Set("To", "<sip:001010123456789@example.com>;tag=local-tag")
			reinvite.Headers.Set("CSeq", "2 INVITE")
			reinvite.Headers.Add("Supported", "timer")
			reinvite.Headers.Add("Session-Expires", "180;refresher=uac")
			if tt.updateBody != nil {
				reinvite.Body = tt.updateBody(reinvite.Body)
			}

			if tt.immediateACK {
				handleACK := sync.OnceFunc(func() {
					ack := sip.MethodACK.NewRequest(sip.RequestURI(reinvite))
					for _, name := range []string{"Call-ID", "To", "From"} {
						ack.Headers.Add(name, reinvite.Header(name))
					}
					ack.Headers.Add("CSeq", "2 ACK")
					if handled, err := svc.HandleRequest(t.Context(), session.Request{Message: ack, Transport: transport}); err != nil || !handled {
						t.Errorf("HandleRequest(ACK) = %t, %v", handled, err)
					}
				})
				transport.onWrite = func(msg sip.Message) {
					if msg.StatusCode() == sipStatusOK && msg.CSeqMethod() == sip.MethodInvite {
						handleACK()
					}
				}
			}
			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: reinvite, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			responses := transport.messagesByStatus(tt.wantStatus, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("%d INVITE count = %d, want 1", tt.wantStatus, len(responses))
			}
			if tt.wantStatus != sipStatusOK {
				return
			}
			if got := responses[0].Header("Session-Expires"); got != "180;refresher=uac" {
				t.Fatalf("200 re-INVITE Session-Expires = %q, want 180;refresher=uac", got)
			}
			if _, ok := sdpBody(responses[0]); !ok {
				t.Fatalf("200 re-INVITE SDP present = false, want true")
			}
			call.mu.Lock()
			timer := call.sessionTimer
			awaitingACK := call.pendingACK != nil
			call.mu.Unlock()
			if awaitingACK == tt.immediateACK {
				t.Fatalf("awaiting re-INVITE ACK = %t after 200 write, immediate ACK = %t", awaitingACK, tt.immediateACK)
			}
			if !timer.active || timer.localRefresher {
				t.Fatalf("session timer = %+v, want active remote refresher", timer)
			}
		})
	}
}

func TestIncomingReINVITEGlareWhileLocalINVITEPending(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "local re-invite in progress"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			call := &Call{
				endpoint:           svc,
				id:                 "local-pending-reinvite-call",
				sessionID:          "local-pending-reinvite-session",
				direction:          CallDirectionOutgoing,
				state:              CallStateActive,
				localURI:           "sip:001010123456789@example.com",
				localTag:           "local-tag",
				remoteURI:          "sip:callee@example.com",
				remoteTag:          "remote-tag",
				remoteTo:           "<sip:callee@example.com>;tag=remote-tag",
				targetURI:          "sip:callee@192.0.2.10:5060",
				inviteSeq:          1,
				localPort:          40000,
				localINVITEPending: true,
				rtcpSSRC:           randomRTCPSSRC(),
			}
			if err := svc.storeCall(call); err != nil {
				t.Fatalf("storeCall() error = %v", err)
			}

			reinvite := inviteWithSDP()
			reinvite.Headers.Set("Call-ID", "local-pending-reinvite-call")
			reinvite.Headers.Set("From", "<sip:callee@example.com>;tag=remote-tag")
			reinvite.Headers.Set("To", "<sip:001010123456789@example.com>;tag=local-tag")
			reinvite.Headers.Set("CSeq", "2 INVITE")

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: reinvite, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			responses := transport.messagesByStatus(sipStatusRequestPending, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("491 re-INVITE count = %d, want 1", len(responses))
			}
		})
	}
}

func TestSessionRefreshGlareRetriesOnlyOnce(t *testing.T) {
	tests := []struct {
		name string
		want []bool
	}{
		{name: "same 491 is not retried continuously", want: []bool{true, false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{}
			for i, want := range tt.want {
				if got := call.markSessionRefreshGlareRetry(); got != want {
					t.Fatalf("retry decision %d = %v, want %v", i, got, want)
				}
			}
		})
	}
}

func TestIncomingRemoteHoldReINVITEUpdatesHoldState(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "remote recvonly marks remote hold"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 4)
			svc, err := New(Config{
				Logger:      testLogger(),
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			call := &Call{
				endpoint:  svc,
				id:        "remote-hold-call",
				sessionID: "remote-hold-session",
				direction: CallDirectionIncoming,
				state:     CallStateActive,
				localURI:  "sip:001010123456789@example.com",
				localTag:  "local-tag",
				remoteURI: "sip:caller@example.com",
				remoteTag: "remote-tag",
				remoteTo:  "<sip:caller@example.com>;tag=remote-tag",
				targetURI: "sip:caller@192.0.2.10:5060",
				inviteSeq: 1,
				localPort: 40000,
				rtcpSSRC:  randomRTCPSSRC(),
			}
			if err := svc.storeCall(call); err != nil {
				t.Fatalf("storeCall() error = %v", err)
			}

			reinvite := inviteWithSDP()
			reinvite.Headers.Set("Call-ID", "remote-hold-call")
			reinvite.Headers.Set("From", "<sip:caller@example.com>;tag=remote-tag")
			reinvite.Headers.Set("To", "<sip:001010123456789@example.com>;tag=local-tag")
			reinvite.Headers.Set("CSeq", "2 INVITE")
			reinvite.Body = append(reinvite.Body, []byte("a=recvonly\r\n")...)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: reinvite, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			responses := transport.messagesByStatus(sipStatusOK, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("200 INVITE count = %d, want 1", len(responses))
			}
			if !strings.Contains(string(responses[0].Body), "a=sendonly\r\n") {
				t.Fatalf("remote hold answer missing sendonly:\n%s", string(responses[0].Body))
			}
			if got := call.HoldState(); got != CallHoldRemote {
				t.Fatalf("hold state = %s, want %s", got, CallHoldRemote)
			}
			event := nextCallEvent(t, events, CallStateActive, "remote session modification", time.Second)
			if event.Hold != CallHoldRemote {
				t.Fatalf("event hold = %s, want %s", event.Hold, CallHoldRemote)
			}
		})
	}
}

func TestSecondIncomingReINVITEGetsRetryAfterWhileFirstPending(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "second re-invite receives 500 retry-after"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			openStarted := make(chan struct{})
			releaseOpen := make(chan struct{})
			var openOnce sync.Once
			var releaseOnce sync.Once
			svc, err := New(Config{
				Logger:       testLogger(),
				SessionTimer: true,
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					openOnce.Do(func() { close(openStarted) })
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-releaseOpen:
					}
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}}, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				releaseOnce.Do(func() { close(releaseOpen) })
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			call := &Call{
				endpoint:  svc,
				id:        "remote-pending-reinvite-call",
				sessionID: "remote-pending-reinvite-session",
				direction: CallDirectionIncoming,
				state:     CallStateActive,
				localURI:  "sip:001010123456789@example.com",
				localTag:  "local-tag",
				remoteURI: "sip:caller@example.com",
				remoteTag: "remote-tag",
				remoteTo:  "<sip:caller@example.com>;tag=remote-tag",
				targetURI: "sip:caller@192.0.2.10:5060",
				inviteSeq: 1,
				localPort: 40000,
				rtcpSSRC:  randomRTCPSSRC(),
			}
			if err := svc.storeCall(call); err != nil {
				t.Fatalf("storeCall() error = %v", err)
			}

			first := inviteWithSDP()
			first.Headers.Set("Call-ID", "remote-pending-reinvite-call")
			first.Headers.Set("From", "<sip:caller@example.com>;tag=remote-tag")
			first.Headers.Set("To", "<sip:001010123456789@example.com>;tag=local-tag")
			first.Headers.Set("CSeq", "2 INVITE")

			firstErr := make(chan error, 1)
			go func() {
				_, err := svc.HandleRequest(t.Context(), session.Request{Message: first, Transport: transport})
				firstErr <- err
			}()
			select {
			case <-openStarted:
			case <-time.After(time.Second):
				t.Fatal("OpenMedia was not called for first re-INVITE")
			}

			second := first
			second.Headers = first.Headers.Clone()
			second.Body = append([]byte(nil), first.Body...)
			second.Headers.Set("CSeq", "3 INVITE")
			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: second, Transport: transport})
			if err != nil {
				t.Fatalf("second HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("second HandleRequest() handled = false, want true")
			}

			responses := transport.messagesByStatus(sipStatusServerInternalError, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("500 re-INVITE count = %d, want 1", len(responses))
			}
			retryAfter, err := strconv.Atoi(responses[0].Header("Retry-After"))
			if err != nil || retryAfter < 0 || retryAfter > 10 {
				t.Fatalf("Retry-After = %q, want 0..10 seconds", responses[0].Header("Retry-After"))
			}

			releaseOnce.Do(func() { close(releaseOpen) })
			if err := <-firstErr; err != nil {
				t.Fatalf("first HandleRequest() error = %v", err)
			}
			if got := len(transport.messagesByStatus(sipStatusOK, "INVITE")); got != 1 {
				t.Fatalf("200 re-INVITE count = %d, want 1", got)
			}
		})
	}
}

func TestUnknownReINVITEDialogGets481(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "unknown dialog"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			reinvite := sip.NewRequest("INVITE", "sip:001010123456789@192.0.2.20:5062")
			reinvite.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKmissingreinvite")
			reinvite.Headers.Add("From", "<sip:caller@example.com>;tag=remote-tag")
			reinvite.Headers.Add("To", "<sip:001010123456789@example.com>;tag=local-tag")
			reinvite.Headers.Add("Call-ID", "missing-reinvite-call")
			reinvite.Headers.Add("CSeq", "2 INVITE")

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: reinvite, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			responses := transport.messagesByStatus(sipStatusCallTransactionDoesNotExist, "INVITE")
			if len(responses) != 1 {
				t.Fatalf("481 re-INVITE count = %d, want 1", len(responses))
			}
		})
	}
}

func TestIncomingCancelEndsRingingCall(t *testing.T) {
	tests := []struct {
		name      string
		wantState CallState
		wantCause string
	}{
		{name: "cancel before answer", wantState: CallStateEnded, wantCause: "remote cancel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration New() error = %v", err)
			}
			events := make(chan CallEvent, 4)
			svc, err := New(Config{Logger: testLogger(),
				OnCallEvent: func(event CallEvent) {
					events <- event
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			invite := delayedInvite()
			if err := svc.handleIncomingInvite(t.Context(), session.Request{Message: invite, Transport: transport}); err != nil {
				t.Fatalf("handleIncomingInvite() error = %v", err)
			}
			cancel := cancelForInvite(invite)
			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: cancel, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest(CANCEL) error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest(CANCEL) = false, want true")
			}
			call := svc.lookupCall(invite.Header("Call-ID"))
			if call != nil {
				t.Fatalf("lookupCall() = %v, want nil after CANCEL", call)
			}
			if !waitForCallEvent(events, tt.wantState, tt.wantCause, time.Second) {
				t.Fatalf("event %s/%q not observed", tt.wantState, tt.wantCause)
			}
		})
	}
}

func TestIncomingRingingTimeoutRejectsInvite(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "unanswered ringing call receives 486"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				UserAgent:       "test-agent",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 8)
			svc, err := New(Config{Logger: testLogger(),
				RingingTimeout: 50 * time.Millisecond,
				OnCallEvent:    func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.queue(delayedInvite())
			if !waitForCallTest(func() bool { return len(transport.messagesByStatus(486, "INVITE")) == 1 }) {
				t.Fatalf("486 count = %d, want 1", len(transport.messagesByStatus(486, "INVITE")))
			}
			if !waitForCallEvent(events, CallStateEnded, "ringing timeout", time.Second) {
				t.Fatal("ringing timeout event was not observed")
			}
			resp := transport.messagesByStatus(486, "INVITE")[0]
			if got := resp.Header("Server"); got == "" {
				t.Fatal("486 Server header is empty")
			}
		})
	}
}

func TestIncomingReliableDelayedOfferUsesPRACKAnswer(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "183 carries offer and PRACK answer opens media"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				UserAgent:       "test-agent",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			events := make(chan CallEvent, 16)
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				Preconditions:       true,
				ReliableProvisional: true,
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
				OnCallEvent:    func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			progressCh := make(chan sip.Message, 1)
			ringingCh := make(chan sip.Message, 1)
			prackOKCh := make(chan sip.Message, 2)
			inviteOKCh := make(chan sip.Message, 1)
			transport.onWrite = func(msg sip.Message) {
				switch {
				case msg.StatusCode() == 183 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					progressCh <- msg
				case msg.StatusCode() == 180 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					ringingCh <- msg
				case msg.StatusCode() == 200 && sip.CSeqMethod(msg.Header("CSeq")) == "PRACK":
					prackOKCh <- msg
				case msg.StatusCode() == 200 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					inviteOKCh <- msg
				}
			}

			invite := reliableDelayedInvite()
			transport.queue(invite)
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before PRACK: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			var progress sip.Message
			select {
			case progress = <-progressCh:
			case <-time.After(time.Second):
				t.Fatal("183 Session Progress timed out")
			}
			if got := progress.Header("Require"); got != "100rel" {
				t.Fatalf("183 Require = %q, want 100rel", got)
			}
			progressRSeq, err := strconv.ParseInt(progress.Header("RSeq"), 10, 64)
			if err != nil || progressRSeq < 1 || progressRSeq > rseqInitialMax {
				t.Fatalf("183 RSeq = %q, want 1..%d", progress.Header("RSeq"), rseqInitialMax)
			}
			if got := progress.Header("Server"); got == "" {
				t.Fatal("183 Server header is empty")
			}
			if body, ok := sdpBody(progress); !ok || !strings.Contains(string(body), "m=audio ") {
				t.Fatalf("183 SDP present = %v body=%q, want audio offer", ok, string(body))
			}
			if body := string(progress.Body); strings.Contains(body, "a=curr:qos") || strings.Contains(body, "a=des:qos") {
				t.Fatalf("183 SDP enabled preconditions for a peer that only advertised 100rel:\n%s", body)
			}
			if len(transport.messagesByStatus(180, "INVITE")) != 0 {
				t.Fatal("180 Ringing was sent before PRACK")
			}

			goodPRACK := prackForReliableProvisional(invite, progress)
			transport.queue(goodPRACK)
			select {
			case <-prackOKCh:
			case <-time.After(time.Second):
				t.Fatal("200 OK for PRACK timed out")
			}
			var ringing sip.Message
			select {
			case ringing = <-ringingCh:
			case <-time.After(time.Second):
				t.Fatal("180 Ringing after PRACK timed out")
			}
			var got IncomingCall
			select {
			case got = <-incoming:
			case <-time.After(time.Second):
				t.Fatal("incoming call was not reported after PRACK")
			}
			if got := ringing.Header("Require"); got != "100rel" {
				t.Fatalf("180 Require = %q, want 100rel", got)
			}
			ringingRSeq, err := strconv.ParseInt(ringing.Header("RSeq"), 10, 64)
			if err != nil || ringingRSeq != progressRSeq+1 {
				t.Fatalf("180 RSeq = %q, want %d", ringing.Header("RSeq"), progressRSeq+1)
			}
			ringingPRACK := prackWithoutSDPForReliableProvisional(invite, ringing)
			ringingPRACK.Headers.Set("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKprack2")
			ringingPRACK.Headers.Set("CSeq", "3 PRACK")
			transport.queue(ringingPRACK)
			select {
			case <-prackOKCh:
			case <-time.After(time.Second):
				t.Fatal("200 OK for 180 PRACK timed out")
			}
			remote, ok := media.RemoteAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("media remote = %T, want *net.UDPAddr", media.RemoteAddr())
			}
			if remote.Port != 50000 || !remote.IP.Equal(net.IPv4(192, 0, 2, 10)) {
				t.Fatalf("media remote = %v, want 192.0.2.10:50000", remote)
			}

			if err := got.Call.Answer(t.Context(), MediaOffer{}); err != nil {
				t.Fatalf("Answer() error = %v", err)
			}
			var inviteOK sip.Message
			select {
			case inviteOK = <-inviteOKCh:
			case <-time.After(time.Second):
				t.Fatal("200 OK for INVITE timed out")
			}
			if len(inviteOK.Body) != 0 {
				t.Fatalf("200 OK INVITE body len = %d, want no SDP after PRACK answer", len(inviteOK.Body))
			}
			transport.queue(ackWithoutSDP(invite, inviteOK))
			if !waitForCallEvent(events, CallStateActive, "", time.Second) {
				t.Fatalf("call state = %s, want active after ACK", got.Call.State())
			}
		})
	}
}

func TestIncomingReliableDelayedOfferRejectsMismatchedPRACK(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "wrong RAck does not complete reliable provisional"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				ReliableProvisional: true,
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			progressCh := make(chan sip.Message, 1)
			transport.onWrite = func(msg sip.Message) {
				if msg.StatusCode() == 183 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE" {
					progressCh <- msg
				}
			}

			invite := reliableDelayedInvite()
			transport.queue(invite)
			var progress sip.Message
			select {
			case progress = <-progressCh:
			case <-time.After(time.Second):
				t.Fatal("183 Session Progress timed out")
			}
			badPRACK := prackForReliableProvisional(invite, progress)
			badPRACK.Headers.Set("RAck", "99 1 INVITE")
			transport.queue(badPRACK)

			if !waitForCallTest(func() bool { return len(transport.messagesByStatus(481, "PRACK")) == 1 }) {
				t.Fatalf("481 PRACK count = %d, want 1", len(transport.messagesByStatus(481, "PRACK")))
			}
			if len(transport.messagesByStatus(180, "INVITE")) != 0 {
				t.Fatal("180 Ringing was sent after mismatched PRACK")
			}
			if media.RemoteAddr() != nil {
				t.Fatalf("media remote = %v, want nil after rejected PRACK", media.RemoteAddr())
			}

			goodPRACK := prackForReliableProvisional(invite, progress)
			goodPRACK.Headers.Set("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKprack2")
			goodPRACK.Headers.Set("CSeq", "3 PRACK")
			transport.queue(goodPRACK)
			if !waitForCallTest(func() bool { return len(transport.messagesByStatus(200, "PRACK")) == 1 }) {
				t.Fatalf("200 PRACK count = %d, 400=%d 481=%d, want 1", len(transport.messagesByStatus(200, "PRACK")), len(transport.messagesByStatus(400, "PRACK")), len(transport.messagesByStatus(481, "PRACK")))
			}
			if !waitForCallTest(func() bool { return len(transport.messagesByStatus(180, "INVITE")) == 1 }) {
				t.Fatalf("180 count = %d, want 1 after matching PRACK", len(transport.messagesByStatus(180, "INVITE")))
			}
		})
	}
}

func TestIncomingReliablePRACKOfferGetsAnswer(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "PRACK offer is answered in 200 OK"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				UserAgent:       "test-agent",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			prepared := make(chan MediaConfig, 1)
			svc, err := New(Config{Logger: testLogger(),
				ReliableProvisional: true,
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					prepared <- cfg
					return nil, nil
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invite := inviteWithSDP()
			invite.Headers.Add("Supported", "100rel")
			invite.Headers.Add("Allow", sip.DefaultClientAllow)
			transport.queue(invite)
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before PRACK: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			var progress sip.Message
			if !waitForCallTest(func() bool {
				messages := transport.messagesByStatus(sipStatusSessionProgress, "INVITE")
				if len(messages) == 0 {
					return false
				}
				progress = messages[0]
				return true
			}) {
				t.Fatal("183 Session Progress was not sent")
			}

			prack := prackForReliableProvisional(invite, progress)
			prack.Body = []byte("v=0\r\n" +
				"o=- 3 1 IN IP4 192.0.2.10\r\n" +
				"s=-\r\n" +
				"c=IN IP4 192.0.2.10\r\n" +
				"t=0 0\r\n" +
				"m=audio 51002 RTP/AVP 104 110\r\n" +
				"a=rtpmap:104 AMR-WB/16000\r\n" +
				"a=rtpmap:110 telephone-event/16000\r\n" +
				"a=ptime:20\r\n")
			transport.queue(prack)

			var ok sip.Message
			if !waitForCallTest(func() bool {
				messages := transport.messagesByStatus(sipStatusOK, "PRACK")
				if len(messages) == 0 {
					return false
				}
				ok = messages[0]
				return true
			}) {
				t.Fatal("200 OK for PRACK was not sent")
			}
			if got := ok.Header("Content-Type"); got != "application/sdp" {
				t.Fatalf("200 PRACK Content-Type = %q, want application/sdp", got)
			}
			if !strings.Contains(string(ok.Body), "m=audio ") {
				t.Fatalf("200 PRACK body = %q, want SDP answer", string(ok.Body))
			}
			select {
			case cfg := <-prepared:
				if cfg.Media.RemotePort != 51002 || !cfg.Media.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) {
					t.Fatalf("prepared media remote = %v:%d, want 192.0.2.10:51002", cfg.Media.RemoteIP, cfg.Media.RemotePort)
				}
			case <-time.After(time.Second):
				t.Fatal("PrepareMedia was not called after PRACK")
			}
			var call *Call
			select {
			case event := <-incoming:
				call = event.Call
			case <-time.After(time.Second):
				t.Fatal("incoming call was not reported after PRACK")
			}
			if media := call.Media(); media.RemotePort != 51002 || !media.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) {
				t.Fatalf("call media remote = %v:%d, want 192.0.2.10:51002", media.RemoteIP, media.RemotePort)
			}
		})
	}
}

func TestIncomingDelayedOfferPRACKConfirmationSendsPreconditionUPDATE(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "PRACK answer requests terminating resource confirmation"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			readyStarted := make(chan MediaConfig, 1)
			releaseReady := make(chan struct{})
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			updateCh := make(chan sip.Message, 1)
			svc, err := New(Config{
				Logger:        testLogger(),
				Preconditions: true,
				PrepareMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
				WaitMediaReady: func(ctx context.Context, cfg MediaConfig) error {
					readyStarted <- cfg
					select {
					case <-releaseReady:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() == "UPDATE" {
					updateCh <- msg
					transport.queue(callStatus(msg, sipStatusOK, "OK"))
				}
			}

			invite := delayedInvite()
			invite.Headers.Add("Supported", reliableProvisionalOption+","+preconditionOption)
			invite.Headers.Add("Allow", sip.DefaultClientAllow)
			transport.queue(invite)
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before PRACK: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			var progress sip.Message
			if !waitForCallTest(func() bool {
				messages := transport.messagesByStatus(sipStatusSessionProgress, "INVITE")
				if len(messages) == 0 {
					return false
				}
				progress = messages[0]
				return true
			}) {
				t.Fatal("183 Session Progress was not sent")
			}
			if got := progress.Header("Require"); !sip.TokenListContains(got, reliableProvisionalOption) || !sip.TokenListContains(got, preconditionOption) {
				t.Fatalf("183 Require = %q, want 100rel and precondition", got)
			}

			prack := prackForReliableProvisional(invite, progress)
			prack.Headers.Add("Require", preconditionOption)
			prack.Body = append(prack.Body,
				[]byte("a=curr:qos local none\r\n"+
					"a=curr:qos remote none\r\n"+
					"a=des:qos mandatory local sendrecv\r\n"+
					"a=des:qos optional remote sendrecv\r\n"+
					"a=conf:qos remote sendrecv\r\n")...)
			transport.queue(prack)

			if !waitForCallTest(func() bool {
				return len(transport.messagesByStatus(sipStatusOK, "PRACK")) == 1
			}) {
				t.Fatalf("200 PRACK count = %d, want 1", len(transport.messagesByStatus(sipStatusOK, "PRACK")))
			}
			select {
			case cfg := <-readyStarted:
				if cfg.RemotePort == 0 || cfg.RemoteIP == nil {
					t.Fatalf("media readiness remote = %v:%d, want negotiated PRACK answer", cfg.RemoteIP, cfg.RemotePort)
				}
			case <-time.After(time.Second):
				t.Fatal("media readiness wait did not start after PRACK response")
			}
			select {
			case update := <-updateCh:
				t.Fatalf("precondition UPDATE sent before media readiness: %s", update.StartLine)
			case <-time.After(80 * time.Millisecond):
			}
			close(releaseReady)
			var update sip.Message
			select {
			case update = <-updateCh:
			case <-time.After(time.Second):
				t.Fatal("precondition UPDATE was not sent")
			}
			if got := update.Header("Require"); got != preconditionOption {
				t.Fatalf("UPDATE Require = %q, want %q", got, preconditionOption)
			}
			body := string(update.Body)
			for _, want := range []string{
				"a=curr:qos local sendrecv",
				"a=des:qos mandatory local sendrecv",
				"a=des:qos mandatory remote sendrecv",
			} {
				if !strings.Contains(body, want+"\r\n") {
					t.Fatalf("UPDATE body missing %q:\n%s", want, body)
				}
			}
			if got := len(transport.messagesByStatus(sipStatusRinging, "INVITE")); got != 0 {
				t.Fatalf("180 Ringing count = %d before remote resources, want 0", got)
			}
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before remote resources: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
		})
	}
}

func TestIncomingReliableInviteAnswerGateSurvivesCancel(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "remote cancel closes a call that is not ready to answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			incoming := make(chan IncomingCall, 1)
			progressCh := make(chan sip.Message, 1)
			events := make(chan CallEvent, 4)
			transport.onWrite = func(msg sip.Message) {
				if msg.StatusCode() == 183 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE" {
					progressCh <- msg
				}
			}
			svc, err := New(Config{Logger: testLogger(),
				ReliableProvisional: true,
				PrepareMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{}, nil
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
				OnCallEvent:    func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			invite := inviteWithSDP()
			invite.Headers.Add("Supported", "100rel")
			invite.Headers.Add("Allow", sip.DefaultClientAllow)
			if err := svc.handleIncomingInvite(t.Context(), session.Request{Message: invite, Transport: transport}); err != nil {
				t.Fatalf("handleIncomingInvite() error = %v", err)
			}
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before PRACK: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			select {
			case <-progressCh:
			case <-time.After(time.Second):
				t.Fatal("183 Session Progress timed out")
			}

			call := svc.lookupCall(invite.Header("Call-ID"))
			if call == nil {
				t.Fatal("incoming call was not stored")
			}
			if err := call.Answer(t.Context(), MediaOffer{}); err == nil || !strings.Contains(err.Error(), "media resources are not ready") {
				t.Fatalf("Answer() error = %v, want media readiness error", err)
			}

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: cancelForInvite(invite), Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest(CANCEL) error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest(CANCEL) = false, want true")
			}
			if got := call.State(); got != CallStateEnded {
				t.Fatalf("call.State() = %s, want %s", got, CallStateEnded)
			}
			if !waitForCallEvent(events, CallStateEnded, "remote cancel", time.Second) {
				t.Fatal("remote cancel event was not observed")
			}
		})
	}
}

func TestIncomingInvitePreparesMediaBeforeRinging(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "180 waits for prepared media and dedicated bearer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			prepareStarted := make(chan struct{}, 1)
			releasePrepare := make(chan struct{})
			readyStarted := make(chan MediaConfig, 1)
			releaseReady := make(chan struct{})
			incoming := make(chan IncomingCall, 1)
			svc, err := New(Config{Logger: testLogger(),
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					prepareStarted <- struct{}{}
					select {
					case <-releasePrepare:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}}, nil
				},
				WaitMediaReady: func(ctx context.Context, cfg MediaConfig) error {
					readyStarted <- cfg
					select {
					case <-releaseReady:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			progressCh := make(chan sip.Message, 1)
			ringingCh := make(chan sip.Message, 1)
			transport.onWrite = func(msg sip.Message) {
				switch {
				case msg.StatusCode() == 183 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					progressCh <- msg
				case msg.StatusCode() == 180 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					ringingCh <- msg
				}
			}
			transport.queue(inviteWithSDP())
			var progress sip.Message
			select {
			case progress = <-progressCh:
			case <-time.After(time.Second):
				t.Fatal("183 Session Progress was not sent while media was unavailable")
			}
			if got := progress.Header("Require"); got != "" {
				t.Fatalf("183 Require = %q, want empty without 100rel", got)
			}
			if body, ok := sdpBody(progress); !ok || !strings.Contains(string(body), "m=audio ") {
				t.Fatalf("183 SDP present = %v body=%q, want audio answer", ok, string(body))
			}
			select {
			case <-prepareStarted:
			case <-time.After(time.Second):
				t.Fatal("PrepareMedia was not called")
			}
			select {
			case ringing := <-ringingCh:
				t.Fatalf("180 Ringing was sent before media prepared: %s", ringing.StartLine)
			case <-time.After(80 * time.Millisecond):
			}
			close(releasePrepare)
			select {
			case cfg := <-readyStarted:
				if cfg.RemotePort != 50000 {
					t.Fatalf("media readiness remote port = %d, want 50000", cfg.RemotePort)
				}
			case <-time.After(time.Second):
				t.Fatal("WaitMediaReady was not called after media preparation")
			}
			select {
			case ringing := <-ringingCh:
				t.Fatalf("180 Ringing was sent before dedicated bearer readiness: %s", ringing.StartLine)
			case <-time.After(80 * time.Millisecond):
			}
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before dedicated bearer readiness: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			close(releaseReady)
			select {
			case <-ringingCh:
			case <-time.After(time.Second):
				t.Fatal("180 Ringing was not sent after dedicated bearer readiness")
			}
			select {
			case got := <-incoming:
				if got.Call == nil {
					t.Fatal("incoming call is nil")
				}
			case <-time.After(time.Second):
				t.Fatal("incoming callback was not called")
			}
		})
	}
}

func TestIncomingReliableInviteAnswerWaitsForPRACKBeforeRinging(t *testing.T) {
	tests := []struct {
		name       string
		loseBearer bool
	}{
		{name: "183 answer is reliable and 180 waits for PRACK plus media resource"},
		{name: "bearer lost after 200 waits for ACK before BYE", loseBearer: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			prepareStarted := make(chan struct{}, 1)
			releasePrepare := make(chan struct{})
			incoming := make(chan IncomingCall, 1)
			events := make(chan CallEvent, 8)
			lost := make(chan struct{})
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				ReliableProvisional: true,
				WaitMediaBearer:     func(context.Context, MediaConfig) (<-chan struct{}, error) { return lost, nil },
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					prepareStarted <- struct{}{}
					select {
					case <-releasePrepare:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
				OnCallEvent:    func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			progressCh := make(chan sip.Message, 1)
			ringingCh := make(chan sip.Message, 1)
			prackOKCh := make(chan sip.Message, 1)
			inviteOKCh := make(chan sip.Message, 1)
			transport.onWrite = func(msg sip.Message) {
				switch {
				case msg.Method() == "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				case msg.StatusCode() == 183 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					progressCh <- msg
				case msg.StatusCode() == 180 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					ringingCh <- msg
				case msg.StatusCode() == 200 && sip.CSeqMethod(msg.Header("CSeq")) == "PRACK":
					prackOKCh <- msg
				case msg.StatusCode() == 200 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE":
					inviteOKCh <- msg
				}
			}

			invite := inviteWithSDP()
			invite.Headers.Add("Supported", "100rel")
			invite.Headers.Add("Allow", sip.DefaultClientAllow)
			transport.queue(invite)
			select {
			case event := <-incoming:
				t.Fatalf("incoming call was reported before PRACK: %v", event.Call)
			case <-time.After(80 * time.Millisecond):
			}
			var progress sip.Message
			select {
			case progress = <-progressCh:
			case <-time.After(time.Second):
				t.Fatal("183 Session Progress timed out")
			}
			if got := progress.Header("Require"); got != "100rel" {
				t.Fatalf("183 Require = %q, want 100rel", got)
			}
			progressRSeq, err := strconv.ParseInt(progress.Header("RSeq"), 10, 64)
			if err != nil || progressRSeq < 1 || progressRSeq > rseqInitialMax {
				t.Fatalf("183 RSeq = %q, want 1..%d", progress.Header("RSeq"), rseqInitialMax)
			}
			if got := progress.Header("P-Early-Media"); got != "" {
				t.Fatalf("183 P-Early-Media = %q, want empty for terminating UE", got)
			}
			if body, ok := sdpBody(progress); !ok || !strings.Contains(string(body), "m=audio ") {
				t.Fatalf("183 SDP present = %v body=%q, want audio answer", ok, string(body))
			}
			select {
			case <-prepareStarted:
				t.Fatal("PrepareMedia was called before PRACK")
			case <-time.After(80 * time.Millisecond):
			}
			select {
			case ringing := <-ringingCh:
				t.Fatalf("180 Ringing was sent before PRACK: %s", ringing.StartLine)
			case <-time.After(80 * time.Millisecond):
			}

			call := svc.lookupCall(invite.Header("Call-ID"))
			if call == nil {
				t.Fatal("incoming call was not stored")
			}
			if err := call.Answer(t.Context(), MediaOffer{}); err == nil || !strings.Contains(err.Error(), "media resources are not ready") {
				t.Fatalf("Answer() error = %v, want media readiness error", err)
			}

			transport.queue(prackWithoutSDPForReliableProvisional(invite, progress))
			select {
			case <-prackOKCh:
			case <-time.After(time.Second):
				t.Fatal("200 OK for PRACK timed out")
			}
			select {
			case <-prepareStarted:
			case <-time.After(time.Second):
				t.Fatal("PrepareMedia was not called after PRACK")
			}
			select {
			case ringing := <-ringingCh:
				t.Fatalf("180 Ringing was sent before media prepared: %s", ringing.StartLine)
			case <-time.After(80 * time.Millisecond):
			}
			close(releasePrepare)
			var ringing sip.Message
			select {
			case ringing = <-ringingCh:
			case <-time.After(time.Second):
				t.Fatal("180 Ringing was not sent after PRACK and media preparation")
			}
			ringingRSeq, err := strconv.ParseInt(ringing.Header("RSeq"), 10, 64)
			if err != nil || ringingRSeq != progressRSeq+1 {
				t.Fatalf("180 RSeq = %q, want %d", ringing.Header("RSeq"), progressRSeq+1)
			}
			var got IncomingCall
			select {
			case got = <-incoming:
			case <-time.After(time.Second):
				t.Fatal("incoming call was not reported after PRACK and media preparation")
			}
			if err := got.Call.Answer(t.Context(), MediaOffer{}); err != nil {
				t.Fatalf("Answer() error = %v", err)
			}
			var inviteOK sip.Message
			select {
			case inviteOK = <-inviteOKCh:
			case <-time.After(time.Second):
				t.Fatal("200 OK for INVITE timed out")
			}
			if len(inviteOK.Body) != 0 {
				t.Fatalf("200 OK INVITE body len = %d, want no duplicate SDP answer", len(inviteOK.Body))
			}
			remote, ok := media.RemoteAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("media remote = %T, want *net.UDPAddr", media.RemoteAddr())
			}
			if remote.Port != 50000 || !remote.IP.Equal(net.IPv4(192, 0, 2, 10)) {
				t.Fatalf("media remote = %v, want 192.0.2.10:50000", remote)
			}
			if tt.loseBearer {
				close(lost)
				// Exercise the loss handler before injecting the ACK, without a
				// scheduling assumption about the background observer.
				call.mu.Lock()
				stop := call.bearerStop
				call.mu.Unlock()
				call.handleBearerLoss(svc.bgDone, stop)
				if got := transport.countMethod("BYE"); got != 0 || call.State() != CallStateAnswering {
					t.Fatalf("before ACK: BYE count %d, state %s", got, call.State())
				}
				transport.queue(ackWithoutSDP(invite, inviteOK))
				if !waitForCallEvent(events, CallStateEnded, errMediaBearerUnavailable.Error(), time.Second) || transport.countMethod("BYE") != 1 {
					t.Fatalf("after ACK: BYE count %d, state %s", transport.countMethod("BYE"), call.State())
				}
				return
			}
			transport.queue(ackWithoutSDP(invite, inviteOK))
			if !waitForCallEvent(events, CallStateActive, "", time.Second) {
				t.Fatalf("call state = %s, want active after ACK", got.Call.State())
			}
		})
	}
}

func TestIncomingDelayedOfferCall(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "invite without sdp is answered with offer and ack answer activates call"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			incoming := make(chan IncomingCall, 1)
			events := make(chan CallEvent, 16)
			media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			svc, err := New(Config{Logger: testLogger(),
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.RemotePort != 0 || len(cfg.RemoteIP) != 0 {
						t.Fatalf("PrepareMedia remote = %v:%d, want empty", cfg.RemoteIP, cfg.RemotePort)
					}
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
				OnCallEvent:    func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invite := delayedInvite()
			var ok200 sip.Message
			transport.onWrite = func(msg sip.Message) {
				if msg.StatusCode() == 200 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE" {
					ok200 = msg
				}
			}
			transport.queue(invite)

			var got IncomingCall
			select {
			case got = <-incoming:
			case <-time.After(time.Second):
				t.Fatal("incoming call event timed out")
			}
			if len(got.Offer.Formats) != 0 {
				t.Fatalf("incoming offer formats = %v, want empty delayed offer", got.Offer.Formats)
			}
			if err := got.Call.Answer(t.Context(), MediaOffer{}); err != nil {
				t.Fatalf("Answer() error = %v", err)
			}
			if !waitForCallTest(func() bool { return ok200.StartLine != "" }) {
				t.Fatal("200 OK with SDP offer was not sent")
			}
			if len(ok200.Body) == 0 || !strings.Contains(ok200.Header("Content-Type"), "application/sdp") {
				t.Fatalf("200 OK SDP = content-type %q body len %d, want application/sdp body", ok200.Header("Content-Type"), len(ok200.Body))
			}

			transport.queue(delayedOfferACK(invite, ok200))
			if !waitForCallEvent(events, CallStateActive, "", time.Second) {
				t.Fatalf("call state = %s, want active after ACK SDP answer", got.Call.State())
			}
			remote, ok := media.RemoteAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("media remote = %T, want *net.UDPAddr", media.RemoteAddr())
			}
			if remote.Port != 50000 || !remote.IP.Equal(net.IPv4(192, 0, 2, 10)) {
				t.Fatalf("media remote = %v, want 192.0.2.10:50000", remote)
			}
		})
	}
}

func TestIncomingInviteAnswerOmitsGeolocationPIDF(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "200 OK carries SDP only under invite/register PIDF config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity:   "001010123456789@one.att.net",
				PublicIdentity:    "sip:001010123456789@one.att.net",
				HomeDomain:        "one.att.net",
				AccessNetworkInfo: "IEEE-802.11;i-wlan-node-id=aabbcc",
				IMEI:              "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			incoming := make(chan IncomingCall, 1)
			svc, err := New(Config{Logger: testLogger(),
				GeolocationPIDFInvite: []int{GeolocationPIDFNonEmergencyWiFi},
				GeolocationCountry:    "US",
				OnIncomingCall:        func(event IncomingCall) { incoming <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var ringing, ok200 sip.Message
			transport.onWrite = func(msg sip.Message) {
				if msg.StatusCode() == 180 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE" {
					ringing = msg
				}
				if msg.StatusCode() == 200 && sip.CSeqMethod(msg.Header("CSeq")) == "INVITE" {
					ok200 = msg
				}
			}
			transport.queue(delayedInvite())

			var got IncomingCall
			select {
			case got = <-incoming:
			case <-time.After(time.Second):
				t.Fatal("incoming call event timed out")
			}
			if err := got.Call.Answer(t.Context(), MediaOffer{}); err != nil {
				t.Fatalf("Answer() error = %v", err)
			}
			if !waitForCallTest(func() bool { return ok200.StartLine != "" }) {
				t.Fatal("200 OK was not sent")
			}
			if ringing.StartLine == "" {
				t.Fatal("180 Ringing was not sent")
			}
			if got, want := sip.HeaderTag(ok200.Header("To")), sip.HeaderTag(ringing.Header("To")); got != want {
				t.Fatalf("200 OK To tag = %q, want same tag as 180 Ringing %q", got, want)
			}
			if got := ok200.Header("Allow"); got != sip.DefaultClientAllow {
				t.Fatalf("200 OK Allow = %q, want %q", got, sip.DefaultClientAllow)
			}
			if got := ok200.Header("Accept"); got != "application/sdp" {
				t.Fatalf("200 OK Accept = %q, want application/sdp", got)
			}
			if got := ok200.Header("Geolocation"); got != "" {
				t.Fatalf("200 OK Geolocation = %q, want empty", got)
			}
			if got := ok200.Header("Geolocation-Routing"); got != "" {
				t.Fatalf("200 OK Geolocation-Routing = %q, want empty", got)
			}
			body, ok := sdpBody(ok200)
			if !ok {
				t.Fatal("sdpBody() ok = false, want SDP part")
			}
			if !strings.Contains(string(body), "m=audio ") {
				t.Fatalf("SDP body = %q, want audio media", string(body))
			}
			if got := ok200.Header("Content-Type"); got != "application/sdp" {
				t.Fatalf("200 OK Content-Type = %q, want application/sdp", got)
			}
			if strings.Contains(string(ok200.Body), "application/pidf+xml") {
				t.Fatalf("200 OK body contains PIDF, want SDP only:\n%s", string(ok200.Body))
			}
		})
	}
}

func TestIncomingDelayedOfferAnswersInFinalOK(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "final 200 carries delayed-offer SDP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			incoming := make(chan IncomingCall, 1)
			events := make(chan CallEvent, 8)
			media := &voiceMediaTransport{}
			ready := make(chan int, 1)
			svc, err := New(Config{Logger: testLogger(),
				WaitMediaReady: func(_ context.Context, cfg MediaConfig) error {
					select {
					case ready <- cfg.RemotePort:
					default:
						t.Error("duplicate readiness check")
					}
					return nil
				},
				PrepareMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnIncomingCall: func(event IncomingCall) { incoming <- event },
				OnCallEvent:    func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invite := reliableDelayedInvite()
			invite.Headers.Add("Record-Route", "<sip:first.example.com;lr>, <sip:second.example.com;lr>")
			invite.Headers.Add("Record-Route", "<sip:third.example.com;lr;uri-param=value>;header-param=value")
			wantRoutes := invite.HeadersByName("Record-Route")
			transport.queue(invite)

			var got IncomingCall
			select {
			case got = <-incoming:
			case <-time.After(time.Second):
				t.Fatal("incoming call event timed out")
			}
			ringing := transport.messagesByStatus(sipStatusRinging, "INVITE")
			if len(ringing) == 0 {
				t.Fatal("180 Ringing was not sent")
			}
			if got := ringing[0].HeadersByName("Record-Route"); !slices.Equal(got, wantRoutes) {
				t.Errorf("180 Record-Route = %q, want %q", got, wantRoutes)
			}
			if err := got.Call.Answer(t.Context(), MediaOffer{}); err != nil {
				t.Fatalf("Answer() error = %v", err)
			}
			finalResponses := transport.messagesByStatus(sipStatusOK, "INVITE")
			if len(finalResponses) == 0 {
				t.Fatal("200 OK for INVITE was not sent")
			}
			inviteOK := finalResponses[0]
			if got := inviteOK.HeadersByName("Record-Route"); !slices.Equal(got, wantRoutes) {
				t.Errorf("200 Record-Route = %q, want %q", got, wantRoutes)
			}
			if body, ok := sdpBody(inviteOK); !ok || !strings.Contains(string(body), "m=audio ") {
				t.Fatalf("200 OK INVITE SDP present = %v body=%q, want audio offer", ok, string(body))
			}
			if got := inviteOK.Header("Session-Expires"); got != "" {
				t.Fatalf("200 OK INVITE Session-Expires = %q, want empty", got)
			}

			if len(ready) != 0 {
				t.Fatal("checked readiness before SDP answer")
			}
			transport.queue(delayedOfferACK(invite, inviteOK))
			if !waitForCallEvent(events, CallStateActive, "", time.Second) {
				t.Fatalf("call state = %s, want active after ACK", got.Call.State())
			}
			select {
			case port := <-ready:
				if port != 50000 {
					t.Fatalf("confirmed port = %d, want 50000", port)
				}
			default:
				t.Error("activated delayed offer without checking readiness")
			}
			remote, ok := media.RemoteAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("media remote = %T, want *net.UDPAddr", media.RemoteAddr())
			}
			if remote.Port != 50000 || !remote.IP.Equal(net.IPv4(192, 0, 2, 10)) {
				t.Fatalf("media remote = %v, want 192.0.2.10:50000", remote)
			}
		})
	}
}

func TestCallHoldAndResumeSendReINVITEs(t *testing.T) {
	tests := []struct {
		name         string
		rtcpDisabled bool
		reject       bool
	}{
		{name: "local hold and resume modify dialog media"},
		{name: "accepted hold fails to establish bearer", reject: true},
		{name: "resume restores disabled RTCP", rtcpDisabled: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				WaitMediaBearer: func(_ context.Context, cfg MediaConfig) (<-chan struct{}, error) {
					if cfg.RemotePort == 50002 {
						return nil, errMediaBearerUnavailable
					}
					return make(chan struct{}), nil
				},
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			initialInvite := true
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() == "BYE" {
					transport.queue(callOK(msg))
				}
				if msg.Method() == "INVITE" {
					resp := callOK(msg)
					if tt.rtcpDisabled && initialInvite {
						resp.Body = bytes.Replace(resp.Body,
							[]byte("m=audio 50000 RTP/AVP 104 110\r\n"),
							[]byte("m=audio 50000 RTP/AVP 104 110\r\nb=RS:0\r\nb=RR:0\r\n"), 1)
					}
					if tt.reject && !initialInvite {
						resp.Body = bytes.Replace(resp.Body, []byte("m=audio 50000"), []byte("m=audio 50002"), 1)
					}
					transport.queue(resp)
					if !tt.reject && !initialInvite && strings.Contains(string(msg.Body), "a=sendonly") {
						transport.queue(resp)
					}
					initialInvite = false
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if tt.rtcpDisabled && !call.Media().RTCPDisabled {
				t.Fatal("negotiated RTCPDisabled = false, want true")
			}
			if tt.reject {
				if err := call.Hold(t.Context()); !errors.Is(err, errMediaBearerUnavailable) {
					t.Fatalf("Hold() error = %v, want bearer failure", err)
				}
				if call.State() != CallStateFailed || transport.countMethod("ACK") != 2 || transport.countMethod("BYE") != 1 {
					t.Errorf("failed hold: state=%v ACK=%d BYE=%d", call.State(), transport.countMethod("ACK"), transport.countMethod("BYE"))
				}
				return
			}
			if err := call.Hold(t.Context()); err != nil {
				t.Fatalf("Hold() error = %v", err)
			}
			if got := call.HoldState(); got != CallHoldLocal {
				t.Fatalf("hold state after Hold = %s, want %s", got, CallHoldLocal)
			}
			if !waitForCallTest(func() bool { return transport.countMethod("ACK") == 3 }) {
				t.Fatalf("ACK count after consecutive hold responses = %d, want 3", transport.countMethod("ACK"))
			}
			if err := call.Resume(t.Context()); err != nil {
				t.Fatalf("Resume() error = %v", err)
			}
			if got := call.HoldState(); got != CallHoldNone {
				t.Fatalf("hold state after Resume = %s, want %s", got, CallHoldNone)
			}

			invites := transport.messagesByMethod("INVITE")
			if len(invites) != 3 {
				t.Fatalf("INVITE count = %d, want initial plus hold plus resume", len(invites))
			}
			if !strings.Contains(string(invites[1].Body), "a=sendonly\r\n") {
				t.Fatalf("hold re-INVITE body missing sendonly:\n%s", string(invites[1].Body))
			}
			if !strings.Contains(string(invites[2].Body), "a=sendrecv\r\n") {
				t.Fatalf("resume re-INVITE body missing sendrecv:\n%s", string(invites[2].Body))
			}
			if tt.rtcpDisabled {
				if !strings.Contains(string(invites[1].Body), "b=RR:2500\r\n") {
					t.Fatalf("hold re-INVITE did not enable RTCP receiver reports:\n%s", string(invites[1].Body))
				}
				for _, want := range []string{"b=RS:0\r\n", "b=RR:0\r\n"} {
					if !strings.Contains(string(invites[2].Body), want) {
						t.Fatalf("resume re-INVITE missing %q:\n%s", want, string(invites[2].Body))
					}
				}
			}
			if got := transport.countMethod("ACK"); got != 4 {
				t.Fatalf("ACK count = %d, want initial plus two hold responses plus resume", got)
			}
			if handled, err := svc.HandleResponse(t.Context(), callOK(invites[1])); !handled || err != nil {
				t.Fatalf("hold retransmission: handled %t, error %v", handled, err)
			}
			acks := transport.messagesByMethod("ACK")
			if len(acks) != 5 {
				t.Fatalf("got %d ACKs, want 5", len(acks))
			}
			for _, ack := range []sip.Message{acks[2], acks[4]} {
				if ack.Header("Via") != acks[1].Header("Via") || ack.Header("CSeq") != acks[1].Header("CSeq") {
					t.Fatal("expected original hold ACK for every retransmission")
				}
			}
		})
	}
}

func TestCallHoldResponseWithoutSessionExpiresStopsTimer(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "mid-dialog re-INVITE 2xx can turn off session timer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				SessionTimer: true,
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				resp := callOK(msg)
				if invites == 1 {
					resp.Headers.Add("Require", "timer")
					resp.Headers.Add("Session-Expires", "180;refresher=uac")
				}
				transport.queue(resp)
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			call.mu.Lock()
			activeBefore := call.sessionTimer.active
			call.mu.Unlock()
			if !activeBefore {
				t.Fatal("session timer active before hold = false, want true")
			}

			if err := call.Hold(t.Context()); err != nil {
				t.Fatalf("Hold() error = %v", err)
			}
			call.mu.Lock()
			timer := call.sessionTimer
			call.mu.Unlock()
			if timer.active {
				t.Fatalf("session timer active = true after hold 2xx without Session-Expires: %+v", timer)
			}
		})
	}
}

func TestCallHoldRetriesIncreasingMinSE(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "hold re-INVITE retries with received Min-SE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				SessionTimer: true,
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				switch invites {
				case 1:
					resp := callOK(msg)
					resp.Headers.Add("Require", "timer")
					resp.Headers.Add("Session-Expires", "180;refresher=uac")
					transport.queue(resp)
				case 2:
					resp := callStatus(msg, sipStatusSessionIntervalTooSmall, "Session Interval Too Small")
					resp.Headers.Add("Min-SE", "600")
					transport.queue(resp)
				case 3:
					if got := msg.Header("Min-SE"); got != "600" {
						t.Fatalf("hold retry Min-SE = %q, want 600", got)
					}
					if got := msg.Header("Session-Expires"); got != "600;refresher=uac" {
						t.Fatalf("hold retry Session-Expires = %q, want 600;refresher=uac", got)
					}
					resp := callOK(msg)
					resp.Headers.Add("Require", "timer")
					resp.Headers.Add("Session-Expires", "600;refresher=uac")
					transport.queue(resp)
				default:
					t.Fatalf("INVITE count = %d, want initial plus hold plus retry", invites)
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if err := call.Hold(t.Context()); err != nil {
				t.Fatalf("Hold() error = %v", err)
			}
			if invites != 3 {
				t.Fatalf("INVITE count = %d, want 3", invites)
			}
			if got := call.HoldState(); got != CallHoldLocal {
				t.Fatalf("hold state = %s, want %s", got, CallHoldLocal)
			}
			call.mu.Lock()
			timer := call.sessionTimer
			call.mu.Unlock()
			if !timer.active || !timer.localRefresher || timer.minSE != 600 || timer.interval != 600*time.Second {
				t.Fatalf("session timer = %+v, want active local refresher 600s/min-se 600", timer)
			}
		})
	}
}

func TestCallHoldRejectsPendingAndEmergency(t *testing.T) {
	tests := []struct {
		name      string
		call      func() *Call
		cfg       Config
		wantError string
	}{
		{
			name:      "local re-invite pending",
			call:      func() *Call { return &Call{state: CallStateActive, localINVITEPending: true} },
			wantError: "local re-INVITE is already pending",
		},
		{
			name:      "emergency default rejects hold",
			call:      func() *Call { return &Call{state: CallStateActive, emergency: true} },
			wantError: "emergency hold is disabled",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &Endpoint{cfg: tt.cfg}
			call := tt.call()
			call.endpoint = svc
			err := call.Hold(t.Context())
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("Hold() error = %v, want containing %q", err, tt.wantError)
			}
		})
	}
}

func TestCallHoldResumeAlreadyAppliedAreIdempotent(t *testing.T) {
	tests := []struct {
		name string
		call func() *Call
		run  func(*Call) error
	}{
		{
			name: "hold already local held",
			call: func() *Call { return &Call{state: CallStateActive, hold: CallHoldLocal} },
			run:  func(call *Call) error { return call.Hold(t.Context()) },
		},
		{
			name: "resume already locally resumed",
			call: func() *Call { return &Call{state: CallStateActive} },
			run:  func(call *Call) error { return call.Resume(t.Context()) },
		},
		{
			name: "resume keeps remote hold",
			call: func() *Call { return &Call{state: CallStateActive, hold: CallHoldRemote} },
			run:  func(call *Call) error { return call.Resume(t.Context()) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := tt.call()
			call.endpoint = &Endpoint{}
			before := call.HoldState()
			if err := tt.run(call); err != nil {
				t.Fatalf("hold operation error = %v", err)
			}
			if got := call.HoldState(); got != before {
				t.Fatalf("hold state = %s, want %s", got, before)
			}
		})
	}
}

func TestCallHoldAllowsEmergencyOverride(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "carrier override allows emergency hold request"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			defer func() {
				closeStackAfterTest(t, sess)
			}()
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			cfg, err := (Config{AllowHoldDuringEmergency: true}).Normalized()
			if err != nil {
				t.Fatalf("Normalized() error = %v", err)
			}
			call := &Call{
				endpoint:  &Endpoint{cfg: cfg, sess: sess, reg: reg},
				state:     CallStateActive,
				localURI:  "sip:001010123456789@example.com",
				localTag:  "local-tag",
				remoteURI: "sip:callee@example.com",
				remoteTo:  "<sip:callee@example.com>;tag=remote-tag",
				targetURI: "sip:callee@192.0.2.10:5060",
				localPort: 40000,
				emergency: true,
				localSDP:  inviteWithSDP().Body,
			}
			if _, _, _, _, clearPending, err := call.beginLocalHoldModification(callActionHold, true, MediaDirectionSendOnly); err != nil {
				t.Fatalf("beginLocalHoldModification() error = %v", err)
			} else {
				clearPending()
			}
		})
	}
}

func TestCallHoldPreconditionReINVITEMarksQoSMet(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "hold session modification reuses established qos"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := (Config{Preconditions: true}).Normalized()
			if err != nil {
				t.Fatalf("Normalized() error = %v", err)
			}
			call := &Call{
				endpoint: &Endpoint{cfg: cfg},
				state:    CallStateActive,
				media:    NegotiatedMedia{AudioFormat: AudioFormat{Codec: CodecAMRWB}},
				localSDP: []byte("v=0\r\n" +
					"o=- 1 1 IN IP4 10.0.0.1\r\n" +
					"s=-\r\n" +
					"c=IN IP4 10.0.0.1\r\n" +
					"t=0 0\r\n" +
					"m=audio 40000 RTP/AVP 104\r\n" +
					"a=rtpmap:104 AMR-WB/16000\r\n" +
					"a=sendrecv\r\n" +
					"a=curr:qos local none\r\n" +
					"a=curr:qos remote none\r\n" +
					"a=des:qos mandatory local sendrecv\r\n" +
					"a=des:qos optional remote sendrecv\r\n"),
			}
			body, err := call.localSDPWithDirection(MediaDirectionSendOnly)
			if err != nil {
				t.Fatalf("localSDPWithDirection() error = %v", err)
			}
			snap := dialogSnapshot{targetURI: "sip:remote@example.com", preconditions: true}
			msg := snap.buildMediaReINVITE(2, sessionTimerState{}, body)
			got := string(msg.Body)
			for _, want := range []string{
				"a=sendonly\r\n",
				"a=curr:qos local sendrecv\r\n",
				"a=curr:qos remote sendrecv\r\n",
			} {
				if !strings.Contains(got, want) {
					t.Fatalf("hold re-INVITE body missing %q:\n%s", want, got)
				}
			}
			if got := msg.Header("Supported"); !sip.TokenListContains(got, preconditionOption) {
				t.Fatalf("hold re-INVITE Supported = %q, want precondition", got)
			}
		})
	}
}

func TestCallHoldNon2xxRestoresState(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "hold rejected by remote"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				if invites == 1 {
					transport.queue(callOK(msg))
					return
				}
				transport.queue(callStatus(msg, sipStatusNotAcceptableHere, "Not Acceptable Here"))
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			before := append([]byte(nil), call.localSDP...)
			err = call.Hold(t.Context())
			if err == nil {
				t.Fatal("Hold() error = nil, want remote rejection")
			}
			if got := call.HoldState(); got != CallHoldNone {
				t.Fatalf("hold state = %s, want %s", got, CallHoldNone)
			}
			if !bytes.Equal(call.localSDP, before) {
				t.Fatalf("localSDP changed after failed hold:\n%s", string(call.localSDP))
			}
		})
	}
}

func TestCallHoldContextCancelRestoresPendingState(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "cancelled hold does not leave local invite pending"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				if invites == 1 {
					transport.queue(callOK(msg))
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			before := append([]byte(nil), call.localSDP...)
			holdCtx, holdCancel := context.WithCancel(t.Context())
			holdCancel()
			err = call.Hold(holdCtx)
			if err == nil || !errors.Is(err, context.Canceled) {
				t.Fatalf("Hold() error = %v, want context canceled", err)
			}
			if got := call.HoldState(); got != CallHoldNone {
				t.Fatalf("hold state = %s, want %s", got, CallHoldNone)
			}
			call.mu.Lock()
			pending := call.localINVITEPending
			localSDP := append([]byte(nil), call.localSDP...)
			call.mu.Unlock()
			if pending {
				t.Fatal("localINVITEPending = true, want false")
			}
			if !bytes.Equal(localSDP, before) {
				t.Fatalf("localSDP changed after cancelled hold:\n%s", string(localSDP))
			}
		})
	}
}

func TestCallHoldBlocksRTPButAllowsRTCP(t *testing.T) {
	tests := []struct {
		name      string
		hold      CallHoldState
		direction MediaDirection
		wantRTP   bool
	}{
		{name: "local hold", hold: CallHoldLocal, direction: MediaDirectionSendOnly},
		{name: "inactive media", hold: CallHoldRemote, direction: MediaDirectionInactive},
		{name: "remote hold sendonly answer allows rtp", hold: CallHoldRemote, direction: MediaDirectionSendOnly, wantRTP: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rtcpCh := make(chan []byte, 1)
			call := &Call{
				state: CallStateActive,
				hold:  tt.hold,
				media: NegotiatedMedia{Direction: tt.direction},
				mediaFlow: &mediaFlow{transport: &voiceMediaTransport{
					local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
					rtcpCh: rtcpCh,
				}},
			}
			err := call.WriteRTP(t.Context(), []byte("rtp"))
			if tt.wantRTP && err != nil {
				t.Fatalf("WriteRTP() error = %v, want nil", err)
			}
			if !tt.wantRTP && err == nil {
				t.Fatal("WriteRTP() error = nil, want hold rejection")
			}
			if err := call.WriteRTCP(t.Context(), []byte("rtcp")); err != nil {
				t.Fatalf("WriteRTCP() error = %v", err)
			}
			select {
			case got := <-rtcpCh:
				if string(got) != "rtcp" {
					t.Fatalf("RTCP packet = %q, want rtcp", string(got))
				}
			default:
				t.Fatal("RTCP packet was not written")
			}
		})
	}
}
func TestDialEndsAfterRTPInactivity(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "rtp packet resets inactivity timer before call ends"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			timeout := 80 * time.Millisecond
			events := make(chan CallEvent, 16)
			media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:  Duration(timeout),
				RTCPInactivityTimeout: Duration(time.Second),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.OnPacket == nil {
						t.Fatal("OpenMedia OnPacket is nil")
					}
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			mediaClosedBeforeBYE := make(chan bool, 1)
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					mediaClosedBeforeBYE <- media.isClosed()
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			time.Sleep(timeout / 2)
			media.notify(MediaPacket{})
			if waitForCallEvent(events, CallStateEnded, "rtp inactivity timeout", timeout*3/4) {
				t.Fatal("call ended before reset RTP inactivity timeout elapsed")
			}
			if !waitForCallEvent(events, CallStateEnded, "rtp inactivity timeout", 2*timeout) {
				t.Fatalf("call state = %s, want %s after RTP inactivity", call.State(), CallStateEnded)
			}
			select {
			case closed := <-mediaClosedBeforeBYE:
				if !closed {
					t.Fatal("media transport was open while sending inactivity BYE")
				}
			default:
				t.Fatal("BYE was not sent after RTP inactivity")
			}
			byes := transport.messagesByMethod("BYE")
			if len(byes) != 1 {
				t.Fatalf("BYE count = %d, want 1", len(byes))
			}
			if got := byes[0].Header("Reason"); got != reasonMediaTimeout {
				t.Fatalf("BYE Reason = %q, want %q", got, reasonMediaTimeout)
			}
		})
	}
}

func TestOpenMediaEmitsNegotiatedMedia(t *testing.T) {
	tests := []struct {
		name      string
		media     NegotiatedMedia
		wantEvent bool
	}{
		{
			name: "negotiated media",
			media: NegotiatedMedia{
				AudioFormat: AudioFormat{Codec: CodecEVS, PayloadType: 127, ClockRate: 16000, FMTP: "br=13.2"},
				Negotiated:  true,
				Profile:     defaultRTPProfile,
			},
			wantEvent: true,
		},
		{
			name:  "local offer is not negotiated",
			media: NegotiatedMedia{AudioFormat: AudioFormat{Codec: CodecAMRWB, PayloadType: 104, ClockRate: 16000}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events := make(chan MediaEvent, 1)
			call := &Call{
				id: "call-id",
				endpoint: &Endpoint{cfg: Config{OnMedia: func(event MediaEvent) {
					events <- event
				}}},
				media: tt.media,
			}
			if err := call.openMedia(t.Context()); err != nil {
				t.Fatalf("openMedia() error = %v", err)
			}
			select {
			case event := <-events:
				if !tt.wantEvent {
					t.Fatalf("unexpected MediaEvent = %+v", event)
				}
				if event.Call != call || event.CallID != "call-id" || event.Media.Codec != tt.media.Codec || !event.Media.Negotiated {
					t.Fatalf("MediaEvent = %+v", event)
				}
			default:
				if tt.wantEvent {
					t.Fatal("MediaEvent was not emitted")
				}
			}
		})
	}
}

func TestOpenMediaRequiresTransport(t *testing.T) {
	tests := []struct {
		name   string
		closed bool
	}{
		{name: "active call"},
		{name: "closed call", closed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{
				endpoint: &Endpoint{cfg: Config{
					OpenMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
						return nil, nil
					},
				}},
				media:  NegotiatedMedia{RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000},
				closed: tt.closed,
			}

			err := call.openMedia(t.Context())
			if err == nil || !strings.Contains(err.Error(), "media transport is nil") {
				t.Fatalf("openMedia() error = %v, want nil transport error", err)
			}
		})
	}
}

func TestMediaTransportDoesNotConfirmLocalQoS(t *testing.T) {
	tests := []struct {
		name    string
		prepare bool
	}{
		{name: "prepared transport", prepare: true},
		{name: "opened transport"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := &voiceMediaTransport{}
			cfg := Config{}
			if tt.prepare {
				cfg.PrepareMedia = func(context.Context, MediaConfig) (MediaTransport, error) {
					return transport, nil
				}
			} else {
				cfg.OpenMedia = func(context.Context, MediaConfig) (MediaTransport, error) {
					return transport, nil
				}
			}
			call := &Call{
				endpoint: &Endpoint{cfg: cfg},
				media:    NegotiatedMedia{RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000},
			}
			var err error
			if tt.prepare {
				err = call.prepareMedia(t.Context())
			} else {
				err = call.openMedia(t.Context())
			}
			if err != nil {
				t.Fatalf("opening media transport: %v", err)
			}
			if got := normalizedQoSStatus(call.localQoSStatus); got != qosStatusNone {
				t.Fatalf("local QoS status = %q, want %q before resource confirmation", got, qosStatusNone)
			}
			if err := call.closeMedia(); err != nil {
				t.Fatalf("closing media transport: %v", err)
			}
			if call.localQoSStatus != qosStatusNone {
				t.Fatalf("local QoS status after close = %q, want %q", call.localQoSStatus, qosStatusNone)
			}
		})
	}
}

func TestConfirmMediaResources(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*Call)
		wantError string
		wantQoS   qosStatus
	}{
		{
			name: "explicit confirmation",
			configure: func(call *Call) {
				call.endpoint.cfg.WaitMediaReady = func(ctx context.Context, cfg MediaConfig) error {
					if cfg.RemotePort != 50000 || !cfg.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) {
						t.Fatalf("media readiness remote = %v:%d, want 192.0.2.10:50000", cfg.RemoteIP, cfg.RemotePort)
					}
					return nil
				}
			},
			wantQoS: qosStatusSendRecv,
		},
		{
			name:      "missing confirmation callback",
			configure: func(*Call) {},
			wantError: "readiness callback is not configured",
			wantQoS:   qosStatusNone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{
				endpoint: &Endpoint{},
				media: NegotiatedMedia{
					RemoteIP:   net.IPv4(192, 0, 2, 10),
					RemotePort: 50000,
				},
			}
			tt.configure(call)
			err := call.confirmMediaResources(t.Context(), call.media)
			if tt.wantError == "" && err != nil {
				t.Fatalf("confirmMediaResources() error = %v", err)
			}
			if tt.wantError != "" && (err == nil || !strings.Contains(err.Error(), tt.wantError)) {
				t.Fatalf("confirmMediaResources() error = %v, want containing %q", err, tt.wantError)
			}
			if got := normalizedQoSStatus(call.localQoSStatus); got != tt.wantQoS {
				t.Fatalf("local QoS status = %q, want %q", got, tt.wantQoS)
			}
		})
	}
}

func TestConfirmMediaResourcesRejectsStaleCompletion(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	transport := &voiceFixedMediaTransport{}
	call := &Call{
		endpoint: &Endpoint{cfg: Config{
			WaitMediaReady: func(ctx context.Context, cfg MediaConfig) error {
				close(started)
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			},
		}},
		mediaFlow:       &mediaFlow{transport: transport},
		mediaGeneration: 1,
		media:           NegotiatedMedia{RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000},
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- call.confirmMediaResources(t.Context(), call.media)
	}()
	<-started
	if err := call.closeMedia(); err != nil {
		t.Fatalf("closeMedia() error = %v", err)
	}
	close(release)
	if err := <-errCh; err == nil || !strings.Contains(err.Error(), "media transport changed") {
		t.Fatalf("confirmMediaResources() error = %v, want stale transport error", err)
	}
	if call.localQoSStatus != qosStatusNone {
		t.Fatalf("local QoS status = %q, want %q", call.localQoSStatus, qosStatusNone)
	}
}

func TestRejectedRemoteOfferKeepsFixedTransport(t *testing.T) {
	old := &voiceFixedMediaTransport{}
	unavailable := errors.New("replacement unavailable")
	call := &Call{
		endpoint: &Endpoint{cfg: Config{
			OpenMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
				return nil, unavailable
			},
		}},
		media: NegotiatedMedia{RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000},
	}
	call.mediaFlow = &mediaFlow{transport: old, key: newMediaResourceKey(call.localPort, call.media)}
	next := call.media
	next.RemotePort += 2
	if err := call.applyRemoteMedia(t.Context(), nil, next); !errors.Is(err, unavailable) {
		t.Fatalf("applyRemoteMedia() error = %v, want replacement failure", err)
	}
	if old.closed || !call.mediaFlow.owns(old) || call.Media().RemotePort != 50000 {
		t.Fatal("rejection discarded the active media flow")
	}
}

func TestPrepareMediaKeepsNewlyOpenedTransport(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reuse bool
	}{
		{name: "discard unused reservation"},
		{name: "reservation is already active", reuse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := &voiceFixedMediaTransport{}
			reserved := &voiceFixedMediaTransport{}
			if tc.reuse {
				reserved = active
			}
			call := &Call{endpoint: &Endpoint{}, media: NegotiatedMedia{RemotePort: 50000}}
			call.endpoint.cfg.OpenMedia = func(context.Context, MediaConfig) (MediaTransport, error) {
				return active, nil
			}
			call.endpoint.cfg.PrepareMedia = func(ctx context.Context, _ MediaConfig) (MediaTransport, error) {
				if err := call.openMedia(ctx); err != nil {
					return nil, err
				}
				return reserved, nil
			}
			if err := call.prepareMedia(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !call.mediaFlow.owns(active) || active.closed || call.mediaFlow.key != newMediaResourceKey(call.localPort, call.media) {
				t.Fatal("late preparation displaced the active media configuration")
			}
			if !tc.reuse && !reserved.closed {
				t.Fatal("unused reservation stayed open")
			}
		})
	}
}

func TestConfigureMediaOverlappingPeerChanges(t *testing.T) {
	socket := &voiceMediaTransport{}
	call := &Call{endpoint: &Endpoint{}, mediaFlow: &mediaFlow{transport: socket}}
	first := NegotiatedMedia{RemotePort: 50000}
	second := NegotiatedMedia{RemotePort: 50002}
	var overlapErr error
	socket.onConfigure = func(cfg MediaConfig) {
		if cfg.RemotePort == first.RemotePort {
			overlapErr = call.configureMedia(t.Context(), nil, second)
		}
	}
	if err := call.configureMedia(t.Context(), nil, first); err != nil {
		t.Fatal(err)
	}
	if overlapErr == nil || socket.RemoteAddr().(*net.UDPAddr).Port != first.RemotePort || call.mediaFlow.key.remotePort != first.RemotePort {
		t.Fatalf("overlap error = %v, transport peer = %v, active port = %d", overlapErr, socket.RemoteAddr(), call.mediaFlow.key.remotePort)
	}
	if err := call.configureMedia(t.Context(), nil, second); err != nil {
		t.Fatal(err)
	}
	if socket.RemoteAddr().(*net.UDPAddr).Port != second.RemotePort || call.mediaFlow.key.remotePort != second.RemotePort {
		t.Fatalf("retry transport peer = %v, active port = %d", socket.RemoteAddr(), call.mediaFlow.key.remotePort)
	}
}

func TestOpenMediaReplacementClearsLocalQoS(t *testing.T) {
	old := &voiceFixedMediaTransport{}
	call := &Call{
		endpoint: &Endpoint{cfg: Config{
			OpenMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
				return nil, errors.New("replacement unavailable")
			},
		}},
		mediaFlow:       &mediaFlow{transport: old},
		mediaGeneration: 1,
		localQoSStatus:  qosStatusSendRecv,
		media:           NegotiatedMedia{RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000},
	}
	if err := call.openMedia(t.Context()); err == nil || !strings.Contains(err.Error(), "replacement unavailable") {
		t.Fatalf("openMedia() error = %v, want replacement error", err)
	}
	if call.mediaFlow != nil {
		t.Fatal("media flow still installed after failed replacement")
	}
	if call.localQoSStatus != qosStatusNone {
		t.Fatalf("local QoS status = %q, want %q", call.localQoSStatus, qosStatusNone)
	}
	if !old.closed {
		t.Fatal("replaced media transport was not closed")
	}
}

func TestConfigureRemoteBindsQoSToMediaResource(t *testing.T) {
	tests := []struct {
		name          string
		remotePort    int
		wantWaitCalls int
	}{
		{name: "same media keeps confirmation", remotePort: 50000},
		{name: "changed media requires confirmation", remotePort: 50002, wantWaitCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			media := NegotiatedMedia{Profile: "RTP/AVP", RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: tt.remotePort}
			original := NegotiatedMedia{Profile: "RTP/AVP", RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000}
			originalKey := newMediaResourceKey(40000, original)
			waitCalls := 0
			call := &Call{
				endpoint: &Endpoint{cfg: Config{WaitMediaReady: func(context.Context, MediaConfig) error {
					waitCalls++
					return nil
				}}},
				localPort:        40000,
				media:            media,
				mediaFlow:        &mediaFlow{transport: &voiceMediaTransport{}, key: originalKey},
				mediaGeneration:  1,
				qosMediaResource: originalKey,
				localQoSStatus:   qosStatusSendRecv,
			}
			if err := call.openMedia(t.Context()); err != nil {
				t.Fatalf("openMedia() error = %v", err)
			}
			if err := call.confirmMediaResources(t.Context(), media); err != nil {
				t.Fatalf("confirmMediaResources() error = %v", err)
			}
			if waitCalls != tt.wantWaitCalls {
				t.Fatalf("WaitMediaReady() calls = %d, want %d", waitCalls, tt.wantWaitCalls)
			}
			if got := normalizedQoSStatus(call.localQoSStatus); got != qosStatusSendRecv {
				t.Fatalf("local QoS status = %q, want %q", got, qosStatusSendRecv)
			}
		})
	}
}

func TestConfirmedQoSStatusMatchesMediaResource(t *testing.T) {
	tests := []struct {
		name       string
		media      NegotiatedMedia
		wantStatus qosStatus
	}{
		{
			name:       "same media",
			media:      NegotiatedMedia{Profile: "RTP/AVP", RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000},
			wantStatus: qosStatusSendRecv,
		},
		{
			name:       "changed remote port",
			media:      NegotiatedMedia{Profile: "RTP/AVP", RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50002},
			wantStatus: qosStatusNone,
		},
	}
	original := NegotiatedMedia{Profile: "RTP/AVP", RemoteIP: net.IPv4(192, 0, 2, 10), RemotePort: 50000}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{
				localPort:        40000,
				qosMediaResource: newMediaResourceKey(40000, original),
				localQoSStatus:   qosStatusSendRecv,
			}
			if got := call.confirmedQoSStatus(tt.media); got != tt.wantStatus {
				t.Fatalf("confirmedQoSStatus() = %q, want %q", got, tt.wantStatus)
			}
		})
	}
}

func TestDialEndsAfterMediaLoss(t *testing.T) {
	tests := []struct {
		name      string
		byeStatus int
		byeReason string
		wantError bool
		bearer    bool
	}{
		{name: "dedicated bearer lost", byeStatus: 200, byeReason: "OK", bearer: true},
		{name: "rtcp bye releases dialog", byeStatus: 200, byeReason: "OK"},
		{name: "rtcp bye accepts missing dialog response", byeStatus: 481, byeReason: "Call/Transaction Does Not Exist"},
		{name: "rtcp bye accepts request timeout response", byeStatus: 408, byeReason: "Request Timeout"},
		{name: "rtcp bye reports non-terminating response", byeStatus: 500, byeReason: "Server Internal Error", wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			events := make(chan CallEvent, 16)
			errCh := make(chan error, 1)
			media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			lost := make(chan struct{})
			var wait func(context.Context, MediaConfig) (<-chan struct{}, error)
			if tt.bearer {
				wait = func(context.Context, MediaConfig) (<-chan struct{}, error) { return lost, nil }
			}
			svc, err := New(Config{Logger: testLogger(),
				WaitMediaBearer:       wait,
				RTPInactivityTimeout:  Duration(time.Second),
				RTCPInactivityTimeout: Duration(time.Second),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
				OnError:     func(err error) { errCh <- err },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			mediaClosedBeforeBYE := make(chan bool, 1)
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					mediaClosedBeforeBYE <- media.isClosed()
					transport.queue(callStatus(msg, tt.byeStatus, tt.byeReason))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			cause := "rtcp bye"
			if tt.bearer {
				cause = "media bearer lost"
				close(lost)
			} else {
				media.notify(MediaPacket{RTCP: true, RTCPBye: true})
			}
			if !waitForCallEvent(events, CallStateEnded, cause, time.Second) {
				t.Fatalf("call state = %s, want %s after media loss", call.State(), CallStateEnded)
			}
			select {
			case closed := <-mediaClosedBeforeBYE:
				if !closed {
					t.Fatal("media transport was open while sending BYE")
				}
			default:
				t.Fatal("BYE was not sent after media loss")
			}
			byes := transport.messagesByMethod("BYE")
			if len(byes) != 1 {
				t.Fatalf("BYE count = %d, want 1", len(byes))
			}
			if got := byes[0].Header("Reason"); got != reasonMediaBearerReleased {
				t.Fatalf("BYE Reason = %q, want %q", got, reasonMediaBearerReleased)
			}
			if tt.wantError {
				select {
				case err := <-errCh:
					if !strings.Contains(err.Error(), tt.byeReason) {
						t.Fatalf("OnError() = %v, want %q", err, tt.byeReason)
					}
				case <-time.After(time.Second):
					t.Fatal("OnError() was not called")
				}
			} else {
				select {
				case err := <-errCh:
					t.Fatalf("OnError() = %v, want none", err)
				default:
				}
			}
		})
	}
}

func TestDialSendsRTCPReports(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "confirmed call sends compound rtcp receiver report"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			rtcpCh := make(chan []byte, 2)
			media := &voiceMediaTransport{
				local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				rtcpCh: rtcpCh,
			}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:  Duration(time.Second),
				RTCPInactivityTimeout: Duration(time.Second),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.OnPacket == nil {
						t.Fatal("OpenMedia OnPacket is nil")
					}
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			svc.rtcpInterval = func(NegotiatedMedia) time.Duration { return 20 * time.Millisecond }

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			var packet []byte
			select {
			case packet = <-rtcpCh:
			case <-time.After(time.Second):
				t.Fatal("RTCP report was not sent")
			}
			if len(packet) < 12 {
				t.Fatalf("RTCP packet len = %d, want compound report", len(packet))
			}
			if got := packet[1]; got != rtcpRRPacketType {
				t.Fatalf("RTCP first packet type = %d, want %d", got, rtcpRRPacketType)
			}
			if got := packet[9]; got != rtcpSDESPacketType {
				t.Fatalf("RTCP second packet type = %d, want %d", got, rtcpSDESPacketType)
			}
			if err := call.Hangup(t.Context()); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}
		})
	}
}

func TestDialDoesNotSendRTCPWhenAnswerDisablesRTCP(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "answer b=RS:0 and b=RR:0 disables rtcp sender"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			rtcpCh := make(chan []byte, 2)
			media := &voiceMediaTransport{
				local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				rtcpCh: rtcpCh,
			}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:  Duration(time.Second),
				RTCPInactivityTimeout: Duration(40 * time.Millisecond),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					resp := callOK(msg)
					resp.Body = bytes.Replace(resp.Body, []byte("m=audio 50000 RTP/AVP 104 110\r\n"), []byte("m=audio 50000 RTP/AVP 104 110\r\nb=RS:0\r\nb=RR:0\r\n"), 1)
					transport.queue(resp)
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if media := call.Media(); !media.RTCPDisabled {
				t.Fatalf("Call.Media().RTCPDisabled = false, want true")
			}

			select {
			case packet := <-rtcpCh:
				t.Fatalf("RTCP packet was sent despite disabled RTCP: %x", packet)
			case <-time.After(80 * time.Millisecond):
			}
			if err := call.Hangup(t.Context()); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}
		})
	}
}

func TestReplacedMediaWatchCannotCloseCurrentTransport(t *testing.T) {
	previous := &mediaWatch{stop: make(chan struct{})}
	current := &mediaWatch{stop: make(chan struct{})}
	transport := &voiceFixedMediaTransport{}
	call := &Call{state: CallStateEarlyMedia, endpoint: &Endpoint{logger: testLogger()}, mediaWatch: previous, mediaFlow: &mediaFlow{transport: transport}}
	call.stopMediaWatchLocked()
	call.mediaWatch = current

	call.endAfterMediaEvent(nil, previous, mediaReleaseRTCPBye)
	if transport.closed || !call.mediaFlow.owns(transport) || call.mediaWatch != current {
		t.Fatal("RTCP BYE from the retired watcher released current media")
	}
}

func TestMediaPacketsFollowConfiguredTransport(t *testing.T) {
	for _, tc := range []struct {
		name        string
		reconfigure bool
	}{
		{name: "replace value transport at same address"},
		{name: "change peer on same socket", reconfigure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var digits string
			var callback func(MediaPacket)
			socket := &voiceMediaTransport{}
			call := &Call{endpoint: &Endpoint{cfg: Config{
				OnDTMF: func(event DTMFEvent) { digits += event.Digit },
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					callback = cfg.OnPacket
					if tc.reconfigure {
						return socket, socket.ConfigureRemote(ctx, cfg)
					}
					return struct {
						*voiceFixedMediaTransport
						onPacket func(MediaPacket)
					}{&voiceFixedMediaTransport{}, cfg.OnPacket}, nil
				},
			}}, media: NegotiatedMedia{RemotePort: 50000, DTMF: &AudioFormat{PayloadType: 101}}}
			if err := call.configureMedia(t.Context(), nil, call.media); err != nil {
				t.Fatal(err)
			}
			previous := callback
			if tc.reconfigure {
				call.media.RemotePort += 2
			}
			if err := call.configureMedia(t.Context(), nil, call.media); err != nil {
				t.Fatal(err)
			}
			if tc.reconfigure {
				callback = socket.onPacket
			}
			watch := &mediaWatch{stop: make(chan struct{}), activity: make(chan MediaPacket, 4)}
			call.mediaWatch = watch
			digit := MediaPacket{RTPSSRC: 1, RTPPayloadType: 101, RTPPayloadBytes: 4, RTPPayload: []byte{5, 0, 0, 160}}
			previous(MediaPacket{RTCP: true, RTCPBye: true})
			previous(digit)
			if len(watch.activity) != 0 || call.rtcpRecv.received != 0 || digits != "" {
				t.Fatalf("old callback reached active media: activity %d, received %d, digits %q", len(watch.activity), call.rtcpRecv.received, digits)
			}
			callback(digit)
			if len(watch.activity) != 1 || call.rtcpRecv.received != 1 || digits != "5" {
				t.Fatalf("current callback: activity %d, received %d, digits %q", len(watch.activity), call.rtcpRecv.received, digits)
			}
			if err := call.closeMedia(); err != nil {
				t.Fatal(err)
			}
			callback(digit)
			if call.rtcpRecv.received != 1 {
				t.Fatalf("closed transport recorded %d packets", call.rtcpRecv.received)
			}
		})
	}
}

func TestEarlyMediaHoldInactivityWatchDoesNotEndCall(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "early media hold ignores rtp and rtcp timeout release"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rtpTimeout := 40 * time.Millisecond
			rtcpTimeout := 160 * time.Millisecond
			cfg, err := (Config{
				Logger:                testLogger(),
				RTPInactivityTimeout:  Duration(rtpTimeout),
				RTCPInactivityTimeout: Duration(rtcpTimeout),
				AudioInactivityCallEndReasons: []AudioInactivityCallEndReason{
					AudioInactivityRTPOnConnected,
					AudioInactivityRTCPOnHold,
				},
			}).Normalized()
			if err != nil {
				t.Fatalf("Normalized() error = %v", err)
			}
			events := make(chan CallEvent, 2)
			cfg.OnCallEvent = func(event CallEvent) { events <- event }
			svc := &Endpoint{
				cfg:       cfg,
				logger:    testLogger(),
				calls:     make(map[string]*Call),
				incomings: make(map[string]*Call),
			}
			call := &Call{
				endpoint: svc,
				id:       "hold-watch-call",
				state:    CallStateEarlyMedia,
				hold:     CallHoldLocal,
				mediaFlow: &mediaFlow{transport: &voiceMediaTransport{
					local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				}},
			}
			svc.calls[call.id] = call
			call.startMediaInactivityWatch()
			defer func() {
				call.finish(CallStateEnded, "test cleanup")
			}()

			if waitForCallEvent(events, CallStateEnded, "rtp inactivity timeout", 2*rtpTimeout) {
				t.Fatal("call ended on RTP inactivity while held")
			}
			if waitForCallEvent(events, CallStateEnded, "rtcp inactivity timeout", 2*rtcpTimeout) {
				t.Fatal("early media call ended on RTCP inactivity while held")
			}
			if got := call.State(); got != CallStateEarlyMedia {
				t.Fatalf("call.State() = %q, want %q", got, CallStateEarlyMedia)
			}
		})
	}
}

func TestHeldCallInactivityWatchUsesRTCPOnHoldPolicy(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "active hold keeps rtcp timeout release policy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			rtpTimeout := 40 * time.Millisecond
			rtcpTimeout := 160 * time.Millisecond
			events := make(chan CallEvent, 16)
			media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:  Duration(rtpTimeout),
				RTCPInactivityTimeout: Duration(rtcpTimeout),
				AudioInactivityCallEndReasons: []AudioInactivityCallEndReason{
					AudioInactivityRTPOnConnected,
					AudioInactivityRTCPOnHold,
				},
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			call.mu.Lock()
			call.hold = CallHoldLocal
			call.mu.Unlock()
			call.restartMediaInactivityWatch()

			if waitForCallEvent(events, CallStateEnded, "rtp inactivity timeout", 2*rtpTimeout) {
				t.Fatal("held call ended on RTP inactivity")
			}
			if !waitForCallEvent(events, CallStateEnded, "rtcp inactivity timeout", 2*rtcpTimeout) {
				t.Fatalf("call state = %s, want RTCP-on-hold timeout", call.State())
			}
			byes := transport.messagesByMethod("BYE")
			if len(byes) != 1 {
				t.Fatalf("BYE count = %d, want 1", len(byes))
			}
			if got := byes[0].Header("Reason"); got != reasonMediaTimeout {
				t.Fatalf("BYE Reason = %q, want %q", got, reasonMediaTimeout)
			}
		})
	}
}

func TestDialDoesNotWriteRTCPReportsToRTPTransport(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "transport without rtcp writer does not receive rtcp on rtp path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			rtpWrites := make(chan []byte, 2)
			media := &voiceRTPOnlyMediaTransport{
				local:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				writeCh: rtpWrites,
			}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:  Duration(time.Second),
				RTCPInactivityTimeout: Duration(time.Second),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if err := call.WriteRTCP(t.Context(), []byte("rtcp")); err == nil {
				t.Fatal("WriteRTCP() error = nil, want unsupported transport error")
			}

			select {
			case packet := <-rtpWrites:
				t.Fatalf("RTP WritePacket received RTCP fallback packet: %x", packet)
			case <-time.After(80 * time.Millisecond):
			}
			if err := call.Hangup(t.Context()); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}
		})
	}
}

func TestDialEndsAfterRTCPInactivityWhenPolicyIncludesRTCP(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "connected rtcp timeout ends call"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			rtcpTimeout := 40 * time.Millisecond
			events := make(chan CallEvent, 16)
			media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:  Duration(time.Second),
				RTCPInactivityTimeout: Duration(rtcpTimeout),
				AudioInactivityCallEndReasons: []AudioInactivityCallEndReason{
					AudioInactivityRTCPOnConnected,
				},
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.OnPacket == nil {
						t.Fatal("OpenMedia OnPacket is nil")
					}
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			if !waitForCallEvent(events, CallStateEnded, "rtcp inactivity timeout", 3*rtcpTimeout) {
				t.Fatalf("call state = %s, want ended after RTCP inactivity", call.State())
			}
			byes := transport.messagesByMethod("BYE")
			if len(byes) != 1 {
				t.Fatalf("BYE count = %d, want 1", len(byes))
			}
			if got := byes[0].Header("Reason"); got != reasonMediaTimeout {
				t.Fatalf("BYE Reason = %q, want %q", got, reasonMediaTimeout)
			}
		})
	}
}

func TestDialUsesEmergencyAudioInactivityPolicy(t *testing.T) {
	tests := []struct {
		name       string
		reasons    []AudioInactivityCallEndReason
		wantEnded  bool
		wantReason string
	}{
		{
			name:       "emergency rtcp reason ends emergency call",
			reasons:    []AudioInactivityCallEndReason{AudioInactivityE911RTCP},
			wantEnded:  true,
			wantReason: "rtcp inactivity timeout",
		},
		{
			name:    "normal connected rtcp reason does not end emergency call",
			reasons: []AudioInactivityCallEndReason{AudioInactivityRTCPOnConnected},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			rtcpTimeout := 40 * time.Millisecond
			events := make(chan CallEvent, 16)
			media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:          Duration(time.Second),
				RTCPInactivityTimeout:         Duration(rtcpTimeout),
				AudioInactivityCallEndReasons: tt.reasons,
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.OnPacket == nil {
						t.Fatal("OpenMedia OnPacket is nil")
					}
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "911", Emergency: true})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			ended := waitForCallEvent(events, CallStateEnded, tt.wantReason, 3*rtcpTimeout)
			if ended != tt.wantEnded {
				t.Fatalf("ended after RTCP inactivity = %t, want %t", ended, tt.wantEnded)
			}
			if tt.wantEnded {
				return
			}
			if got := transport.countMethod("BYE"); got != 0 {
				t.Fatalf("BYE count before hangup = %d, want 0", got)
			}
			if err := call.Hangup(t.Context()); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}
		})
	}
}
func TestDialSendsPRACKForReliableProvisionalResponse(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "183 with 100rel is acknowledged"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(secureRegistrationConfig(transport, registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				UserAgent:       "test-agent",
			}), sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration New() error = %v", err)
			}

			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "REGISTER" {
					return
				}
				if transport.countMethod("REGISTER") == 1 {
					resp := callStatus(msg, 401, "Unauthorized")
					resp.Headers.Add("WWW-Authenticate", `Digest realm="ims.mnc001.mcc001.3gppnetwork.org",nonce="AQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgI=",algorithm=AKAv1-MD5,qop="auth"`)
					resp.Headers.Add("Security-Server", `ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;mod=trans;port-c=4062;port-s=4060;prot=esp;spi-c=0000001111;spi-s=0000002222`)
					transport.queue(resp)
					return
				}
				resp := callStatus(msg, 200, "OK")
				resp.Headers.Add("Service-Route", "<sip:pcscf.example.com;lr>")
				transport.queue(resp)
			}
			if err := reg.Register(t.Context()); err != nil {
				t.Fatalf("Register() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger(), SessionTimer: true,
				OpenMedia: func(context.Context, MediaConfig) (MediaTransport, error) {
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 40000}}, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			prackCount := 0
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					transport.queue(reliableCallProgress(msg))
				case "PRACK":
					prackCount++
					transport.queue(callStatus(msg, 200, "OK"))
					if prackCount == 1 {
						progress := sip.NewResponse(180, "Ringing")
						progress.Headers = sip.ResponseHeaders(invite, 180)
						progress.Headers = sip.UpsertHeader(progress.Headers, "To", sip.WithTag(invite.Header("To"), "", "early-tag"))
						progress.Headers.Add("Require", "100rel")
						progress.Headers.Add("RSeq", "8")
						transport.queue(progress)
						return
					}
					if prackCount == 2 {
						transport.queue(callOKWithoutSDP(invite, "early-tag"))
					}
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if call.State() != CallStateConfirmed {
				t.Fatalf("call.State() = %q, want %q", call.State(), CallStateConfirmed)
			}
			pracks := transport.messagesByMethod("PRACK")
			if len(pracks) != 2 {
				t.Fatalf("PRACK count = %d, want 2", len(pracks))
			}
			prack := pracks[0]
			if got := prack.Header("RAck"); got != "7 1 INVITE" {
				t.Fatalf("PRACK RAck = %q, want %q", got, "7 1 INVITE")
			}
			if got := sip.RequestURI(prack); got != "sip:early@192.0.2.10:5060" {
				t.Fatalf("PRACK Request-URI = %q, want early Contact URI", got)
			}
			if got := sip.HeaderTag(prack.Header("To")); got != "early-tag" {
				t.Fatalf("PRACK To tag = %q, want early-tag", got)
			}
			if got := prack.Header("Require"); got != "sec-agree" {
				t.Fatalf("PRACK Require = %q, want sec-agree", got)
			}
			if got := prack.Header("Supported"); !sip.TokenListContains(got, sessionTimerOption) {
				t.Fatalf("PRACK Supported = %q, want timer", got)
			}
			nextPRACK := pracks[1]
			if got := nextPRACK.Header("RAck"); got != "8 1 INVITE" {
				t.Fatalf("second PRACK RAck = %q, want %q", got, "8 1 INVITE")
			}
			if got := sip.RequestURI(nextPRACK); got != "sip:early@192.0.2.10:5060" {
				t.Fatalf("second PRACK Request-URI = %q, want early dialog target", got)
			}
			if got := nextPRACK.Header("Route"); got != "<sip:pcscf.example.com;lr>" {
				t.Fatalf("second PRACK Route = %q, want early dialog route set", got)
			}
			media := call.Media()
			if !media.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) || media.RemotePort != 50000 {
				t.Fatalf("call media = %+v, want early SDP answer media", media)
			}
		})
	}
}

func TestUnknownPRACKDialogGets481(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "unknown early dialog"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer func() {
				closeEndpointAndStackAfterTest(t, svc, sess)
			}()

			prack := sip.NewRequest("PRACK", "sip:001010123456789@192.0.2.20:5062")
			prack.Headers.Add("Via", "SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKunknownprack")
			prack.Headers.Add("From", `<sip:caller@example.com>;tag=remote-tag`)
			prack.Headers.Add("To", `<sip:001010123456789@example.com>;tag=missing-local-tag`)
			prack.Headers.Add("Call-ID", "missing-call")
			prack.Headers.Add("CSeq", "2 PRACK")
			prack.Headers.Add("RAck", "1 1 INVITE")

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: prack, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			responses := transport.messagesByStatus(sipStatusCallTransactionDoesNotExist, "PRACK")
			if len(responses) != 1 {
				t.Fatalf("481 PRACK count = %d, want 1", len(responses))
			}
		})
	}
}

func TestDialDoesNotOpenUnauthorizedEarlyMedia(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "provisional SDP without P-Early-Media is stored but not rendered"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			opened := make(chan MediaConfig, 2)
			svc, err := New(Config{Logger: testLogger(),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					opened <- cfg
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: cfg.LocalPort}}, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			prackSeen := make(chan struct{}, 1)
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					transport.queue(reliableCallProgress(msg))
				case "PRACK":
					prackSeen <- struct{}{}
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}

			errCh := make(chan error, 1)
			go func() {
				_, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
				errCh <- err
			}()
			select {
			case <-prackSeen:
			case <-time.After(time.Second):
				t.Fatal("PRACK was not sent")
			}
			select {
			case cfg := <-opened:
				t.Fatalf("OpenMedia before authorized early media/final response = %+v", cfg)
			case <-time.After(80 * time.Millisecond):
			}

			transport.queue(callOKWithoutSDP(invite, "early-tag"))
			select {
			case err := <-errCh:
				if err != nil {
					t.Fatalf("Dial() error = %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Dial() did not complete after final response")
			}
			select {
			case cfg := <-opened:
				if cfg.RemotePort != 50000 || !cfg.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) {
					t.Fatalf("OpenMedia remote = %v:%d, want 192.0.2.10:50000", cfg.RemoteIP, cfg.RemotePort)
				}
			case <-time.After(time.Second):
				t.Fatal("OpenMedia was not called after final response")
			}
		})
	}
}

func TestDialOpensAuthorizedEarlyMediaBeforeConfirmed(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "183 with P-Early-Media sendrecv opens early media"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 16)
			opened := make(chan MediaConfig, 2)
			svc, err := New(Config{Logger: testLogger(),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.OnPacket == nil {
						t.Fatal("OpenMedia OnPacket is nil")
					}
					opened <- cfg
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: cfg.LocalPort}}, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			prackSeen := make(chan struct{}, 1)
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					progress := reliableCallProgress(msg)
					progress.Headers.Add("P-Early-Media", "sendrecv")
					transport.queue(progress)
				case "PRACK":
					prackSeen <- struct{}{}
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}

			type dialResult struct {
				call *Call
				err  error
			}
			dialDone := make(chan dialResult, 1)
			go func() {
				call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
				dialDone <- dialResult{call: call, err: err}
			}()
			select {
			case <-prackSeen:
			case <-time.After(time.Second):
				t.Fatal("PRACK was not sent before opening authorized early media")
			}
			select {
			case cfg := <-opened:
				if cfg.RemotePort != 50000 || !cfg.RemoteIP.Equal(net.IPv4(192, 0, 2, 10)) {
					t.Fatalf("OpenMedia remote = %v:%d, want 192.0.2.10:50000", cfg.RemoteIP, cfg.RemotePort)
				}
			case <-time.After(time.Second):
				t.Fatal("OpenMedia was not called after PRACK")
			}
			transport.queue(callOKWithoutSDP(invite, "early-tag"))
			result := <-dialDone
			if result.err != nil {
				t.Fatalf("Dial() error = %v", result.err)
			}
			call := result.call
			if call == nil {
				t.Fatal("Dial() call = nil")
			}
			if !waitForCallEvent(events, CallStateEarlyMedia, "", time.Second) {
				t.Fatalf("call state = %s, want early media event", call.State())
			}
			if !waitForCallEvent(events, CallStateConfirmed, "", time.Second) {
				t.Fatalf("call state = %s, want confirmed event", call.State())
			}
			if got := call.State(); got != CallStateConfirmed {
				t.Fatalf("call.State() = %q, want %q", got, CallStateConfirmed)
			}
		})
	}
}

func TestDialSendsACKBeforeOpeningFinalMedia(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "final 2xx is acknowledged before local media open"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			ackSeen := make(chan struct{}, 1)
			svc, err := New(Config{Logger: testLogger(),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					select {
					case <-ackSeen:
					default:
						t.Fatal("OpenMedia was called before final INVITE ACK")
					}
					return &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}}, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "ACK":
					select {
					case ackSeen <- struct{}{}:
					default:
					}
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			if got := call.State(); got != CallStateConfirmed {
				t.Fatalf("call.State() = %q, want %q", got, CallStateConfirmed)
			}
			if got := transport.countMethod("ACK"); got != 1 {
				t.Fatalf("ACK count = %d, want 1", got)
			}
		})
	}
}

func TestDialRoutesInDialogRequestImmediatelyAfterACK(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "remote bye after ack matches refreshed dialog"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			svc, err := New(Config{Logger: testLogger()}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			matchedRemoteBYE := make(chan struct{}, 1)
			var ok200 sip.Message
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					ok200 = callOK(msg)
					transport.queue(ok200)
				case "ACK":
					if _, ok := sess.LookupDialogKey(byeForConfirmedDialog(ok200)); !ok {
						t.Error("remote BYE after ACK did not match refreshed dialog")
						return
					}
					matchedRemoteBYE <- struct{}{}
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			select {
			case <-matchedRemoteBYE:
			default:
				t.Fatal("remote BYE after ACK did not match dialog")
			}
			if got := call.State(); got != CallStateConfirmed {
				t.Fatalf("call.State() = %q, want %q", got, CallStateConfirmed)
			}
		})
	}
}

func TestDialKeepsEarlyMediaCallAfterRTCPBye(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "early media rtcp bye does not prevent final 2xx ack"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			events := make(chan CallEvent, 16)
			opened := make(chan *voiceMediaTransport, 2)
			svc, err := New(Config{Logger: testLogger(),
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}, onPacket: cfg.OnPacket}
					opened <- media
					return media, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			var invite sip.Message
			ackSeen := make(chan struct{}, 1)
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					invite = msg
					progress := reliableCallProgress(msg)
					progress.Headers.Add("P-Early-Media", "sendrecv")
					transport.queue(progress)
				case "PRACK":
					transport.queue(callStatus(msg, 200, "OK"))
				case "ACK":
					select {
					case ackSeen <- struct{}{}:
					default:
					}
				}
			}

			errCh := make(chan error, 1)
			callCh := make(chan *Call, 1)
			go func() {
				call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
				if err != nil {
					errCh <- err
					return
				}
				callCh <- call
			}()

			earlyMedia := nextCallEvent(t, events, CallStateEarlyMedia, "", time.Second).Call
			var firstMedia *voiceMediaTransport
			select {
			case firstMedia = <-opened:
			case <-time.After(time.Second):
				t.Fatal("early media transport was not opened")
			}
			firstMedia.notify(MediaPacket{RTCP: true, RTCPBye: true})
			if !waitForCallTest(firstMedia.isClosed) {
				t.Fatal("early media transport was not closed after RTCP BYE")
			}
			if got := earlyMedia.State(); got != CallStateEarlyMedia {
				t.Fatalf("call.State() after early RTCP BYE = %q, want %q", got, CallStateEarlyMedia)
			}

			transport.queue(callOKWithoutSDP(invite, "early-tag"))
			var call *Call
			select {
			case err := <-errCh:
				t.Fatalf("Dial() error = %v", err)
			case call = <-callCh:
			case <-time.After(time.Second):
				t.Fatal("Dial() did not complete after final response")
			}
			select {
			case <-ackSeen:
			default:
				t.Fatal("final INVITE ACK was not sent")
			}
			if got := call.State(); got != CallStateConfirmed {
				t.Fatalf("call.State() = %q, want %q", got, CallStateConfirmed)
			}
			select {
			case <-opened:
			case <-time.After(time.Second):
				t.Fatal("final media transport was not reopened")
			}
		})
	}
}

func TestDialContinuesAfterRTCPInactivityWhenPolicyOmitsRTCP(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "rtp activity keeps call alive without rtcp"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}

			rtcpTimeout := 40 * time.Millisecond
			rtpTimeout := 180 * time.Millisecond
			events := make(chan CallEvent, 16)
			media := &voiceMediaTransport{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			svc, err := New(Config{Logger: testLogger(),
				RTPInactivityTimeout:          Duration(rtpTimeout),
				RTCPInactivityTimeout:         Duration(rtcpTimeout),
				AudioInactivityCallEndReasons: []AudioInactivityCallEndReason{AudioInactivityRTPOnConnected},
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					if cfg.OnPacket == nil {
						t.Fatal("OpenMedia OnPacket is nil")
					}
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
				OnCallEvent: func(event CallEvent) { events <- event },
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					transport.queue(callOK(msg))
				case "BYE":
					transport.queue(callStatus(msg, 200, "OK"))
				}
			}
			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			time.Sleep(2 * rtcpTimeout)
			media.notify(MediaPacket{})
			if waitForCallEvent(events, CallStateEnded, "rtcp inactivity timeout", rtcpTimeout) {
				t.Fatal("call ended after RTCP inactivity despite RTP activity")
			}
			if got := transport.countMethod("BYE"); got != 0 {
				t.Fatalf("BYE count before hangup = %d, want 0", got)
			}

			time.Sleep(2 * rtcpTimeout)
			if call.State() == CallStateEnded {
				t.Fatalf("call state = %s, want active call before RTP timeout", call.State())
			}
			if got := transport.countMethod("BYE"); got != 0 {
				t.Fatalf("BYE count before hangup = %d, want 0", got)
			}
			if err := call.Hangup(t.Context()); err != nil {
				t.Fatalf("Hangup() error = %v", err)
			}
		})
	}
}
func TestAddInviteSessionTimer(t *testing.T) {
	tests := []struct {
		name                string
		cfg                 Config
		wantSupported       string
		wantSessionExpires  string
		wantMinSE           string
		wantNoSessionHeader bool
	}{
		{
			name:               "disabled",
			cfg:                Config{},
			wantSupported:      sip.DefaultClientSupported,
			wantSessionExpires: "",
		},
		{
			name: "timer support only",
			cfg: Config{
				SessionTimer: true,
			},
			wantSupported:       sip.DefaultClientSupported + ",timer",
			wantNoSessionHeader: true,
		},
		{
			name: "configured interval is capped to IR92 initial invite value",
			cfg: Config{
				SessionTimer:      true,
				SessionExpires:    3600 * time.Second,
				MinSessionExpires: 600 * time.Second,
			},
			wantSupported:      sip.DefaultClientSupported + ",timer",
			wantSessionExpires: "1800",
			wantMinSE:          "600",
		},
		{
			name: "configured uac refresher included in initial invite",
			cfg: Config{
				SessionTimer:     true,
				SessionExpires:   3600 * time.Second,
				SessionRefresher: string(sessionRefresherUAC),
			},
			wantSupported:      sip.DefaultClientSupported + ",timer",
			wantSessionExpires: "1800;refresher=uac",
		},
		{
			name: "configured uas refresher is omitted in initial invite",
			cfg: Config{
				SessionTimer:     true,
				SessionExpires:   3600 * time.Second,
				SessionRefresher: string(sessionRefresherUAS),
			},
			wantSupported:      sip.DefaultClientSupported + ",timer",
			wantSessionExpires: "1800",
		},
		{
			name: "min se above IR92 initial invite value omits session expires",
			cfg: Config{
				SessionTimer:      true,
				SessionExpires:    3600 * time.Second,
				MinSessionExpires: 3600 * time.Second,
			},
			wantSupported:       sip.DefaultClientSupported + ",timer",
			wantMinSE:           "3600",
			wantNoSessionHeader: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := sip.NewRequest("INVITE", "sip:remote@example.com")
			msg.Headers.Add("Supported", sip.DefaultClientSupported)

			addInviteSessionTimer(&msg, tt.cfg)

			if got := msg.Header("Supported"); got != tt.wantSupported {
				t.Fatalf("Supported = %q, want %q", got, tt.wantSupported)
			}
			if got := msg.Header("Min-SE"); got != tt.wantMinSE {
				t.Fatalf("Min-SE = %q, want %q", got, tt.wantMinSE)
			}
			if got := msg.Header("Session-Expires"); got != tt.wantSessionExpires {
				t.Fatalf("Session-Expires = %q, want %q", got, tt.wantSessionExpires)
			}
			if tt.wantNoSessionHeader && msg.Header("Session-Expires") != "" {
				t.Fatalf("Session-Expires = %q, want omitted", msg.Header("Session-Expires"))
			}
		})
	}
}

func TestConfigNormalizesSessionExpiresAgainstMinSE(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want time.Duration
	}{
		{
			name: "session expires raised to configured minimum",
			cfg:  Config{SessionExpires: 300 * time.Second, MinSessionExpires: 600 * time.Second},
			want: 600 * time.Second,
		},
		{
			name: "session expires keeps configured interval above minimum",
			cfg:  Config{SessionExpires: 900 * time.Second, MinSessionExpires: 600 * time.Second},
			want: 900 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.cfg.Normalized()
			if err != nil {
				t.Fatalf("Normalized() error = %v", err)
			}
			if got.SessionExpires != tt.want {
				t.Fatalf("SessionExpires = %s, want %s", got.SessionExpires, tt.want)
			}
		})
	}
}

func TestConfigNormalizesSessionRefresher(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		want    string
		wantErr bool
	}{
		{name: "default", want: string(sessionRefresherNone)},
		{name: "none lower-case normalized", cfg: Config{SessionRefresher: " NONE "}, want: string(sessionRefresherNone)},
		{name: "uac lower-case normalized", cfg: Config{SessionRefresher: " UAC "}, want: string(sessionRefresherUAC)},
		{name: "uas lower-case normalized", cfg: Config{SessionRefresher: " UAS "}, want: string(sessionRefresherUAS)},
		{name: "invalid rejected", cfg: Config{SessionRefresher: "proxy"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.cfg.Normalized()
			if tt.wantErr {
				if err == nil {
					t.Fatal("Normalized() error = nil, want non-nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("Normalized() error = %v", err)
			}
			if got.SessionRefresher != tt.want {
				t.Fatalf("SessionRefresher = %q, want %q", got.SessionRefresher, tt.want)
			}
		})
	}
}

func TestSessionTimerHeaderCodecs(t *testing.T) {
	t.Run("Session-Expires", func(t *testing.T) {
		tests := []struct {
			name     string
			value    string
			want     sessionExpiresHeader
			wantText string
			wantErr  bool
		}{
			{
				name:     "plain interval",
				value:    "1800",
				want:     sessionExpiresHeader{seconds: 1800},
				wantText: "1800",
			},
			{
				name:     "refresher and generic param",
				value:    `600;foo=bar;refresher="uac"`,
				want:     sessionExpiresHeader{seconds: 600, refresher: sessionRefresherUAC, params: []string{"foo=bar"}},
				wantText: "600;foo=bar;refresher=uac",
			},
			{name: "empty", wantErr: true},
			{name: "zero", value: "0", wantErr: true},
			{name: "invalid refresher", value: "1800;refresher=server", wantErr: true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				var got sessionExpiresHeader
				err := got.UnmarshalText([]byte(tt.value))
				if tt.wantErr {
					if err == nil {
						t.Fatal("UnmarshalText() error = nil, want error")
					}
					return
				}
				if err != nil {
					t.Fatalf("UnmarshalText() error = %v", err)
				}
				if got.seconds != tt.want.seconds || got.refresher != tt.want.refresher || !slices.Equal(got.params, tt.want.params) {
					t.Fatalf("UnmarshalText() = %+v, want %+v", got, tt.want)
				}
				text, err := got.MarshalText()
				if err != nil {
					t.Fatalf("MarshalText() error = %v", err)
				}
				if string(text) != tt.wantText {
					t.Fatalf("MarshalText() = %q, want %q", text, tt.wantText)
				}
			})
		}
	})

	t.Run("Min-SE", func(t *testing.T) {
		tests := []struct {
			name     string
			value    string
			want     minSEHeader
			wantText string
			wantErr  bool
		}{
			{
				name:     "absolute minimum",
				value:    "90",
				want:     minSEHeader{seconds: 90},
				wantText: "90",
			},
			{
				name:     "generic param preserved",
				value:    "600;foo=bar",
				want:     minSEHeader{seconds: 600, params: []string{"foo=bar"}},
				wantText: "600;foo=bar",
			},
			{name: "empty", wantErr: true},
			{name: "below absolute minimum", value: "89", wantErr: true},
			{name: "not decimal", value: "soon", wantErr: true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				var got minSEHeader
				err := got.UnmarshalText([]byte(tt.value))
				if tt.wantErr {
					if err == nil {
						t.Fatal("UnmarshalText() error = nil, want error")
					}
					return
				}
				if err != nil {
					t.Fatalf("UnmarshalText() error = %v", err)
				}
				if got.seconds != tt.want.seconds || !slices.Equal(got.params, tt.want.params) {
					t.Fatalf("UnmarshalText() = %+v, want %+v", got, tt.want)
				}
				text, err := got.MarshalText()
				if err != nil {
					t.Fatalf("MarshalText() error = %v", err)
				}
				if string(text) != tt.wantText {
					t.Fatalf("MarshalText() = %q, want %q", text, tt.wantText)
				}
			})
		}
	})
}

func TestAddInviteOKSessionTimerUsesIR92Default(t *testing.T) {
	tests := []struct {
		name        string
		cfg         Config
		min         string
		session     string
		want        string
		wantRequire string
		supported   bool
	}{
		{
			name:        "supported invite without session expires uses IR92 default",
			cfg:         Config{SessionTimer: true, SessionExpires: 600 * time.Second},
			want:        "1800;refresher=uac",
			wantRequire: "timer",
			supported:   true,
		},
		{
			name:        "configured uas refresher ignored when UE fills missing timer",
			cfg:         Config{SessionTimer: true, SessionExpires: 600 * time.Second, SessionRefresher: string(sessionRefresherUAS)},
			want:        "1800;refresher=uac",
			wantRequire: "timer",
			supported:   true,
		},
		{
			name:        "local min se does not change IR92 default",
			cfg:         Config{SessionTimer: true, MinSessionExpires: 3600 * time.Second},
			want:        "1800;refresher=uac",
			wantRequire: "timer",
			supported:   true,
		},
		{
			name:        "min se above default",
			cfg:         Config{SessionTimer: true, SessionExpires: 600 * time.Second},
			min:         "3600",
			want:        "3600;refresher=uac",
			wantRequire: "timer",
			supported:   true,
		},
		{
			name:        "uac refresher copied from request requires timer",
			cfg:         Config{SessionTimer: true},
			session:     "120;refresher=uac",
			want:        "120;refresher=uac",
			wantRequire: "timer",
			supported:   true,
		},
		{
			name:        "uas refresher copied from supported request requires timer",
			cfg:         Config{SessionTimer: true},
			session:     "120;refresher=uas",
			want:        "120;refresher=uas",
			wantRequire: "timer",
			supported:   true,
		},
		{
			name:        "missing request refresher filled with uac",
			cfg:         Config{SessionTimer: true, SessionRefresher: string(sessionRefresherUAS)},
			session:     "120",
			want:        "120;refresher=uac",
			wantRequire: "timer",
			supported:   true,
		},
		{
			name:    "proxy inserted session expires without uac timer support",
			cfg:     Config{SessionTimer: true},
			session: "300",
			want:    "300;refresher=uas",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			invite := sip.NewRequest("INVITE", "sip:local@example.com")
			if tt.supported {
				invite.Headers.Add("Supported", "timer")
			}
			if tt.min != "" {
				invite.Headers.Add("Min-SE", tt.min)
			}
			if tt.session != "" {
				invite.Headers.Add("Session-Expires", tt.session)
			}
			resp := sip.NewResponse(200, "OK")

			addInviteOKSessionTimer(&resp, invite, tt.cfg)

			if got := resp.Header("Session-Expires"); got != tt.want {
				t.Fatalf("Session-Expires = %q, want %q", got, tt.want)
			}
			if got := resp.Header("Require"); got != tt.wantRequire {
				t.Fatalf("Require = %q, want %q", got, tt.wantRequire)
			}
		})
	}
}

func TestInvalidSessionTimerRefresher(t *testing.T) {
	tests := []struct {
		name      string
		supported bool
		session   string
		want      bool
	}{
		{name: "absent", supported: false},
		{name: "proxy inserted interval without refresher", session: "300"},
		{name: "unsupported uac refresher", session: "300;refresher=uac", want: true},
		{name: "unsupported uas refresher", session: "300;refresher=uas", want: true},
		{name: "supported uac refresher", supported: true, session: "300;refresher=uac"},
		{name: "malformed handled by header parser", session: "bad;refresher=uac"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := sip.NewRequest("INVITE", "sip:local@example.com")
			if tt.supported {
				msg.Headers.Add("Supported", "timer")
			}
			if tt.session != "" {
				msg.Headers.Add("Session-Expires", tt.session)
			}

			if got := invalidSessionTimerRefresher(msg); got != tt.want {
				t.Fatalf("invalidSessionTimerRefresher() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestApplySessionTimerResponseKeepsUACRequestedTimerWithoutResponseHeader(t *testing.T) {
	tests := []struct {
		name               string
		cfg                Config
		currentMinSE       int
		wantInterval       time.Duration
		wantMinSE          int
		wantLocalRefresher bool
	}{
		{
			name:               "configured session expires",
			cfg:                Config{SessionTimer: true, SessionExpires: 600 * time.Second},
			wantInterval:       600 * time.Second,
			wantMinSE:          durationSeconds(defaultMinSessionExpires),
			wantLocalRefresher: true,
		},
		{
			name:               "stored Min-SE raises fallback interval",
			cfg:                Config{SessionTimer: true, SessionExpires: 600 * time.Second},
			currentMinSE:       900,
			wantInterval:       900 * time.Second,
			wantMinSE:          900,
			wantLocalRefresher: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{
				endpoint:      &Endpoint{cfg: tt.cfg},
				inviteRequest: sip.NewRequest("INVITE", "sip:remote@example.com"),
				sessionTimer: sessionTimerState{
					minSE: tt.currentMinSE,
				},
			}
			call.inviteRequest.Headers.Set("Session-Expires", strconv.Itoa(durationSeconds(tt.cfg.SessionExpires)))
			defer call.stopSessionTimer()

			if err := call.applySessionTimerUACResponse(sip.NewResponse(sipStatusOK, "OK"), true); err != nil {
				t.Fatalf("applySessionTimerUACResponse() error = %v", err)
			}
			call.mu.Lock()
			got := call.sessionTimer
			call.mu.Unlock()
			if !got.active {
				t.Fatal("session timer active = false, want true")
			}
			if got.interval != tt.wantInterval {
				t.Fatalf("session timer interval = %s, want %s", got.interval, tt.wantInterval)
			}
			if got.minSE != tt.wantMinSE {
				t.Fatalf("session timer minSE = %d, want %d", got.minSE, tt.wantMinSE)
			}
			if got.localRefresher != tt.wantLocalRefresher {
				t.Fatalf("session timer localRefresher = %t, want %t", got.localRefresher, tt.wantLocalRefresher)
			}
		})
	}
}

func TestApplySessionTimerResponseWithoutHeaderStopsSubsequentRefreshTimer(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "subsequent UAC refresh can turn off timer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &Call{
				endpoint: &Endpoint{cfg: Config{SessionTimer: true}},
				sessionTimer: sessionTimerState{
					active:         true,
					interval:       600 * time.Second,
					minSE:          durationSeconds(defaultMinSessionExpires),
					localRefresher: true,
				},
			}

			if err := call.applySessionTimerUACResponse(sip.NewResponse(sipStatusOK, "OK"), false); err != nil {
				t.Fatalf("applySessionTimerUACResponse() error = %v", err)
			}
			call.mu.Lock()
			got := call.sessionTimer
			call.mu.Unlock()
			if got.active {
				t.Fatalf("session timer active = true, want false after 2xx without Session-Expires")
			}
		})
	}
}

func TestDialSessionTimerRefreshesWithUPDATE(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "local refresher sends UPDATE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				SessionTimer: true,
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					resp := callOK(msg)
					resp.Headers.Add("Allow", sip.DefaultClientAllow)
					resp.Headers.Add("Require", "timer")
					resp.Headers.Add("Session-Expires", "180;refresher=uac")
					transport.queue(resp)
				case "UPDATE":
					resp := okForRequest(msg)
					resp.Headers.Add("Require", "timer")
					resp.Headers.Add("Session-Expires", "180;refresher=uac")
					transport.queue(resp)
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			call.refreshSession()

			updates := transport.messagesByMethod("UPDATE")
			if len(updates) != 1 {
				t.Fatalf("UPDATE count = %d, want 1", len(updates))
			}
			if got := updates[0].Header("Session-Expires"); got != "180;refresher=uac" {
				t.Fatalf("UPDATE Session-Expires = %q, want 180;refresher=uac", got)
			}
			if got := updates[0].Header("Supported"); !sip.TokenListContains(got, "timer") {
				t.Fatalf("UPDATE Supported = %q, want timer", got)
			}
		})
	}
}

func TestDialSessionTimerRefreshRetriesIncreasingMinSE(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "UPDATE refresh retries with largest Min-SE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				SessionTimer: true,
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			updates := 0
			transport.onWrite = func(msg sip.Message) {
				switch msg.Method() {
				case "INVITE":
					resp := callOK(msg)
					resp.Headers.Add("Allow", sip.DefaultClientAllow)
					resp.Headers.Add("Require", "timer")
					resp.Headers.Add("Session-Expires", "180;refresher=uac")
					transport.queue(resp)
				case "UPDATE":
					updates++
					switch updates {
					case 1:
						resp := callStatus(msg, sipStatusSessionIntervalTooSmall, "Session Interval Too Small")
						resp.Headers.Add("Min-SE", "600")
						transport.queue(resp)
					case 2:
						if got := msg.Header("Min-SE"); got != "600" {
							t.Fatalf("retry UPDATE Min-SE = %q, want 600", got)
						}
						if got := msg.Header("Session-Expires"); got != "600;refresher=uac" {
							t.Fatalf("retry UPDATE Session-Expires = %q, want 600;refresher=uac", got)
						}
						resp := callStatus(msg, sipStatusSessionIntervalTooSmall, "Session Interval Too Small")
						resp.Headers.Add("Min-SE", "900")
						transport.queue(resp)
					case 3:
						if got := msg.Header("Min-SE"); got != "900" {
							t.Fatalf("second retry UPDATE Min-SE = %q, want 900", got)
						}
						if got := msg.Header("Session-Expires"); got != "900;refresher=uac" {
							t.Fatalf("second retry UPDATE Session-Expires = %q, want 900;refresher=uac", got)
						}
						resp := okForRequest(msg)
						resp.Headers.Add("Require", "timer")
						resp.Headers.Add("Session-Expires", "900;refresher=uac")
						transport.queue(resp)
					default:
						t.Fatalf("UPDATE count = %d, want 3", updates)
					}
				}
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			call.refreshSession()

			if updates != 3 {
				t.Fatalf("UPDATE count = %d, want 3", updates)
			}
			call.mu.Lock()
			timer := call.sessionTimer
			call.mu.Unlock()
			if !timer.active || !timer.localRefresher || timer.minSE != 900 || timer.interval != 900*time.Second {
				t.Fatalf("session timer = %+v, want active local refresher 900s/min-se 900", timer)
			}
			if got := transport.countMethod("BYE"); got != 0 {
				t.Fatalf("BYE count = %d, want 0 after successful retry", got)
			}
		})
	}
}

func TestSessionTimerRefreshNon2xxTerminatesDialog(t *testing.T) {
	transport := newVoiceStubTransport()
	sess, err := session.Open(session.Config{}, transport)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
		PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
		PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
		HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
		IMEI:            "123456789012345",
	}, sess, voiceStubCard{})
	if err != nil {
		t.Fatalf("registration.New() error = %v", err)
	}
	media := &voiceMediaTransport{}
	svc, err := New(Config{Logger: testLogger(),
		SessionTimer: true,
		OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
			media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
			media.onPacket = cfg.OnPacket
			return media, nil
		},
	}, sess, reg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runErr := make(chan error, 1)
	go func() {
		runErr <- sess.Run(ctx)
	}()
	if err := sess.WaitStarted(ctx); err != nil {
		t.Fatalf("WaitStarted() error = %v", err)
	}
	defer func() {
		cancel()
		closeEndpointAndStackAfterTest(t, svc, sess)
		<-runErr
	}()

	transport.onWrite = func(msg sip.Message) {
		switch msg.Method() {
		case "INVITE":
			resp := callOK(msg)
			resp.Headers.Add("Allow", sip.DefaultClientAllow)
			resp.Headers.Add("Require", "timer")
			resp.Headers.Add("Session-Expires", "180;refresher=uac")
			transport.queue(resp)
		case "UPDATE":
			transport.queue(callStatus(msg, sipStatusServerInternalError, "Server Internal Error"))
		case "BYE":
			transport.queue(okForRequest(msg))
		}
	}

	call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	call.refreshSession()

	if !waitForCallTest(func() bool { return transport.countMethod("BYE") == 1 }) {
		t.Fatalf("BYE count = %d, want 1 after failed session refresh", transport.countMethod("BYE"))
	}
	if got := call.State(); got != CallStateEnded {
		t.Fatalf("call state = %s, want %s", got, CallStateEnded)
	}
}

func TestDialSessionTimerRefreshFallsBackToReINVITEWithoutRemoteUPDATE(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "remote Allow does not advertise UPDATE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newVoiceStubTransport()
			sess, err := session.Open(session.Config{}, transport)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			reg, err := newTestRegistrar(registration.Config{Logger: testLogger(),
				PrivateIdentity: "001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				PublicIdentity:  "sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
				HomeDomain:      "ims.mnc001.mcc001.3gppnetwork.org",
				IMEI:            "123456789012345",
			}, sess, voiceStubCard{})
			if err != nil {
				t.Fatalf("registration.New() error = %v", err)
			}
			media := &voiceMediaTransport{}
			svc, err := New(Config{Logger: testLogger(),
				SessionTimer: true,
				OpenMedia: func(ctx context.Context, cfg MediaConfig) (MediaTransport, error) {
					media.local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg.LocalPort}
					media.onPacket = cfg.OnPacket
					return media, nil
				},
			}, sess, reg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runErr := make(chan error, 1)
			go func() {
				runErr <- sess.Run(ctx)
			}()
			if err := sess.WaitStarted(ctx); err != nil {
				t.Fatalf("WaitStarted() error = %v", err)
			}
			defer func() {
				cancel()
				closeEndpointAndStackAfterTest(t, svc, sess)
				<-runErr
			}()

			invites := 0
			transport.onWrite = func(msg sip.Message) {
				if msg.Method() != "INVITE" {
					return
				}
				invites++
				resp := callOK(msg)
				resp.Headers.Add("Require", "timer")
				resp.Headers.Add("Session-Expires", "180;refresher=uac")
				if invites == 1 {
					resp.Headers.Add("Allow", "ACK,BYE,CANCEL,INVITE,PRACK")
				} else {
					resp.Headers.Set("Contact", "<sip:remote-refresh@192.0.2.11:5060>")
					resp.Body = bytes.Replace(resp.Body, []byte("m=audio 50000 RTP/AVP 104 110\r\n"), []byte("m=audio 51000 RTP/AVP 104 110\r\n"), 1)
				}
				transport.queue(resp)
			}

			call, err := svc.Dial(t.Context(), DialRequest{To: "sip:remote@example.com"})
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}
			call.refreshSession()

			if got := transport.countMethod("UPDATE"); got != 0 {
				t.Fatalf("UPDATE count = %d, want 0", got)
			}
			refreshes := transport.messagesByMethod("INVITE")
			if len(refreshes) != 2 {
				t.Fatalf("INVITE count = %d, want initial plus refresh", len(refreshes))
			}
			refresh := refreshes[1]
			if got := refresh.Header("Session-Expires"); got != "180;refresher=uac" {
				t.Fatalf("re-INVITE Session-Expires = %q, want 180;refresher=uac", got)
			}
			if got := refresh.Header("Supported"); !sip.TokenListContains(got, "timer") {
				t.Fatalf("re-INVITE Supported = %q, want timer", got)
			}
			if got := refresh.Header("Content-Type"); got != "application/sdp" {
				t.Fatalf("re-INVITE Content-Type = %q, want application/sdp", got)
			}
			if got := transport.countMethod("ACK"); got != 2 {
				t.Fatalf("ACK count = %d, want initial ACK plus re-INVITE ACK", got)
			}
			call.mu.Lock()
			target := call.targetURI
			call.mu.Unlock()
			if target != "sip:remote-refresh@192.0.2.11:5060" {
				t.Fatalf("targetURI = %q, want refreshed Contact", target)
			}
			remote, ok := media.RemoteAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("media remote = %T, want *net.UDPAddr", media.RemoteAddr())
			}
			if remote.Port != 51000 {
				t.Fatalf("media remote port = %d, want refreshed SDP answer port 51000", remote.Port)
			}
		})
	}
}

func TestSessionRefreshReINVITEUsesLocalSDP(t *testing.T) {
	const remoteSDP = "v=0\r\no=- 10 10 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 50000 RTP/AVP 104\r\n"
	const localSDP = "v=0\r\no=- 20 20 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 40000 RTP/AVP 104\r\n"

	tests := []struct {
		name string
	}{
		{name: "incoming dialog refresh reuses local answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			invite := sip.NewRequest("INVITE", "sip:local@example.com")
			invite.Headers.Set("Content-Type", "application/sdp")
			invite.Body = []byte(remoteSDP)
			snap := dialogSnapshot{
				id:            "call-id",
				localURI:      "sip:local@example.com",
				localTag:      "local-tag",
				remoteTo:      "<sip:remote@example.com>;tag=remote-tag",
				targetURI:     "sip:remote@192.0.2.10:5060",
				inviteSeq:     1,
				inviteRequest: invite,
				localSDP:      []byte(localSDP),
				transport:     "TCP",
				contactHost:   "192.0.2.20",
				messagePort:   5060,
				contact:       "<sip:local@192.0.2.20:5060>",
			}
			msg := snap.buildSessionRefreshRequest(2, sessionTimerState{
				active:         true,
				interval:       180 * time.Second,
				minSE:          durationSeconds(defaultMinSessionExpires),
				localRefresher: true,
			})

			if got := msg.Method(); got != "INVITE" {
				t.Fatalf("refresh method = %q, want INVITE", got)
			}
			if got := msg.Header("Content-Type"); got != "application/sdp" {
				t.Fatalf("Content-Type = %q, want application/sdp", got)
			}
			if string(msg.Body) != localSDP {
				t.Fatalf("refresh SDP = %q, want local SDP %q", string(msg.Body), localSDP)
			}
		})
	}
}
