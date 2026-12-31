package voice

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/damonto/ims-go/ims/registration"
	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	"github.com/damonto/ims-go/ims/sms"
)

func (voiceStubCard) SMSC() string { return "" }

func TestOptionsCapabilities(t *testing.T) {
	speech := []AudioCodecConfig{
		{Name: CodecAMR, PayloadTypes: []int{97}, ModeSet: "0,7"},
		{Name: CodecTelephoneEvent, PayloadTypes: []int{101}},
	}
	tests := []struct {
		name      string
		codecs    []AudioCodecConfig
		accept    []string
		wantVoice bool
		wantSDP   bool
	}{
		{name: "SMS only"},
		{name: "no speech codecs", codecs: speech[1:]},
		{name: "default", codecs: speech, wantVoice: true, wantSDP: true},
		{name: "empty field", codecs: speech, accept: []string{""}, wantVoice: true},
		{name: "other type", codecs: speech, accept: []string{"text/plain"}, wantVoice: true},
		{name: "wildcard", codecs: speech, accept: []string{"*/*"}, wantVoice: true, wantSDP: true},
		{name: "type wildcard", codecs: speech, accept: []string{"text/plain, application/*;q=0.2"}, wantVoice: true, wantSDP: true},
		{name: "exclude type", codecs: speech, accept: []string{"application/*;q=0, */*"}, wantVoice: true},
		{name: "exclude SDP", codecs: speech, accept: []string{"*/*", "application/sdp;q=0.000"}, wantVoice: true},
		{name: "explicit SDP", codecs: speech, accept: []string{"APPLICATION/SDP;Q=0.7", "application/*;q=0"}, wantVoice: true, wantSDP: true},
		{name: "invalid quality", codecs: speech, accept: []string{"application/sdp;q=NaN"}, wantVoice: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, contactURI := probeOptions(t, tt.codecs, tt.accept)
			if !resp.HeaderHasToken("Allow", "MESSAGE") || !resp.HeaderHasToken("Supported", "sec-agree") {
				t.Fatalf("missing basic capabilities in %v", resp.Headers)
			}
			if !tt.wantVoice {
				if resp.Headers.Has("Contact") || resp.Headers.Has("Content-Type") || len(resp.Body) != 0 {
					t.Fatalf("unexpected media capabilities in %v", resp)
				}
				return
			}
			if contact := resp.Header("Contact"); sip.AddressURI(contact) != contactURI ||
				!strings.Contains(contact, `+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`) {
				t.Errorf("Contact = %q", contact)
			}
			if !resp.HeaderHasToken("Allow", "INVITE") || resp.Header("Accept") != "application/sdp" {
				t.Errorf("missing calling capabilities in %v", resp.Headers)
			}
			for _, token := range []string{"100rel", "precondition", "timer"} {
				if !resp.HeaderHasToken("Supported", token) {
					t.Errorf("Supported lacks %q", token)
				}
			}
			if !tt.wantSDP {
				if resp.Headers.Has("Content-Type") || len(resp.Body) != 0 {
					t.Errorf("unexpected body in %v", resp)
				}
				return
			}
			body := string(resp.Body)
			if resp.Header("Content-Type") != "application/sdp" || strings.Contains(body, "a=curr:qos") {
				t.Errorf("unexpected SDP response %v", resp)
			}
			for _, line := range []string{"t=0 0", "m=audio 0 RTP/AVP 97 101", "a=rtpmap:97 AMR/8000", "a=rtpmap:101 telephone-event/8000", "a=inactive"} {
				if !strings.Contains(body, "\r\n"+line+"\r\n") {
					t.Errorf("missing %q in %s", line, body)
				}
			}
		})
	}
}

func probeOptions(t *testing.T, codecs []AudioCodecConfig, accept []string) (sip.Message, string) {
	t.Helper()
	transport := newVoiceStubTransport()
	sess, err := session.Open(session.Config{}, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStackAfterTest(t, sess) })
	reg, err := newTestRegistrar(registration.Config{Logger: testLogger()}, sess, voiceStubCard{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reg.Close(); err != nil {
			t.Error(err)
		}
	})
	messages, err := sms.New(sms.Config{}, sess, reg, voiceStubCard{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := messages.Close(); err != nil {
			t.Error(err)
		}
	})
	if codecs != nil {
		unexpectedMedia := func(context.Context, MediaConfig) (MediaTransport, error) {
			t.Error("OPTIONS attempted to allocate media")
			return nil, nil
		}
		ep, err := New(Config{
			Codecs: codecs, Preconditions: true, SessionTimer: true,
			PrepareMedia: unexpectedMedia, OpenMedia: unexpectedMedia,
		}, sess, reg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeEndpointAfterTest(t, ep) })
	}
	req := sip.NewRequest("OPTIONS", reg.State().ContactURI)
	req.Headers.Add("Via", "SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bKprobe")
	req.Headers.Add("From", "<sip:probe@example.com>;tag=remote")
	req.Headers.Add("To", "<sip:callee@example.com>")
	req.Headers.Add("Call-ID", "probe")
	req.Headers.Add("CSeq", "1 OPTIONS")
	for _, value := range accept {
		req.Headers.Add("Accept", value)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	transport.onWrite = func(sip.Message) { cancel() }
	transport.queue(req)
	if err := sess.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() = %v", err)
	}
	responses := transport.messagesByStatus(200, "OPTIONS")
	if len(responses) != 1 {
		t.Fatalf("got %d successful OPTIONS responses", len(responses))
	}
	return responses[0], reg.State().ContactURI
}
