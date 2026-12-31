package ims

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	imssip "github.com/damonto/ims-go/ims/sip"
	imsussd "github.com/damonto/ims-go/ims/ussd"
)

func TestNetworkUSSDRegistrationAndDispatch(t *testing.T) {
	for _, domain := range []imsussd.Domain{imsussd.DomainIMS, imsussd.DomainCS, imsussd.DomainDisabled} {
		t.Run(string(domain), func(t *testing.T) {
			c := newReadyClient(t, Config{Terminal: TerminalInfo{ID: testIMEI}, Access: VoWiFi(VoWiFiConfig{}), IMS: ServiceConfig{USSDDomain: domain}})
			closeClientAfterTest(t, c)
			events := c.USSD().Events()
			defer events.Close()
			secondSubscriber := c.USSD().Events()
			defer secondSubscriber.Close()
			tr := newGatedCancelTransport(5062, 5060)
			close(tr.cancelReadRelease)
			setup := &connectSetup{imsCfg: c.cfg.IMS, access: smsStartupProbeAccess{tr}}
			defer func() {
				if err := setup.closeIMS(); err != nil {
					t.Error(err)
				}
			}()
			wire := make(chan imssip.Message, 12)
			tr.onWrite = func(data []byte) {
				msg, err := imssip.ParseMessage(data)
				if err != nil {
					t.Error(err)
					return
				}
				if !msg.IsRequest() || msg.Method() == "INFO" {
					wire <- msg
				}
				if !msg.IsRequest() {
					return
				}
				if msg.Method() == "REGISTER" && strings.Contains(msg.Header("Contact"), "+g.3gpp.nw-init-ussi") != (domain == imsussd.DomainIMS) {
					t.Errorf("incorrect REGISTER capability for %s", domain)
				}
				if tr.writeCount() == 1 {
					tr.queueRead(newUnauthorizedRegisterResponse(msg, testNonce()))
					return
				}
				tr.queueRead(newIMSResponse(msg, 200, "OK"))
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if err := c.openIMS(ctx, setup); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- setup.ims.sip.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			}()
			if err := setup.ims.sip.WaitStarted(ctx); err != nil {
				t.Fatal(err)
			}
			next := func() imssip.Message {
				t.Helper()
				select {
				case msg := <-wire:
					return msg
				case <-ctx.Done():
					t.Fatal("missing USSI packet")
					return imssip.Message{}
				}
			}
			request := func(method, to, cseq string) imssip.Message {
				msg := imssip.NewRequest(method, "sip:*100%23;phone-context=ims.example@ims.example;user=dialstring")
				msg.Headers.Add("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-"+method)
				msg.Headers.Add("From", "<sip:network@example.com>;tag=remote")
				msg.Headers.Add("To", to)
				msg.Headers.Add("Call-ID", "ussi-probe")
				msg.Headers.Add("CSeq", cseq+" "+method)
				return msg
			}
			invite := request("INVITE", "<sip:user@example.com>", "1")
			invite.Headers.Add("Contact", "<sip:network@example.com>")
			invite.Headers.Add("Recv-Info", "g.3gpp.ussd")
			invite.Headers.Add("Accept", "application/vnd.3gpp.ussd+xml, application/sdp, multipart/mixed")
			invite.Headers.Add("Content-Type", "multipart/mixed; boundary=probe")
			invite.Body = []byte("--probe\r\nContent-Type: application/sdp\r\n\r\nv=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 97\r\n\r\n" +
				"--probe\r\nContent-Type: application/vnd.3gpp.ussd+xml\r\n\r\n<ussd-data><language>fr</language><ussd-string>first</ussd-string><anyExt><UnstructuredSS-Notify/></anyExt></ussd-data>\r\n--probe--\r\n")
			tr.queueRead(invite)
			resp := next()
			if domain != imsussd.DomainIMS {
				if resp.StatusCode() != 404 || len(events.Incoming) != 0 {
					t.Fatalf("disabled USSI: %s", resp.StartLine)
				}
				return
			}
			if resp.StatusCode() != 100 {
				t.Fatal(resp.StartLine)
			}
			resp = next()
			if resp.StatusCode() != 200 {
				t.Fatal(resp.StartLine)
			}
			var incoming IncomingUSSD
			select {
			case incoming = <-events.Incoming:
			case <-ctx.Done():
				t.Fatal("missing incoming notification")
			}
			if !incoming.Message.Notify || incoming.Message.Text != "first" || incoming.Session == nil {
				t.Fatalf("unexpected event %+v", incoming)
			}
			select {
			case other := <-secondSubscriber.Incoming:
				if other.Session != incoming.Session {
					t.Fatal("subscribers received different USSD sessions for one INVITE")
				}
			case <-ctx.Done():
				t.Fatal("second subscriber missed incoming USSD")
			}
			tr.queueRead(invite)
			if repeat := next(); repeat.StatusCode() != 200 || repeat.Header("To") != resp.Header("To") {
				t.Fatalf("unexpected retransmitted INVITE response: %s", repeat.StartLine)
			}
			select {
			case <-events.Incoming:
				t.Fatal("retransmitted INVITE published another incoming session")
			default:
			}
			tr.queueRead(request("ACK", resp.Header("To"), "1"))
			if ack := next(); ack.Method() != "INFO" || !strings.Contains(string(ack.Body), "UnstructuredSS-Notify") {
				t.Fatalf("notification confirmation %s", ack.StartLine)
			}
			info := request("INFO", resp.Header("To"), "2")
			info.Headers.Add("Info-Package", "g.3gpp.ussd")
			info.Headers.Add("Content-Disposition", "info-package")
			info.Headers.Add("Content-Type", "application/vnd.3gpp.ussd+xml")
			info.Body = []byte("<ussd-data><ussd-string>second</ussd-string><anyExt><UnstructuredSS-Notify/></anyExt></ussd-data>")
			tr.queueRead(info)
			if status := next(); status.StatusCode() != 200 {
				t.Fatal(status.StartLine)
			}
			if ack := next(); ack.Method() != "INFO" || !strings.Contains(string(ack.Body), "UnstructuredSS-Notify") {
				t.Fatal(ack.StartLine)
			}
			got, err := incoming.Session.Receive(ctx)
			if err != nil || got.Message.Text != "second" || got.Message.Language != "fr" || !got.Message.Notify {
				t.Fatalf("follow-up %+v, %v", got, err)
			}
			info.Headers.Set("CSeq", "3 INFO")
			info.Headers.Set("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-third")
			info.Body = []byte("<ussd-data><ussd-string>choose</ussd-string><anyExt><UnstructuredSS-Request/></anyExt></ussd-data>")
			tr.queueRead(info)
			if status := next(); status.StatusCode() != 200 {
				t.Fatal(status.StartLine)
			}
			select {
			case got := <-incoming.Session.Results():
				if !got.Message.Request || got.Message.Text != "choose" {
					t.Fatalf("prompt = %+v", got)
				}
			case <-ctx.Done():
				t.Fatal("missing USSD prompt")
			}
			if err := incoming.Session.Respond(ctx, "2"); err != nil {
				t.Fatal(err)
			}
			if reply := next(); reply.Method() != "INFO" || !strings.Contains(string(reply.Body), ">2<") {
				t.Fatalf("unexpected USSD reply: %s", reply.StartLine)
			}
		})
	}
}

func TestUSSDResultsRetainFinalMessageWhenFull(t *testing.T) {
	session := newUSSDSession(newStandaloneClient(t))
	events := make(chan imsussd.Message, maxPendingUSSDResults+2)
	for range maxPendingUSSDResults + 1 {
		events <- imsussd.Message{Text: "notice"}
	}
	events <- imsussd.Message{Text: "balance", Final: true}
	close(events)
	session.watchLowEvents(events)

	for range maxPendingUSSDResults {
		if next := <-session.Results(); next.Message.Text != "notice" {
			t.Fatal("lost a buffered notice")
		}
	}
	select {
	case next := <-session.Results():
		if !next.Closed || next.Message.Text != "balance" {
			t.Fatalf("final result = %+v", next)
		}
	default:
		t.Fatal("missing final result")
	}
	if _, open := <-session.Results(); open {
		t.Fatal("Results stayed open after the final message")
	}
}
