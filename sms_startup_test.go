package ims

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	imssession "github.com/damonto/ims-go/ims/session"
	imssip "github.com/damonto/ims-go/ims/sip"
	imssms "github.com/damonto/ims-go/ims/sms"
)

type smsStartupProbeAccess struct {
	transport *gatedCancelTransport
}

func (a smsStartupProbeAccess) OpenIMS(context.Context, accessIMSConfig) (imsAccess, error) {
	return imsAccess{
		SIP: a.transport,
		Security: imsSecurity{
			DialSecureTCP: func(context.Context, imssession.SecureTCPConfig) (imssession.Transport, error) {
				return a.transport, nil
			},
		},
	}, nil
}

func (smsStartupProbeAccess) Close() error { return nil }

func TestSMSStartupDelivery(t *testing.T) {
	tests := []struct {
		name         string
		early        bool
		withCallback bool
		acceptErr    error
	}{
		{name: "during registration subscription", early: true},
		{name: "after IMS setup"},
		{name: "accept during registration", early: true, withCallback: true},
		{
			name:         "storage full",
			withCallback: true,
			acceptErr:    fmt.Errorf("storing segment: %w", &imssms.RPError{Cause: imssms.RPCauseMemoryCapacityExceeded}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var cfg ServiceConfig
			calls := 0
			if tt.withCallback {
				cfg.AcceptIncomingSMS = func(ctx context.Context, in imssms.Incoming) error {
					calls++
					if _, ok := ctx.Deadline(); !ok {
						t.Error("AcceptIncomingSMS context has no deadline")
					}
					if in.Text != "hello" || len(in.RawTPDU) == 0 {
						t.Errorf("unexpected incoming segment: %+v", in)
					}
					return tt.acceptErr
				}
			}
			client := newSMSProbeClient(t, cfg)
			events := client.SMS().Events()
			defer events.Close()

			report := deliverStartupSMS(t, ctx, client, tt.early)
			// SMS-DELIVER-REPORT carries the original reference, and on
			// rejection both the RP cause (22) and TP failure cause (0xd3).
			want := []byte{0x02, 0x77, 0x41, 2, 0, 0}
			if tt.acceptErr != nil {
				want = []byte{0x04, 0x77, 1, 22, 0x41, 3, 0, 0xd3, 0}
			}
			if !bytes.Equal(report, want) {
				t.Fatalf("delivery report = %x, want %x", report, want)
			}
			if tt.withCallback && calls != 1 {
				t.Fatalf("AcceptIncomingSMS called %d times, want 1", calls)
			}
			if tt.acceptErr != nil {
				select {
				case <-events.Incoming:
					t.Fatal("rejected segment reached Incoming")
				default:
				}
				return
			}
			select {
			case got := <-events.Incoming:
				if got.From != "456" || got.Text != "hello" {
					t.Errorf("SMS = %+v, want hello from 456", got)
				}
			case <-ctx.Done():
				t.Fatal("SMS never reached Incoming")
			}
		})
	}
}

func TestSMSMemoryRecovery(t *testing.T) {
	const (
		gateway = "sip:ipsmgw.example.test"
		center  = "sip:smsc.example.test"
	)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client := newSMSProbeClient(t, ServiceConfig{
		ServiceCenter: center,
		AcceptIncomingSMS: func(context.Context, imssms.Incoming) error {
			return &imssms.RPError{Cause: imssms.RPCauseMemoryCapacityExceeded}
		},
	})
	deliverStartupSMS(t, ctx, client, false)
	sms := client.SMS()
	if err := sms.NotifyMemoryAvailable(ctx); !errors.Is(err, ErrClientNotConnected) {
		t.Fatalf("disconnected notification = %v, want ErrClientNotConnected", err)
	}

	// A new rejection from the same gateway while waiting for RP-ACK must
	// survive the acknowledgement for the previous rejection.
	second := smsProbeDelivery(t, "second-delivery", 0x78)
	steps := []struct {
		name, target             string
		unavailable, rejectAgain bool
	}{
		{name: "after reconnect", target: gateway, unavailable: true},
		{name: "retry after SIP 503", target: gateway, rejectAgain: true},
		{name: "acknowledge second rejection", target: gateway},
		{name: "no rejection pending", target: center},
	}
	sent := 0
	transport := newGatedCancelTransport(5062, 5060)
	setup := &connectSetup{imsCfg: client.cfg.IMS, access: smsStartupProbeAccess{transport}}
	t.Cleanup(func() {
		if err := setup.closeIMS(); err != nil {
			t.Error(err)
		}
	})

	transport.onWrite = func(data []byte) {
		req, err := imssip.ParseMessage(data)
		if err != nil {
			t.Error(err)
			return
		}
		if !req.IsRequest() {
			return
		}
		if transport.writeCount() == 1 {
			transport.queueRead(newUnauthorizedRegisterResponse(req, testNonce()))
			return
		}
		if req.Method() != "MESSAGE" {
			transport.queueRead(newIMSResponse(req, 200, "OK"))
			return
		}
		if req.Header("In-Reply-To") == second.Header("Call-ID") {
			// Delivery report for the second rejection.
			transport.queueRead(newIMSResponse(req, 202, "Accepted"))
			return
		}
		if sent >= len(steps) {
			t.Error("unexpected extra SMS notification")
			transport.queueRead(newIMSResponse(req, 400, "Bad Request"))
			return
		}
		step := steps[sent]
		sent++
		if imssip.RequestURI(req) != step.target || imssip.AddressURI(req.Header("To")) != step.target {
			t.Errorf("%s: URI = %q, To = %q, want %q", step.name, imssip.RequestURI(req), req.Header("To"), step.target)
		}
		if len(req.Body) != 2 || req.Body[0] != 0x06 {
			t.Errorf("%s: expected RP-SMMA, got %x", step.name, req.Body)
			return
		}
		if step.unavailable {
			transport.queueRead(newIMSResponse(req, 503, "Service Unavailable"))
			return
		}
		transport.queueRead(newIMSResponse(req, 202, "Accepted"))
		if step.rejectAgain {
			transport.queueRead(second)
		}
		ack := smsProbeMessage(fmt.Sprintf("smma-%d", sent), []byte{0x03, req.Body[1]})
		ack.Headers.Set("In-Reply-To", req.Header("Call-ID"))
		transport.queueRead(ack)
	}
	if err := client.openIMS(ctx, setup); err != nil {
		t.Fatal(err)
	}
	setClientActive(t, client, &activeConn{ims: setup.ims})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- setup.ims.sip.Run(runCtx) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("SIP dispatch = %v", err)
		}
	}()
	if err := setup.ims.sip.WaitStarted(ctx); err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		err := sms.NotifyMemoryAvailable(ctx)
		if step.unavailable {
			if resp, ok := errors.AsType[*imssip.ResponseError](err); !ok || resp.StatusCode != 503 {
				t.Fatalf("%s: NotifyMemoryAvailable() = %v, want SIP 503", step.name, err)
			}
		} else if err != nil {
			t.Fatalf("%s: NotifyMemoryAvailable() = %v", step.name, err)
		}
	}
	if sent != len(steps) {
		t.Fatalf("sent %d notifications, want %d", sent, len(steps))
	}
}

func newSMSProbeClient(t *testing.T, cfg ServiceConfig) *Client {
	t.Helper()
	client := newReadyClient(t, Config{
		Logger:   testLogger(),
		Terminal: TerminalInfo{ID: testIMEI},
		Access:   VoWiFi(VoWiFiConfig{}),
		IMS:      cfg,
	})
	t.Cleanup(client.events.close)
	return client
}

func smsProbeMessage(id string, body []byte) imssip.Message {
	incoming := imssip.NewRequest("MESSAGE", "sip:test@127.0.0.1:5062")
	incoming.Headers = imssip.Headers{
		{Name: "Via", Value: "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-" + id},
		{Name: "From", Value: "<sip:origin.example.test>;tag=origin"},
		{Name: "To", Value: "<sip:test@example.test>"},
		{Name: "P-Asserted-Identity", Value: "<tel:+15551234567>, <sip:ipsmgw.example.test>"},
		{Name: "Call-ID", Value: id},
		{Name: "CSeq", Value: "1 MESSAGE"},
		{Name: "Content-Type", Value: "application/vnd.3gpp.sms"},
	}
	incoming.Body = body
	return incoming
}

func smsProbeDelivery(t *testing.T, id string, ref byte) imssip.Message {
	t.Helper()
	// Network RP-DATA carrying "hello" from 456.
	body, err := hex.DecodeString("017707915155000000f0001404038154f600006290600100000005e8329bfd06")
	if err != nil {
		t.Fatal(err)
	}
	body[1] = ref
	return smsProbeMessage(id, body)
}

// Deliver one SMS during the SUBSCRIBE exchange or immediately after registration.
// Close the session before returning so the client can reconnect.
func deliverStartupSMS(t *testing.T, ctx context.Context, client *Client, early bool) []byte {
	t.Helper()
	transport := newGatedCancelTransport(5062, 5060)
	setup := &connectSetup{imsCfg: client.cfg.IMS, access: smsStartupProbeAccess{transport}}
	defer func() {
		if err := setup.closeIMS(); err != nil {
			t.Errorf("closeIMS() = %v", err)
		}
	}()

	incoming := smsProbeDelivery(t, "sms-startup-probe", 0x77)
	replies := make(chan int, 1)
	reports := make(chan []byte, 1)
	var pending imssip.Message
	registers := 0
	transport.onWrite = func(data []byte) {
		msg, err := imssip.ParseMessage(data)
		if err != nil {
			t.Errorf("ParseMessage() = %v", err)
			return
		}
		if !msg.IsRequest() {
			if msg.Header("Call-ID") == incoming.Header("Call-ID") {
				replies <- msg.StatusCode()
				transport.queueRead(newIMSResponse(pending, 200, "OK"))
			}
			return
		}
		switch msg.Method() {
		case "REGISTER":
			registers++
			if registers == 1 {
				transport.queueRead(newUnauthorizedRegisterResponse(msg, testNonce()))
				return
			}
			transport.queueRead(newIMSResponse(msg, 200, "OK"))
		case "SUBSCRIBE":
			if early {
				pending = msg
				transport.queueRead(incoming)
				return
			}
			transport.queueRead(newIMSResponse(msg, 200, "OK"))
		case "OPTIONS":
			pending = msg
			transport.queueRead(incoming)
		case "MESSAGE":
			reports <- msg.Body
			transport.queueRead(newIMSResponse(msg, 202, "Accepted"))
		}
	}

	if err := client.openIMS(ctx, setup); err != nil {
		t.Fatalf("openIMS() = %v", err)
	}
	if !early {
		req := imssip.NewRequest("OPTIONS", "sip:example.test")
		req.Headers = imssip.Headers{
			{Name: "Via", Value: "SIP/2.0/TCP 127.0.0.1:5062;branch=z9hG4bK-options-probe"},
			{Name: "From", Value: "<sip:test@example.test>;tag=local"},
			{Name: "To", Value: "<sip:example.test>"},
			{Name: "Call-ID", Value: "options-startup-probe"},
			{Name: "CSeq", Value: "1 OPTIONS"},
		}
		if _, err := setup.ims.sip.Exchange(ctx, req); err != nil {
			t.Fatalf("Exchange() = %v", err)
		}
	}

	select {
	case got := <-replies:
		if got != 200 {
			t.Fatalf("SMS response = %d, want 200", got)
		}
	case <-ctx.Done():
		t.Fatal("missing SMS response")
	}
	select {
	case report := <-reports:
		return report
	case <-ctx.Done():
		t.Fatal("missing SMS delivery report")
		return nil
	}
}
