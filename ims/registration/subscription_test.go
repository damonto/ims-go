package registration

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
)

func TestMaintainShortenedBinding(t *testing.T) {
	for _, tc := range []struct {
		name        string
		startLate   bool
		retryAfter  bool
		wantRefresh []time.Duration
	}{
		{"during maintenance", false, false, []time.Duration{8 * time.Second}},
		{"before maintenance", true, false, []time.Duration{8 * time.Second}},
		{"during Retry-After", false, true, []time.Duration{8 * time.Second, 18 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, transport := newBindingTestService(t, Config{RegisterExpires: time.Minute})
				registerService(t, svc, transport)
				start := time.Now()
				var refreshes []time.Duration
				transport.onWrite = func(data []byte) {
					req := mustParseMessage(t, data)
					resp := newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "60"})
					if req.Method() == "REGISTER" {
						refreshes = append(refreshes, time.Since(start))
						if got := req.Header("Expires"); got != "60" {
							t.Errorf("requested Expires = %q, want 60", got)
						}
						if tc.retryAfter && len(refreshes) == 1 {
							resp = newResponse(req, 503, "Service Unavailable", sip.Header{Name: "Retry-After", Value: "10"})
						}
					}
					transport.queue(resp)
				}
				if err := svc.Subscribe(t.Context()); err != nil {
					t.Fatal(err)
				}
				state := svc.State()
				shorten := func(version, remaining string) {
					t.Helper()
					_, err := svc.applyRegInfo(regInfo{
						Version: version, State: regInfoStatePartial,
						Registration: []regInfoRegistration{{
							ID: "reg", AOR: state.PublicIdentity, State: "active",
							Contact: []regInfoContact{{ID: "own", URI: state.ContactURI, State: "active", Event: "shortened", ExpiresAttr: remaining}},
						}},
					})
					if err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				if !tc.startLate {
					go func() { done <- svc.Maintain(ctx) }()
				}
				time.Sleep(4 * time.Second)
				shorten("1", "8") // Refresh at 8s, with 4s left on the binding.
				time.Sleep(2 * time.Second)
				if tc.startLate {
					go func() { done <- svc.Maintain(ctx) }()
				}
				time.Sleep(3 * time.Second)
				if tc.retryAfter {
					shorten("2", "2") // Expire at 11s, keep the retry scheduled at 18s.
				} else {
					shorten("1", "2") // A refresh does not restart the subscription's version sequence.
				}
				time.Sleep(3 * time.Second)
				synctest.Wait()
				if svc.Info().Registered == tc.retryAfter {
					t.Errorf("at 12s: Registered = %t, want %t", svc.Info().Registered, !tc.retryAfter)
				}
				time.Sleep(7 * time.Second)
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if !slices.Equal(refreshes, tc.wantRefresh) || !svc.Info().Registered {
					t.Errorf("refreshes = %v, want %v and an active registration", refreshes, tc.wantRefresh)
				}
			})
		})
	}
}

func TestActiveNotifyDoesNotPostponeRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, _ := newBindingTestService(t, Config{RegisterExpires: time.Minute})
		applyTestRegisterSuccess(t, svc, sip.NewResponse(200, "OK"))
		state := svc.State()
		time.Sleep(20 * time.Second)
		// The same deadline expressed as remaining seconds must not move
		// the original halfway point from 30s to 40s.
		_, err := svc.applyRegInfo(regInfo{
			Version: "1", State: regInfoStateFull,
			Registration: []regInfoRegistration{{
				ID: "reg", AOR: state.PublicIdentity, State: "active",
				Contact: []regInfoContact{{ID: "own", URI: state.ContactURI, State: "active", Event: "registered", ExpiresAttr: "40"}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := svc.refreshInterval(); got != 10*time.Second {
			t.Fatalf("next refresh in %v, want 10s", got)
		}
	})
}

func TestBindingDeadlineAfterRefreshAndPartialNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var changes int
		cfg := Config{OnRegistrationChange: func() { changes++ }}
		svc, _ := newBindingTestService(t, cfg)
		resp := sip.NewResponse(200, "OK")
		resp.Headers.Add("Expires", "10")
		applyTestRegisterSuccess(t, svc, resp)
		time.Sleep(5 * time.Second)
		applyTestRegisterSuccess(t, svc, resp)

		// Shorten the renewed binding to expire at 12s, then update only
		// another contact on the same address of record.
		state := svc.State()
		notify := func(version string, contact regInfoContact) {
			t.Helper()
			_, err := svc.applyRegInfo(regInfo{
				Version: version, State: regInfoStatePartial,
				Registration: []regInfoRegistration{{
					ID: "reg", AOR: state.PublicIdentity, State: regInfoRegistrationStateActive,
					Contact: []regInfoContact{contact},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		own := regInfoContact{ID: "own", URI: state.ContactURI, State: "active", Event: "shortened", ExpiresAttr: "7"}
		notify("1", own)
		other := regInfoContact{ID: "other", URI: "sip:other@192.0.2.1", State: "active", Event: "refreshed", ExpiresAttr: "60"}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if !svc.State().Registered || changes != 1 {
			t.Fatalf("original deadline invalidated renewal, changes = %d", changes)
		}
		notify("2", other)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if svc.State().Registered || changes != 2 {
			t.Fatalf("missed shortened deadline, changes = %d", changes)
		}
		notify("3", other)
		if svc.Info().Registered || changes != 2 {
			t.Fatalf("unrelated partial update revived binding, changes = %d", changes)
		}
		own.Event = "refreshed"
		own.ExpiresAttr = ""
		notify("4", own)
		if svc.Info().Registered || changes != 2 {
			t.Fatalf("missing expires reused old lifetime, changes = %d", changes)
		}
		own.ExpiresAttr = "10"
		notify("5", own)
		if !svc.Info().Registered || changes != 3 {
			t.Fatalf("missed refreshed binding, changes = %d", changes)
		}
		// An active zero is inconsistent. It must neither remove the
		// binding early nor restart the ten seconds from this NOTIFY.
		time.Sleep(4 * time.Second)
		own.Event = "shortened"
		own.ExpiresAttr = "0"
		notify("6", own)
		if !svc.Info().Registered || changes != 3 {
			t.Fatalf("active zero removed the binding early, changes = %d", changes)
		}
		own.Event = " shortened "
		own.ExpiresAttr = "60"
		notify("7", own)
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if svc.Info().Registered || changes != 4 {
			t.Fatalf("shortened event extended the deadline, changes = %d", changes)
		}
		notify("8", own)
		if svc.Info().Registered || changes != 4 {
			t.Fatalf("shortened event revived an expired binding, changes = %d", changes)
		}
	})
}

func TestCloseStopsBindingExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var changes int
		cfg := Config{RegisterExpires: 10 * time.Second, OnRegistrationChange: func() { changes++ }}
		svc, _ := newBindingTestService(t, cfg)
		applyTestRegisterSuccess(t, svc, sip.NewResponse(200, "OK"))
		state := svc.State()
		if err := svc.Close(); err != nil {
			t.Fatal(err)
		}
		// An already dispatched NOTIFY can finish after Close.
		_, err := svc.applyRegInfo(regInfo{
			Version: "1", State: regInfoStateFull,
			Registration: []regInfoRegistration{{
				ID: "reg", AOR: state.PublicIdentity, State: "active",
				Contact: []regInfoContact{{ID: "own", URI: state.ContactURI, State: "active", Event: "refreshed", ExpiresAttr: "60"}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if svc.State().Registered || svc.Info().Registered || changes != 2 {
			t.Fatalf("binding changed after Close, changes = %d", changes)
		}
	})
}

func TestNotifyRegInfoMatchesRewrittenContact(t *testing.T) {
	tests := []struct {
		name           string
		state          string
		event          string
		wantRegistered bool
		wantEvent      error
	}{
		{name: "active", state: "active", event: "created", wantRegistered: true},
		{name: "network deregistration", state: "terminated", event: "deactivated", wantEvent: errNetworkDeregistered},
		{name: "expired", state: "terminated", event: "expired", wantEvent: errInitialRegistrationNeeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := newTCPTransport(5062, 5060)
			svc := newTestService(t, Config{}, transport, stubCard{})
			svc.setRegistered(true)
			expires := svc.State().RegisterExpires

			notify := sip.NewRequest("NOTIFY", svc.currentRegisterContactURI())
			notify.Headers.Add("Event", regEventPackage)
			notify.Headers.Add("Content-Type", regInfoContentType)
			notify.Body = fmt.Appendf(nil, `<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="0" state="full">
  <registration aor="%s" id="reg-1" state="active">
    <contact id="contact-1" state="%s" event="%s">
      <uri>sip:%s@192.0.2.200:5060;dtg=test;reg-info=contact-1</uri>
    </contact>
  </registration>
</reginfo>`, svc.State().PublicIdentity, tt.state, tt.event, svc.contactUser)

			handled, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport})
			if err != nil {
				t.Fatalf("HandleRequest() error = %v", err)
			}
			if !handled {
				t.Fatal("HandleRequest() handled = false, want true")
			}
			if got := svc.State().Registered; got != tt.wantRegistered {
				t.Fatalf("Registered = %t, want %t", got, tt.wantRegistered)
			}
			if tt.wantEvent != nil {
				expectRegistrationEvent(t, svc, tt.wantEvent)
			} else {
				expectNoRegistrationEvent(t, svc)
				if got := svc.State().RegisterExpires; got != expires {
					t.Fatalf("RegisterExpires = %v, want %v without NOTIFY expires", got, expires)
				}
			}
			if got := countWrites(transport); got != 1 {
				t.Fatalf("write count = %d, want NOTIFY 200 response", got)
			}
		})
	}
}

func TestRegInfoRewrittenContactKeepsBindingIdentity(t *testing.T) {
	const contactURI = "sip:CONTACTTOKEN@[2001:db8::10]:5062;transport=tcp"
	tests := []struct {
		name  string
		uri   string
		regID string
		want  bool
	}{
		{name: "same user at rewritten host", uri: "sip:CONTACTTOKEN@192.0.2.200:5060;dtg=test", want: true},
		{name: "same user with registration id", uri: "sip:CONTACTTOKEN@192.0.2.200:5060", regID: "1", want: true},
		{name: "another flow", uri: "sip:CONTACTTOKEN@192.0.2.200:5060", regID: "2"},
		{name: "another user", uri: "sip:OTHERCONTACT@192.0.2.200:5060"},
		{name: "user is case sensitive", uri: "sip:contacttoken@192.0.2.200:5060"},
		{name: "missing user", uri: "sip:192.0.2.200:5060"},
		{name: "another scheme", uri: "sips:CONTACTTOKEN@192.0.2.200:5060"},
		{name: "missing host", uri: "sip:CONTACTTOKEN@"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			contact := regInfoContact{URI: tt.uri}
			if tt.regID != "" {
				contact.Unknown = []regInfoUnknownParam{{Name: "reg-id", Value: tt.regID}}
			}
			state := State{registrationID: 1}
			if got := contactMatchesCurrentBinding(contact, state, contactURI, "register-call", 2); got != tt.want {
				t.Fatalf("contactMatchesCurrentBinding() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestSubscriptionStateExpiry(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    time.Duration
		present bool
	}{
		{"000", 0, true},
		{"0002", 2 * time.Second, true},
		{"4294967296", 4294967295 * time.Second, true},
		{"+2", 0, false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			var state subscriptionStateHeader
			if err := state.UnmarshalText([]byte("active;expires=" + tc.value)); err != nil {
				t.Fatal(err)
			}
			if state.expires != tc.want || state.hasExpires != tc.present {
				t.Errorf("expires = (%v, %t), want (%v, %t)", state.expires, state.hasExpires, tc.want, tc.present)
			}
		})
	}
}

func TestRegInfoProbationDeadline(t *testing.T) {
	for _, tc := range []struct {
		name, retryAfter string
		otherDevice      bool
		stillActive      bool
		wantDelay        time.Duration
	}{
		{"own", "30", false, false, 30 * time.Second},
		{"other device", "30", true, false, 0},
		{"another active binding", "30", false, true, 0},
		{"zero", "0", false, false, 0},
		{"large", "18446744073709551615", false, false, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, transport := newBindingTestService(t, Config{})
				svc.setRegistered(true)
				state := svc.State()
				uri := state.ContactURI
				if tc.otherDevice {
					uri = "sip:other@192.0.2.1"
				}
				var active string
				if tc.stillActive {
					active = fmt.Sprintf(`<contact id="live" state="active" event="registered"><uri>%s</uri></contact>`, state.ContactURI)
				}
				notify := sip.NewRequest("NOTIFY", state.ContactURI)
				notify.Headers.Add("Event", regEventPackage)
				notify.Headers.Add("Content-Type", regInfoContentType)
				notify.Body = fmt.Appendf(nil, `<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="partial">
  <registration aor="%s" id="reg" state="active">
    <contact id="paused" state="terminated" event="probation" retry-after="%s"><uri>%s</uri></contact>%s
  </registration>
</reginfo>`, state.PublicIdentity, tc.retryAfter, uri, active)
				if _, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport}); err != nil {
					t.Fatal(err)
				}
				if tc.stillActive || tc.otherDevice {
					expectNoRegistrationEvent(t, svc)
					if !svc.State().Registered {
						t.Fatal("unaffected registration lost")
					}
					return
				}
				var event error
				select {
				case event = <-svc.registrationEvents:
				default:
					t.Fatal("missing probation event")
				}
				if !InitialRegistrationRequired(event) {
					t.Fatalf("unexpected probation event: %v", event)
				}
				if got, ok := InitialRegistrationRetryAfter(event); got != tc.wantDelay || ok != (tc.wantDelay > 0) {
					t.Fatalf("initial retry delay = %v, %v, want %v", got, ok, tc.wantDelay)
				}
				time.Sleep(5 * time.Second)
				want := max(0, tc.wantDelay-5*time.Second)
				if got, ok := RetryAfterDelay(event); got != want || ok != (want > 0) {
					t.Fatalf("remaining retry delay = %v, %v, want %v", got, ok, want)
				}
			})
		})
	}
}

func TestMaintainShortenedSubscription(t *testing.T) {
	for _, tc := range []struct {
		name      string
		startLate bool
	}{
		{"during maintenance", false},
		{"before maintenance", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, transport := newBindingTestService(t, Config{})
				start := time.Now()
				var attempts []time.Duration
				transport.onWrite = func(data []byte) {
					req := mustParseMessage(t, data)
					if req.Method() != "SUBSCRIBE" {
						return
					}
					if got := req.Header("Expires"); got != "600000" {
						t.Errorf("requested Expires = %q, want 600000", got)
					}
					attempts = append(attempts, time.Since(start))
					transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "3600"}))
				}
				if err := svc.Subscribe(t.Context()); err != nil {
					t.Fatal(err)
				}
				dialog := svc.currentSubscription()
				notify := func(cseq, remaining string, wantStatus int) {
					t.Helper()
					msg := sip.NewRequest("NOTIFY", svc.currentRegisterContactURI())
					msg.Headers.Add("Call-ID", dialog.callID)
					msg.Headers.Add("From", dialog.remoteHeader)
					msg.Headers.Add("To", dialog.localHeader)
					msg.Headers.Add("Event", regEventPackage)
					msg.Headers.Add("CSeq", cseq+" NOTIFY")
					msg.Headers.Add("Subscription-State", "active;expires="+remaining)
					if _, err := svc.HandleRequest(t.Context(), session.Request{Message: msg, Transport: transport}); err != nil {
						t.Fatal(err)
					}
					if got := lastWrite(t, transport).StatusCode(); got != wantStatus {
						t.Fatalf("NOTIFY response = %d, want %d", got, wantStatus)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				if !tc.startLate {
					go func() { done <- svc.Maintain(ctx) }()
				}
				time.Sleep(10 * time.Second)
				notify("1", "60", 200)
				time.Sleep(10 * time.Second)
				notify("1", "2", 500)
				notify("2", "50", 200)
				if tc.startLate {
					go func() { done <- svc.Maintain(ctx) }()
				}
				time.Sleep(25 * time.Second)
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if want := []time.Duration{0, 40 * time.Second}; !slices.Equal(attempts, want) {
					t.Errorf("SUBSCRIBE times = %v, want %v", attempts, want)
				}
			})
		})
	}
}

func TestSubscribeRefreshMinExpires(t *testing.T) {
	for _, tc := range []struct {
		name, minExpires string
		repeat           bool
		wantAttempts     int
		wantErr          bool
	}{
		{"larger", "700000", false, 3, false},
		{"smaller", "600", false, 2, true},
		{"invalid", "abc", false, 2, true},
		{"out of range", "4294967296", false, 2, true},
		{"repeated", "700000", true, 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, transport := newBindingTestService(t, Config{})
			var callID string
			var attempts int
			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				attempts++
				switch attempts {
				case 1:
					callID = req.Header("Call-ID")
				case 2:
					transport.queue(newResponse(req, 423, "Interval Too Brief", sip.Header{Name: "Min-Expires", Value: tc.minExpires}))
					return
				case 3:
					if req.Header("Call-ID") != callID || req.Header("CSeq") != "3 SUBSCRIBE" || req.Header("Expires") != tc.minExpires {
						t.Errorf("incorrect 423 retry headers: %v", req.Headers)
					}
					if tc.repeat {
						transport.queue(newResponse(req, 423, "Interval Too Brief", sip.Header{Name: "Min-Expires", Value: "800000"}))
						return
					}
				}
				transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
			}
			if err := svc.Subscribe(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := svc.Subscribe(t.Context()); (err != nil) != tc.wantErr || attempts != tc.wantAttempts {
				t.Fatalf("Subscribe() = %v after %d requests, want error %v and %d requests", err, attempts, tc.wantErr, tc.wantAttempts)
			}
		})
	}
}

func TestSubscribeRefreshAfterDialogLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, transport := newBindingTestService(t, Config{})
		start := time.Now()
		var calls []string
		transport.onWrite = func(data []byte) {
			req := mustParseMessage(t, data)
			calls = append(calls, req.Header("Call-ID"))
			switch len(calls) {
			case 1:
				transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "1"}))
			case 2:
				if calls[1] != calls[0] || time.Since(start) != 500*time.Millisecond {
					t.Errorf("one second subscription renewed outside dialog or at %v", time.Since(start))
				}
				transport.queue(newResponse(req, 481, "Call/Transaction Does Not Exist"))
			case 3:
				if calls[2] == calls[0] {
					t.Error("reused dialog after 481")
				}
				transport.queue(newResponse(req, 423, "Interval Too Brief", sip.Header{Name: "Min-Expires", Value: "700000"}))
			default:
				if req.Header("Expires") != "700000" {
					t.Errorf("Expires = %q, want 700000", req.Header("Expires"))
				}
				transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "60"}))
			}
		}
		if err := svc.Subscribe(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := svc.Maintain(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		if len(calls) != 4 || !svc.currentSubscription().active {
			t.Fatalf("got %d requests, want four and an active subscription", len(calls))
		}
	})
}

func TestMaintainSubscribeRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		name, delay   string
		wantAttempts  []time.Duration
		wantNewDialog bool
	}{
		{"still active", "5", []time.Duration{0, 10 * time.Second, 15 * time.Second}, false},
		{"expired", "12", []time.Duration{0, 10 * time.Second, 22 * time.Second}, true},
		{"cancelled", "30", []time.Duration{0, 10 * time.Second}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, transport := newBindingTestService(t, Config{RegisterExpires: 24 * time.Second})
				registerService(t, svc, transport)
				var attempts, registrations []time.Duration
				var callID string
				start := time.Now()
				transport.onWrite = func(data []byte) {
					req := mustParseMessage(t, data)
					if req.Method() == "REGISTER" {
						registrations = append(registrations, time.Since(start))
						transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "60"}))
						return
					}
					attempts = append(attempts, time.Since(start))
					switch len(attempts) {
					case 1:
						callID = req.Header("Call-ID")
						transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "20"}))
					case 2:
						transport.queue(newResponse(req, 503, "Service Unavailable", sip.Header{Name: "Retry-After", Value: tc.delay}))
					default:
						if (req.Header("Call-ID") != callID) != tc.wantNewDialog {
							t.Errorf("retry dialog changed = %t, want %t", req.Header("Call-ID") != callID, tc.wantNewDialog)
						}
						transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "60"}))
					}
				}
				if err := svc.Subscribe(t.Context()); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- svc.Maintain(ctx) }()
				time.Sleep(11 * time.Second)
				svc.requestSubscribeRefresh()
				time.Sleep(12 * time.Second)
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if !slices.Equal(attempts, tc.wantAttempts) || !slices.Equal(registrations, []time.Duration{12 * time.Second}) {
					t.Errorf("SUBSCRIBE times = %v, want %v. REGISTER times = %v, want [12s]", attempts, tc.wantAttempts, registrations)
				}
			})
		})
	}
}

func TestTerminatedSubscriptionRecovery(t *testing.T) {
	for _, tc := range []struct {
		params string
		want   []time.Duration
	}{
		{"reason=timeout;retry-after=60", []time.Duration{0}},
		{"reason=deactivated;retry-after=60", []time.Duration{0}},
		{"reason=PrObAtIoN;retry-after=15", []time.Duration{15 * time.Second}},
		{"reason=probation", []time.Duration{32 * time.Second}},
		{"reason=giveup;retry-after=10", []time.Duration{10 * time.Second}},
		{"reason=giveup;retry-after=invalid", []time.Duration{0}},
		{"reason=other;retry-after=20", []time.Duration{20 * time.Second}},
		{"retry-after=20", []time.Duration{20 * time.Second}},
		{"reason=rejected;retry-after=1", nil},
		{"reason=noresource", nil},
		{"reason=invariant", nil},
	} {
		t.Run(tc.params, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, transport := newBindingTestService(t, Config{RegisterExpires: 40 * time.Second})
				registerService(t, svc, transport)
				var subscriptions, registrations []time.Duration
				var statuses []int
				start := time.Now()
				transport.onWrite = func(data []byte) {
					req := mustParseMessage(t, data)
					switch req.Method() {
					case "SUBSCRIBE":
						if sip.HeaderTag(req.Header("To")) != "" {
							t.Error("SUBSCRIBE reused a terminated dialog")
						}
						subscriptions = append(subscriptions, time.Since(start))
					case "REGISTER":
						registrations = append(registrations, time.Since(start))
					default:
						statuses = append(statuses, req.StatusCode())
						return
					}
					transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
				}
				if err := svc.Subscribe(t.Context()); err != nil {
					t.Fatal(err)
				}
				subscriptions = nil
				dialog := svc.currentSubscription()
				notify := sip.NewRequest("NOTIFY", svc.currentRegisterContactURI())
				notify.Headers.Add("Call-ID", dialog.callID)
				notify.Headers.Add("From", dialog.remoteHeader)
				notify.Headers.Add("To", dialog.localHeader)
				notify.Headers.Add("Event", regEventPackage)
				notify.Headers.Add("CSeq", "2 NOTIFY")
				notify.Headers.Add("Subscription-State", "terminated;"+tc.params)
				if _, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport}); err != nil {
					t.Fatal(err)
				}
				// A delayed notification from the retired dialog must not
				// override the recovery decision, including an immediate retry.
				notify.Headers = sip.UpsertHeader(notify.Headers, "CSeq", "1 NOTIFY")
				notify.Headers = sip.UpsertHeader(notify.Headers, "Subscription-State", "terminated;reason=rejected")
				if _, err := svc.HandleRequest(t.Context(), session.Request{Message: notify, Transport: transport}); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(statuses, []int{200, 481}) {
					t.Fatalf("NOTIFY responses = %v, want [200 481]", statuses)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- svc.Maintain(ctx) }()
				time.Sleep(35 * time.Second)
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if !slices.Equal(subscriptions, tc.want) || !slices.Equal(registrations, []time.Duration{20 * time.Second}) || !svc.Info().Registered {
					t.Errorf("SUBSCRIBE times = %v, want %v. REGISTER times = %v, want [20s] with a live binding", subscriptions, tc.want, registrations)
				}
			})
		})
	}
}

func TestInitialTerminatedNotifyKeepsRegistration(t *testing.T) {
	svc, transport := newBindingTestService(t, Config{})
	registerService(t, svc, transport)
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		if req.Method() != "SUBSCRIBE" {
			return
		}
		notify := sip.NewRequest("NOTIFY", sip.AddressURI(req.Header("Contact")))
		notify.Headers = sip.Headers{
			{Name: "Via", Value: "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-terminated"},
			{Name: "From", Value: sip.WithTag(req.Header("To"), "", "notifier")},
			{Name: "To", Value: req.Header("From")},
			{Name: "Call-ID", Value: req.Header("Call-ID")},
			{Name: "CSeq", Value: "1 NOTIFY"},
			{Name: "Event", Value: regEventPackage},
			{Name: "Subscription-State", Value: "terminated;reason=rejected"},
		}
		transport.queue(notify)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := svc.Subscribe(ctx); err != nil {
		t.Fatal(err)
	}
	if !svc.Info().Registered || svc.currentSubscription().active || !svc.isSubscribeUnsupported() {
		t.Fatal("terminated NOTIFY should stop only the subscription")
	}
}

func TestRejectedSubscriptionIgnoresLateRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, tr := newBindingTestService(t, Config{})
		registerService(t, svc, tr)
		subs := 0
		tr.onWrite = func(b []byte) {
			msg := mustParseMessage(t, b)
			if msg.Method() != "SUBSCRIBE" {
				return
			}
			subs++
			if subs == 1 {
				tr.queue(newResponse(msg, 200, "OK", sip.Header{Name: "Expires", Value: "120"}))
				return
			}
			notify := sip.NewRequest("NOTIFY", svc.currentRegisterContactURI())
			notify.Headers.Add("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-inflight")
			notify.Headers.Add("Call-ID", msg.Header("Call-ID"))
			notify.Headers.Add("From", msg.Header("To"))
			notify.Headers.Add("To", msg.Header("From"))
			notify.Headers.Add("Event", regEventPackage)
			notify.Headers.Add("CSeq", "2 NOTIFY")
			notify.Headers.Add("Subscription-State", "terminated;reason=rejected")
			tr.queue(notify)
			tr.queue(newResponse(msg, 503, "Service Unavailable", sip.Header{Name: "Retry-After", Value: "5"}))
		}
		if err := svc.Subscribe(t.Context()); err != nil {
			t.Fatal(err)
		}
		svc.refreshSubscription(t.Context(), true)
		if !svc.isSubscribeUnsupported() {
			t.Fatal("did not receive reason=rejected")
		}
		time.Sleep(6 * time.Second)
		if interval := svc.subscribeRefreshInterval(); interval <= 0 {
			t.Errorf("expired retry forces immediate polling on disabled subscription, interval=%v", interval)
		}
	})
}
