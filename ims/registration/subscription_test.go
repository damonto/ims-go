package registration

import (
	"context"
	"errors"
	"fmt"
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
