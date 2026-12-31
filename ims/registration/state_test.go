package registration

import (
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/damonto/ims-go/ims/sip"
)

func newBindingTestService(t *testing.T, cfg Config) (*Registrar, *stubTransport) {
	t.Helper()
	transport := newTCPTransport(5062, 5060)
	svc := newTestService(t, cfg, transport, stubCard{})
	t.Cleanup(func() {
		if err := errors.Join(svc.Close(), svc.sess.Close()); err != nil {
			t.Errorf("closing registration: %v", err)
		}
	})
	return svc, transport
}

func applyTestRegisterSuccess(t *testing.T, svc *Registrar, msg sip.Message) {
	t.Helper()
	grant, err := svc.checkRegisterResponse(msg, svc.CurrentFlow())
	if err != nil {
		t.Fatal(err)
	}
	svc.applyRegisterSuccess(msg, grant)
}

func TestSingleRegistrationResponseContact(t *testing.T) {
	const other = "<sip:other@192.0.2.1>;expires=900"
	for _, tc := range []struct {
		name, contact, expires string
		want                   time.Duration
	}{
		{"omitted", "", "", time.Minute},
		{"matched without lifetime", "<sip:USER@127.0.0.1:5062>", "", time.Minute},
		{"rewritten address", "<sip:USER@192.0.2.1:6298;transport=tcp>;expires=90", "", 90 * time.Second},
		{"other device", other, "", 0},
		{"other device with top level lifetime", other, "120", 0},
		{"other transport", "<sip:USER@192.0.2.1:6298;transport=udp>;expires=90", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, transport := newBindingTestService(t, Config{RegisterExpires: time.Minute})
			registerService(t, svc, transport)
			transport.onWrite = func(data []byte) {
				req := mustParseMessage(t, data)
				resp := newResponse(req, 200, "OK")
				if tc.contact != "" {
					resp.Headers.Add("Contact", strings.Replace(tc.contact, "USER", svc.contactUser, 1))
				}
				if tc.expires != "" {
					resp.Headers.Add("Expires", tc.expires)
				}
				transport.queue(resp)
			}
			err := svc.Refresh(t.Context())
			state := svc.State()
			if tc.want == 0 {
				if !errors.Is(err, errRegisterBindingMissing) || !InitialRegistrationRequired(err) || state.Registered {
					t.Fatalf("unmatched Contact: err = %v, registered = %v", err, state.Registered)
				}
				return
			}
			if err != nil || !state.Registered || state.RegisterExpires != tc.want {
				t.Fatalf("Refresh() = %v, registered = %v, expires = %v, want %v", err, state.Registered, state.RegisterExpires, tc.want)
			}
		})
	}
}

func TestBindingExpiresWithoutChangeListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, _ := newBindingTestService(t, Config{RegisterExpires: 30 * time.Second})
		ok := sip.NewResponse(200, "OK")
		ok.Headers.Add("Expires", `"10"`)
		applyTestRegisterSuccess(t, svc, ok)

		// A 423 changes the requested duration, but only a successful
		// REGISTER can grant that duration.
		time.Sleep(5 * time.Second)
		tooBrief := sip.NewResponse(423, "Interval Too Brief")
		tooBrief.Headers.Add("Min-Expires", "60")
		var adjusted bool
		if err := svc.adjustRegisterExpiresFrom423(tooBrief, &adjusted); err != nil {
			t.Fatal(err)
		}
		if !svc.State().Registered || !svc.Info().Registered {
			t.Fatal("binding expired before its deadline")
		}
		if got := svc.buildRegister(nil, nil).Header("Expires"); got != "60" {
			t.Fatalf("requested lifetime after 423 = %q, want 60", got)
		}
		if got := svc.State().RegisterExpires; got != 10*time.Second {
			t.Fatalf("granted lifetime after 423 = %v, want 10s", got)
		}
		time.Sleep(5 * time.Second)
		if svc.State().Registered || svc.Info().Registered {
			t.Fatal("423 extended the current binding")
		}
	})
}

func TestRefreshZeroLifetimeRequiresInitialRegistration(t *testing.T) {
	svc, transport := newBindingTestService(t, Config{})
	registerService(t, svc, transport)
	transport.onWrite = func(data []byte) {
		req := mustParseMessage(t, data)
		transport.queue(newResponse(req, 200, "OK", sip.Header{Name: "Expires", Value: "0"}))
	}
	err := svc.Refresh(t.Context())
	if got := svc.State(); !InitialRegistrationRequired(err) || got.Registered || got.RegisterExpires != 0 {
		t.Fatalf("Refresh() error = %v, registered = %t, expires = %v, want initial registration", err, got.Registered, got.RegisterExpires)
	}
}

func TestBindingExpiresWhileAwaitingReplacementNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var svc *Registrar
		var states []bool
		svc, _ = newBindingTestService(t, Config{
			RegisterExpires: 2 * time.Second,
			OnRegistrationChange: func() {
				states = append(states, svc.Info().Registered)
			},
		})
		applyTestRegisterSuccess(t, svc, sip.NewResponse(200, "OK"))
		svc.retireSingleRegistration()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if !slices.Equal(states, []bool{true, false}) {
			t.Fatalf("registration changes = %v, want [true false]", states)
		}
	})
}

func TestDeregisterAfterBindingExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, transport := newBindingTestService(t, Config{RegisterExpires: 10 * time.Second})
		resp := sip.NewResponse(200, "OK")
		resp.Headers.Add("Service-Route", "<sip:scscf.example.test;lr>")
		applyTestRegisterSuccess(t, svc, resp)
		time.Sleep(10 * time.Second)
		if svc.Info().Registered || len(svc.State().ServiceRoutes) == 0 {
			t.Fatal("expiry should preserve the flow for a pending retry")
		}
		if err := svc.Deregister(t.Context()); err != nil {
			t.Fatal(err)
		}
		if countWrites(transport) != 0 || len(svc.State().ServiceRoutes) != 0 {
			t.Fatal("Deregister should clear the expired flow locally")
		}
	})
}

func TestComparableSIPURIUnmarshalText(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		want    comparableSIPURI
		wantErr bool
	}{
		{
			name: "normalized SIP URI",
			text: " SIP:%41lice@example.test:5060;TRANSPORT=TCP?Subject=hello%20world ",
			want: comparableSIPURI{
				scheme:     "sip",
				userinfo:   "Alice",
				hostPort:   "example.test:5060",
				parameters: map[string]string{"transport": "tcp"},
				headers:    map[string]string{"subject": "hello%20world"},
			},
		},
		{
			name: "SIPS with IPv6",
			text: "sips:token@[2001:db8::10]:5061",
			want: comparableSIPURI{scheme: "sips", userinfo: "token", hostPort: "[2001:db8::10]:5061"},
		},
		{
			name: "host without user",
			text: "sip:example.test",
			want: comparableSIPURI{scheme: "sip", hostPort: "example.test"},
		},
		{name: "empty", wantErr: true},
		{name: "missing scheme", text: "alice@example.test", wantErr: true},
		{name: "unsupported scheme", text: "tel:+15551234567", wantErr: true},
		{name: "empty user", text: "sip:@example.test", wantErr: true},
		{name: "empty host", text: "sip:alice@", wantErr: true},
		{name: "whitespace in host", text: "sip:alice@example .test", wantErr: true},
		{name: "duplicate parameter", text: "sip:alice@example.test;transport=tcp;TRANSPORT=udp", wantErr: true},
		{name: "empty parameter name", text: "sip:alice@example.test;=tcp", wantErr: true},
		{name: "duplicate header", text: "sip:alice@example.test?subject=one&Subject=two", wantErr: true},
		{name: "empty header name", text: "sip:alice@example.test?=one", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := comparableSIPURI{
				scheme:     "sip",
				userinfo:   "original",
				hostPort:   "original.example.test",
				parameters: map[string]string{"transport": "udp"},
			}
			got := original
			err := got.UnmarshalText([]byte(tt.text))
			if (err != nil) != tt.wantErr {
				t.Fatalf("UnmarshalText() error = %v, want error %t", err, tt.wantErr)
			}
			want := tt.want
			if tt.wantErr {
				want = original
			}
			if got.scheme != want.scheme || got.userinfo != want.userinfo || got.hostPort != want.hostPort ||
				!maps.Equal(got.parameters, want.parameters) || !maps.Equal(got.headers, want.headers) {
				t.Fatalf("UnmarshalText() = %+v, want %+v", got, want)
			}
		})
	}
}

func TestRegisterRetryAfterSeconds(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"0010 (busy);duration=3", 10 * time.Second},
		{"0", 0},
		{"+10", 0},
		{"4294967296", 4294967296 * time.Second},
		{"18446744074", math.MaxInt64},
		{"1844674407370955161600", math.MaxInt64},
		{"1844674407370955161600x", 0},
	} {
		t.Run(tc.value, func(t *testing.T) {
			var resp sip.Message
			resp.Headers.Add("Retry-After", tc.value)
			if got, ok := retryAfterDelay(resp); got != tc.want || ok != (tc.want > 0) {
				t.Errorf("retryAfterDelay() = (%v, %t), want %v", got, ok, tc.want)
			}
		})
	}
}
