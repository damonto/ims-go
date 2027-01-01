package wfcsetup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	ts43 "github.com/damonto/ts43-go"
	usim "github.com/damonto/wwan-go/sim"
)

func ts43FlowResponse(req *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

func TestTS43CarrierAuthentication(t *testing.T) {
	var profiles ts43.WFCConfigs
	if err := profiles.UnmarshalJSON([]byte(`[{"mccmnc":"00101","carrierName":"test","entitlementServer":"https://wfc.example"}]`)); err != nil {
		t.Fatal(err)
	}
	device := Device{IMEI: "111111111111111", Vendor: "ACME", Model: "TestPhone", SoftwareVersion: "1.0"}
	for _, tt := range []struct {
		name          string
		swapOnRequest int
		reject        bool
		wantErr       error
		wantHTTP      int
		wantAKA       int
	}{
		{name: "carrier challenge", wantHTTP: 2, wantAKA: 1},
		{name: "SIM changed before challenge", swapOnRequest: 1, wantErr: ts43.ErrSIMChanged, wantHTTP: 1},
		{name: "SIM changed before entitlement reply", swapOnRequest: 2, wantErr: ts43.ErrSIMChanged, wantHTTP: 2, wantAKA: 1},
		{name: "SIM rejected authentication", reject: true, wantErr: ts43.ErrAuthenticationRejected, wantHTTP: 1, wantAKA: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			card := &testCard{mcc: "001", mnc: "01", mncLength: 2, aka: testAKAResult(t)}
			card.aka.Reject = tt.reject
			var requests, authentications int
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				if requests == tt.swapOnRequest {
					card.mnc = "02"
				}
				if requests == 1 {
					query := req.URL.Query()
					if req.Method != http.MethodGet || query.Get("app") != ts43.AppVoWiFi ||
						query.Get("terminal_id") != device.IMEI || query.Get("terminal_vendor") != device.Vendor ||
						query.Get("terminal_model") != device.Model || query.Get("terminal_sw_version") != device.SoftwareVersion {
						t.Fatal("initial carrier request did not include the configured terminal")
					}
					reply := ts43FlowResponse(req, `{"eap-relay-packet":"`+testAKAChallenge+`"}`)
					reply.Header.Set("Content-Type", ts43.EAPRelayContentType)
					return reply, nil
				}
				if req.Method != http.MethodPost || req.Header.Get("Content-Type") != ts43.EAPRelayContentType {
					t.Fatal("expected EAP relay POST")
				}
				return ts43FlowResponse(req, `{"ap2004":{"EntitlementStatus":1,"TC_Status":2,"AddrStatus":2,"ProvStatus":2}}`), nil
			})}
			result, err := Check(t.Context(), Request{
				WFC: &profiles, Card: card, Device: device, HTTPClient: client,
				AuthenticateAKA: func(ctx context.Context, rand, autn []byte) (usim.AKAResult, error) {
					authentications++
					return card.AKA(ctx, rand, autn)
				},
			})
			if !errors.Is(err, tt.wantErr) || result.Entitled != (tt.wantErr == nil) {
				t.Errorf("Check() entitled = %t, err = %v, want err %v", result.Entitled, err, tt.wantErr)
			}
			if requests != tt.wantHTTP || authentications != tt.wantAKA {
				t.Errorf("HTTP requests = %d, SIM authentications = %d, want %d and %d", requests, authentications, tt.wantHTTP, tt.wantAKA)
			}
		})
	}
}

func TestTS43HTTPTraceOnlyAtDebug(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Set-Cookie", "id=private-cookie")
		writeHTTPResponse(t, w, `{"APPLICATION":{"AppID":"ap2004","EntitlementStatus":0,"TC_Status":0,"AddrStatus":2,"ProvStatus":2,"ServiceFlow_URL":"https://carrier.example/private-portal"}}`)
	}))
	t.Cleanup(server.Close)

	for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
		t.Run(level.String(), func(t *testing.T) {
			var logs strings.Builder
			card := testCard{mcc: "001", mnc: "01", mncLength: 2}
			f := testTS43Flow(Request{
				Card:       card,
				Logger:     slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: level})),
				HTTPClient: server.Client(),
			}, ts43.WFCConfig{Server: server.URL, ShowVoWiFiWebview: true})
			result, err := f.Check(t.Context())
			if err != nil || result.Action != ActionOpenWebsheet || result.Websheet == nil {
				t.Fatalf("Check() = action %v, err %v, want websheet", result.Action, err)
			}
			for _, field := range []string{"TS.43 request", "private-cookie", "private-portal", card.IMSI()} {
				if strings.Contains(logs.String(), field) != (level == slog.LevelDebug) {
					t.Errorf("unexpected visibility of %q at %v", field, level)
				}
			}
		})
	}
}

func TestTS43FlowCarrierPolicy(t *testing.T) {
	const available = `{"AppID":"ap2004","EntitlementStatus":1,"TC_Status":2,"AddrStatus":2,"ProvStatus":2,"ServiceFlow_URL":"https://carrier.example/e911"}`
	const needsTerms = `{"AppID":"ap2004","EntitlementStatus":0,"TC_Status":0,"AddrStatus":2,"ProvStatus":2,"ServiceFlow_URL":"https://carrier.example/e911"}`
	for _, tt := range []struct {
		name                    string
		purpose                 Purpose
		show, skip              bool
		application             string
		want                    Action
		wantEntitled, wantError bool
	}{
		{name: "activation portal enabled", show: true, application: needsTerms, want: ActionOpenWebsheet},
		{name: "activation portal disabled", application: needsTerms, want: ActionDenied},
		{name: "skip initial activation", skip: true, want: ActionAllowActivation, wantEntitled: true},
		{name: "address update honors portal switch", purpose: PurposeEmergencyAddressUpdate, application: available, want: ActionDenied, wantEntitled: true},
		{name: "address update ignores skip activation", purpose: PurposeEmergencyAddressUpdate, show: true, skip: true, application: available, want: ActionOpenWebsheet, wantEntitled: true},
		{name: "provisioning pending", application: `{"AppID":"ap2004","EntitlementStatus":3,"TC_Status":2,"AddrStatus":2,"ProvStatus":0}`, want: ActionWait},
		{name: "not provisioned after terms accepted", application: `{"AppID":"ap2004","EntitlementStatus":0,"TC_Status":1,"AddrStatus":1,"ProvStatus":0}`, want: ActionWait},
		{name: "another application is not WFC", application: `{"AppID":"ap2003","EntitlementStatus":1}`, wantError: true},
		{name: "empty setup response is not entitlement", wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			f := testTS43Flow(Request{
				Card: testCard{mcc: "310", mnc: "260", mncLength: 3}, Purpose: tt.purpose,
				HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					body := ""
					if tt.application != "" {
						body = `{"APPLICATION":` + tt.application + `}`
					}
					return ts43FlowResponse(req, body), nil
				})},
			}, ts43.WFCConfig{Server: "https://carrier.example/entitlement", ShowVoWiFiWebview: tt.show, SkipActivation: tt.skip})
			got, err := f.Check(t.Context())
			if (err != nil) != tt.wantError {
				t.Fatalf("Check() error = %v, want error %t", err, tt.wantError)
			}
			if tt.wantError {
				return
			}
			if got.Action != tt.want || got.Entitled != tt.wantEntitled {
				t.Fatalf("Check() = %+v, want action %v entitled %t", got, tt.want, tt.wantEntitled)
			}
			if (got.Websheet != nil) != (tt.want == ActionOpenWebsheet) {
				t.Errorf("Websheet = %+v, action = %v", got.Websheet, tt.want)
			}
			if tt.skip && tt.purpose == PurposeActivation && calls != 0 {
				t.Errorf("skipped activation sent %d HTTP requests", calls)
			}
			if tt.want == ActionWait && (!got.Pending || got.RetryAfter <= 0) {
				t.Errorf("pending result = %+v", got)
			}
		})
	}
}

func TestTS43TakesPrecedenceOverLegacyCanadaPortal(t *testing.T) {
	for _, tt := range []struct {
		carrier, mnc, gid string
	}{
		{carrier: "Bell", mnc: "610"},
		{carrier: "Bell", mnc: "630"},
		{carrier: "Bell", mnc: "640"},
		{carrier: "Virgin Plus", mnc: "610", gid: "3E"},
	} {
		t.Run(tt.carrier+"/"+tt.mnc, func(t *testing.T) {
			var configs ts43.WFCConfigs
			data := fmt.Sprintf(`[{"mccmnc":"302%s","gid1":%q,"carrierName":%q,"entitlementServer":"https://carrier.example","showVoWiFiWebview":true}]`, tt.mnc, tt.gid, tt.carrier)
			if err := configs.UnmarshalBinary([]byte(data)); err != nil {
				t.Fatal(err)
			}
			req := Request{
				Card: testCard{mcc: "302", mnc: tt.mnc, mncLength: 3, gid1: tt.gid},
				WFC:  &configs,
				HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					return ts43FlowResponse(req, `{"APPLICATION":{"AppID":"ap2004","EntitlementStatus":0,"TC_Status":2,"AddrStatus":0,"ProvStatus":2,"ServiceFlow_URL":"https://carrier.example/e911"}}`), nil
				})},
			}
			result, err := Check(t.Context(), req)
			if err != nil || result.Scheme != SchemeTS43 || result.Carrier != tt.carrier ||
				result.Entitled || result.Action != ActionOpenWebsheet {
				t.Fatalf("activation = %+v, err = %v", result, err)
			}
			req.WFC = nil
			result, err = Check(t.Context(), req)
			if err != nil || result.Scheme != SchemeCanada || result.Websheet == nil {
				t.Fatalf("legacy fallback = %+v, err = %v", result, err)
			}
		})
	}
}

func TestTS43RemembersProvisioningVersionAcrossSetupChecks(t *testing.T) {
	calls := 0
	f := testTS43Flow(Request{
		Card: testCard{mcc: "001", mnc: "01", mncLength: 2},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			wantVersion := "0"
			if calls > 0 {
				wantVersion = "4"
			}
			calls++
			if got := req.URL.Query().Get("vers"); got != wantVersion {
				t.Errorf("vers = %q, want %q", got, wantVersion)
			}
			return ts43FlowResponse(req, `{"VERS":{"version":4,"validity":60},"ap2004":{"EntitlementStatus":1,"TC_Status":2,"AddrStatus":2,"ProvStatus":2}}`), nil
		})},
	}, ts43.WFCConfig{Server: "https://provisioning.example", NeedsIMSProvisioning: true})
	key := newTS43SessionKey(ts43Identity(f.req.Card), f.wfc)
	t.Cleanup(func() {
		_, generation := ts43Sessions.begin(key, time.Now())
		ts43Sessions.finish(key, generation, &ts43Session{})
	})
	for _, purpose := range []Purpose{PurposeActivation, PurposeActivationRecheck} {
		f.req.Purpose = purpose
		got, err := f.Check(t.Context())
		if err != nil || !got.Entitled {
			t.Fatalf("Check(%v) = %+v, err = %v", purpose, got, err)
		}
	}
}

func TestTS43ActivationRecheck(t *testing.T) {
	for _, tt := range []struct {
		name                string
		retryAfter          string
		stayPending, cancel bool
		timeout, remaining  time.Duration
		wantCalls           int
		wantElapsed         time.Duration
	}{
		{name: "server delay is respected", retryAfter: "12", wantCalls: 2, wantElapsed: 12 * time.Second},
		{name: "pending stays pending at retry limit", stayPending: true, wantCalls: 7, wantElapsed: 30 * time.Second},
		{name: "cancel interrupts server delay", retryAfter: "12", cancel: true, wantCalls: 1, wantElapsed: time.Second, remaining: 11 * time.Second},
		{name: "deadline during server delay", retryAfter: "300", timeout: 30 * time.Second, wantCalls: 1, wantElapsed: 30 * time.Second, remaining: 270 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				f := testTS43Flow(Request{
					Card: testCard{mcc: "310", mnc: "260", mncLength: 3}, Purpose: PurposeActivationRecheck,
					HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						calls++
						body := `{"APPLICATION":{"AppID":"ap2004","EntitlementStatus":0,"TC_Status":2,"AddrStatus":0,"ProvStatus":0}}`
						if calls > 1 && !tt.stayPending {
							body = `{"APPLICATION":{"AppID":"ap2004","EntitlementStatus":1,"TC_Status":2,"AddrStatus":2,"ProvStatus":2}}`
						}
						resp := ts43FlowResponse(req, body)
						if calls == 1 && tt.retryAfter != "" {
							resp.StatusCode = http.StatusServiceUnavailable
							resp.Header.Set("Retry-After", tt.retryAfter)
						}
						return resp, nil
					})},
				}, ts43.WFCConfig{Server: "https://carrier.example/entitlement"})
				ctx := t.Context()
				if tt.timeout > 0 {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, tt.timeout)
					defer stop()
				}
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				if tt.cancel {
					go func() {
						time.Sleep(time.Second)
						cancel()
					}()
				}
				start := time.Now()
				got, err := f.Check(ctx)
				if tt.cancel || tt.timeout > 0 {
					if ctx.Err() == nil || !errors.Is(err, ctx.Err()) {
						t.Fatalf("Check() error = %v, want %v", err, ctx.Err())
					}
					if !got.Pending || got.Action != ActionWait || got.RetryAfter != tt.remaining {
						t.Fatalf("interrupted check = %+v, want pending with %v remaining", got, tt.remaining)
					}
				} else if err != nil {
					t.Fatal(err)
				} else if got.Pending != tt.stayPending {
					t.Errorf("Check() = %+v, want pending %t", got, tt.stayPending)
				}
				if calls != tt.wantCalls || time.Since(start) != tt.wantElapsed {
					t.Errorf("calls=%d elapsed=%v, want %d %v", calls, time.Since(start), tt.wantCalls, tt.wantElapsed)
				}
			})
		})
	}
}

func TestTS43DiscardsRejectedSessionBeforeRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		card := testCard{mcc: "001", mnc: "02", mncLength: 2}
		cfg := ts43.WFCConfig{Server: "https://provisioning.example", NeedsIMSProvisioning: true}
		key := newTS43SessionKey(ts43Identity(card), cfg)
		_, generation := ts43Sessions.begin(key, time.Now())
		ts43Sessions.finish(key, generation, &ts43Session{
			token:         ts43.AuthToken{Value: "cached"},
			configuration: ts43.WFCConfiguration{Present: true, Version: 6, Validity: 60},
		})
		t.Cleanup(func() {
			_, generation := ts43Sessions.begin(key, time.Now())
			ts43Sessions.finish(key, generation, &ts43Session{})
		})

		calls := 0
		flow := testTS43Flow(Request{Card: card, Purpose: PurposeActivationRecheck, HTTPClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				query := req.URL.Query()
				wantVersion, wantToken := "0", ""
				if calls == 1 {
					wantVersion, wantToken = "6", "cached"
				}
				if query.Get("vers") != wantVersion || query.Get("token") != wantToken {
					t.Errorf("request %d did not use expected VERS and authentication state", calls)
				}
				resp := ts43FlowResponse(req, `{"VERS":{"version":7,"validity":60},"ap2004":{"EntitlementStatus":1,"TC_Status":2,"AddrStatus":2,"ProvStatus":2}}`)
				switch calls {
				case 1:
					resp.StatusCode = http.StatusNetworkAuthenticationRequired
				case 2:
					resp.StatusCode = http.StatusServiceUnavailable
					resp.Header.Set("Retry-After", "5")
				}
				return resp, nil
			}),
		}}, cfg)
		result, err := flow.Check(t.Context())
		if err != nil || !result.Entitled || calls != 3 {
			t.Fatalf("Check() = %+v, %v, requests = %d", result, err, calls)
		}
	})
}

func TestTS43RetryAfter(t *testing.T) {
	now := time.Unix(7200, 0).UTC()
	for _, tt := range []struct {
		value string
		delay time.Duration
		valid bool
	}{
		{value: "12", delay: 12 * time.Second, valid: true},
		{value: "0", valid: true},
		{value: now.Add(20 * time.Second).Format(http.TimeFormat), delay: 20 * time.Second, valid: true},
		{value: now.Add(-time.Second).Format(http.TimeFormat), valid: true},
		{value: ""},
		{value: "invalid"},
		{value: "-1"},
		{value: "9223372036854775807"},
	} {
		t.Run(tt.value, func(t *testing.T) {
			err := &ts43.HTTPError{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Retry-After": {tt.value}}}
			delay, valid := ts43RetryAfter(err, now)
			if delay != tt.delay || valid != tt.valid {
				t.Errorf("Retry-After = %v, %t, want %v, %t", delay, valid, tt.delay, tt.valid)
			}
		})
	}
}

func TestTS43AddressSupport(t *testing.T) {
	for _, tt := range []struct{ show, skip bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		t.Run(fmt.Sprintf("show=%t/skip=%t", tt.show, tt.skip), func(t *testing.T) {
			f := ts43Flow{wfc: ts43.WFCConfig{ShowVoWiFiWebview: tt.show, SkipActivation: tt.skip}}
			got, err := f.E911UpdateSupport(t.Context())
			if err != nil || got.Supported != tt.show || got.BuiltIn != tt.show {
				t.Fatalf("E911UpdateSupport() = %+v, %v", got, err)
			}
		})
	}
}

type ts43QualifiedCard struct {
	testCard
	spn, gid2 string
}

func (c ts43QualifiedCard) SPN() string  { return c.spn }
func (c ts43QualifiedCard) GID2() string { return c.gid2 }

func TestTS43DiscoveryPreservesQualifiers(t *testing.T) {
	configs := new(ts43.WFCConfigs)
	err := configs.UnmarshalJSON([]byte(`[{"mccmnc":"311650","spn":"United Wireless","carrierName":"test","entitlementServer":"https://carrier.example"}]`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name      string
		card      Card
		wantMatch bool
	}{
		{name: "SPN from SIM selects carrier", card: ts43QualifiedCard{testCard: testCard{mcc: "311", mnc: "650"}, spn: "United Wireless", gid2: " AB "}, wantMatch: true},
		{name: "minimal card does not invent SPN", card: testCard{mcc: "311", mnc: "650"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, matched, err := newTS43Flow(Request{Card: tt.card, WFC: configs})
			if err != nil || matched != tt.wantMatch {
				t.Fatalf("newTS43Flow() matched = %t, error = %v", matched, err)
			}
			if tt.wantMatch && ts43Identity(tt.card).GID2 != "AB" {
				t.Errorf("GID2 = %q, want AB", ts43Identity(tt.card).GID2)
			}
		})
	}
}
